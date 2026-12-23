use crate::error::StorageError;
use myfsio_common::types::*;
use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use tokio::io::AsyncRead;

pub type StorageResult<T> = Result<T, StorageError>;
pub type AsyncReadStream = Pin<Box<dyn AsyncRead + Send>>;

#[derive(Debug, Clone, Default)]
pub struct PutConditions {
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
    pub if_unmodified_since: Option<chrono::DateTime<chrono::Utc>>,
    pub if_modified_since: Option<chrono::DateTime<chrono::Utc>>,
}

impl PutConditions {
    pub fn is_empty(&self) -> bool {
        self.if_match.is_none()
            && self.if_none_match.is_none()
            && self.if_unmodified_since.is_none()
            && self.if_modified_since.is_none()
    }
}

#[derive(Debug, Clone, Default)]
pub struct PutCommitOptions {
    pub etag_override: Option<String>,
    pub conditions: PutConditions,
    pub bypass_governance: bool,
    pub tags: Option<Vec<Tag>>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RangeHint {
    pub start: Option<u64>,
    pub end: Option<u64>,
}

impl RangeHint {
    pub fn resolve(&self, total: u64) -> Option<(u64, u64)> {
        match (self.start, self.end) {
            (Some(start), Some(end)) if start <= end && start < total => {
                Some((start, end.min(total - 1) - start + 1))
            }
            (Some(start), None) if start < total => Some((start, total - start)),
            (None, Some(suffix)) if suffix > 0 && total > 0 => {
                let take = suffix.min(total);
                Some((total - take, take))
            }
            _ => None,
        }
    }
}

pub enum SnapshotSource {
    LinkedFile(PathBuf),
    Segments {
        source: crate::segments::LazySegmentSource,
        total: u64,
        base_offset: u64,
    },
    EagerSegments {
        files: Vec<(std::fs::File, u64)>,
        total: u64,
        base_offset: u64,
    },
}

impl SnapshotSource {
    pub async fn discard(self) {
        if let SnapshotSource::LinkedFile(path) = self {
            let _ = tokio::fs::remove_file(&path).await;
        }
    }

    pub async fn into_range_stream(
        self,
        start: u64,
        len: Option<u64>,
    ) -> std::io::Result<AsyncReadStream> {
        self.into_range_stream_tuned(start, len, crate::read_tuning::ReadTuning::default())
            .await
    }

    pub async fn into_range_stream_tuned(
        self,
        start: u64,
        len: Option<u64>,
        tuning: crate::read_tuning::ReadTuning,
    ) -> std::io::Result<AsyncReadStream> {
        match self {
            SnapshotSource::LinkedFile(path) => {
                use tokio::io::{AsyncReadExt, AsyncSeekExt};
                let opened = async {
                    let mut file = tokio::fs::File::open(&path).await?;
                    tuning.apply(&mut file);
                    if start > 0 {
                        file.seek(std::io::SeekFrom::Start(start)).await?;
                    }
                    Ok::<_, std::io::Error>(file)
                }
                .await;
                let _ = tokio::fs::remove_file(&path).await;
                let file = opened?;
                Ok(match len {
                    Some(n) => Box::pin(file.take(n)),
                    None => Box::pin(file),
                })
            }
            SnapshotSource::Segments {
                source,
                total,
                base_offset,
            } => {
                let effective_len = len.unwrap_or_else(|| total.saturating_sub(start));
                let rel_start = start.checked_sub(base_offset).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "requested range precedes the opened segment window",
                    )
                })?;
                let covered = source.paths().total();
                if rel_start.saturating_add(effective_len) > covered {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "opened segment window does not cover the requested range",
                    ));
                }
                let reader =
                    crate::segments::LazySegmentRangeReader::new(source, rel_start, effective_len)
                        .await?
                        .with_tuning(tuning);
                Ok(Box::pin(reader))
            }
            SnapshotSource::EagerSegments {
                files,
                total,
                base_offset,
            } => {
                let effective_len = len.unwrap_or_else(|| total.saturating_sub(start));
                let rel_start = start.checked_sub(base_offset).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "requested range precedes the opened segment window",
                    )
                })?;
                let covered: u64 = files.iter().map(|(_, size)| *size).sum();
                if rel_start.saturating_add(effective_len) > covered {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "opened segment window does not cover the requested range",
                    ));
                }
                let tokio_files: Vec<(tokio::fs::File, u64)> = files
                    .into_iter()
                    .map(|(f, size)| (tokio::fs::File::from_std(f), size))
                    .collect();
                let reader = crate::segments::SegmentRangeReader::from_files(
                    tokio_files,
                    rel_start,
                    effective_len,
                )
                .await?
                .with_tuning(tuning);
                Ok(Box::pin(reader))
            }
        }
    }
}

#[allow(async_fn_in_trait)]
pub trait StorageEngine: Send + Sync {
    async fn list_buckets(&self) -> StorageResult<Vec<BucketMeta>>;
    async fn create_bucket(&self, name: &str) -> StorageResult<()>;
    async fn delete_bucket(&self, name: &str) -> StorageResult<()>;
    async fn bucket_exists(&self, name: &str) -> StorageResult<bool>;
    async fn bucket_stats(&self, name: &str) -> StorageResult<BucketStats>;

    async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        stream: AsyncReadStream,
        metadata: Option<HashMap<String, String>>,
    ) -> StorageResult<ObjectMeta>;

    async fn get_object(
        &self,
        bucket: &str,
        key: &str,
    ) -> StorageResult<(ObjectMeta, AsyncReadStream)>;

    async fn get_object_range(
        &self,
        bucket: &str,
        key: &str,
        start: u64,
        len: Option<u64>,
    ) -> StorageResult<(ObjectMeta, AsyncReadStream)>;

    async fn get_object_snapshot(
        &self,
        bucket: &str,
        key: &str,
    ) -> StorageResult<(ObjectMeta, tokio::fs::File)>;

    async fn get_object_version_snapshot(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> StorageResult<(ObjectMeta, tokio::fs::File)>;

    async fn get_object_path(&self, bucket: &str, key: &str) -> StorageResult<PathBuf>;

    async fn snapshot_object_to_link(
        &self,
        bucket: &str,
        key: &str,
        link_path: &std::path::Path,
    ) -> StorageResult<(ObjectMeta, SnapshotSource)> {
        self.snapshot_object_to_link_windowed(bucket, key, link_path, None)
            .await
    }

    async fn snapshot_object_to_link_windowed(
        &self,
        bucket: &str,
        key: &str,
        link_path: &std::path::Path,
        window: Option<RangeHint>,
    ) -> StorageResult<(ObjectMeta, SnapshotSource)>;

    async fn snapshot_object_version_to_link(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        link_path: &std::path::Path,
    ) -> StorageResult<(ObjectMeta, SnapshotSource)> {
        self.snapshot_object_version_to_link_windowed(bucket, key, version_id, link_path, None)
            .await
    }

    async fn snapshot_object_version_to_link_windowed(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        link_path: &std::path::Path,
        window: Option<RangeHint>,
    ) -> StorageResult<(ObjectMeta, SnapshotSource)>;

    async fn materialize_object_to_tmp(&self, bucket: &str, key: &str) -> StorageResult<PathBuf>;

    async fn head_object(&self, bucket: &str, key: &str) -> StorageResult<ObjectMeta>;

    async fn get_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> StorageResult<(ObjectMeta, AsyncReadStream)>;

    async fn get_object_version_range(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        start: u64,
        len: Option<u64>,
    ) -> StorageResult<(ObjectMeta, AsyncReadStream)>;

    async fn get_object_version_path(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> StorageResult<PathBuf>;

    async fn head_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> StorageResult<ObjectMeta>;

    async fn get_object_version_metadata(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> StorageResult<HashMap<String, String>>;

    async fn get_archived_null_version_metadata(
        &self,
        bucket: &str,
        key: &str,
    ) -> StorageResult<Option<HashMap<String, String>>>;

    async fn delete_object(&self, bucket: &str, key: &str) -> StorageResult<DeleteOutcome> {
        self.delete_object_checked(bucket, key, false).await
    }

    async fn delete_object_checked(
        &self,
        bucket: &str,
        key: &str,
        bypass_governance: bool,
    ) -> StorageResult<DeleteOutcome>;

    async fn delete_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> StorageResult<DeleteOutcome> {
        self.delete_object_version_checked(bucket, key, version_id, false)
            .await
    }

    async fn delete_object_version_checked(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        bypass_governance: bool,
    ) -> StorageResult<DeleteOutcome>;

    async fn copy_object(
        &self,
        src_bucket: &str,
        src_key: &str,
        dst_bucket: &str,
        dst_key: &str,
    ) -> StorageResult<ObjectMeta>;

    async fn get_object_metadata(
        &self,
        bucket: &str,
        key: &str,
    ) -> StorageResult<HashMap<String, String>>;

    async fn put_object_metadata(
        &self,
        bucket: &str,
        key: &str,
        metadata: &HashMap<String, String>,
    ) -> StorageResult<()>;

    async fn put_object_version_metadata(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        metadata: &HashMap<String, String>,
    ) -> StorageResult<()>;

    async fn update_object_retention(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        retention: &myfsio_common::object_lock::ObjectLockRetention,
        bypass_governance: bool,
    ) -> StorageResult<()>;

    async fn update_object_legal_hold(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        enabled: bool,
    ) -> StorageResult<()>;

    async fn list_objects(
        &self,
        bucket: &str,
        params: &ListParams,
    ) -> StorageResult<ListObjectsResult>;

    async fn list_objects_shallow(
        &self,
        bucket: &str,
        params: &ShallowListParams,
    ) -> StorageResult<ShallowListResult>;

    async fn initiate_multipart(
        &self,
        bucket: &str,
        key: &str,
        metadata: Option<HashMap<String, String>>,
    ) -> StorageResult<String>;

    async fn upload_part(
        &self,
        bucket: &str,
        upload_id: &str,
        part_number: u32,
        stream: AsyncReadStream,
    ) -> StorageResult<String>;

    async fn upload_part_copy(
        &self,
        bucket: &str,
        upload_id: &str,
        part_number: u32,
        src_bucket: &str,
        src_key: &str,
        src_version_id: Option<&str>,
        range: Option<(u64, u64)>,
    ) -> StorageResult<(String, chrono::DateTime<chrono::Utc>)>;

    async fn complete_multipart(
        &self,
        bucket: &str,
        upload_id: &str,
        parts: &[PartInfo],
    ) -> StorageResult<ObjectMeta> {
        self.complete_multipart_checked(bucket, upload_id, parts, PutCommitOptions::default())
            .await
    }

    async fn complete_multipart_checked(
        &self,
        bucket: &str,
        upload_id: &str,
        parts: &[PartInfo],
        options: PutCommitOptions,
    ) -> StorageResult<ObjectMeta>;

    async fn abort_multipart(&self, bucket: &str, upload_id: &str) -> StorageResult<()>;

    async fn list_parts(&self, bucket: &str, upload_id: &str) -> StorageResult<Vec<PartMeta>>;

    async fn list_multipart_uploads(&self, bucket: &str)
        -> StorageResult<Vec<MultipartUploadInfo>>;

    async fn get_multipart_object_key(
        &self,
        bucket: &str,
        upload_id: &str,
    ) -> StorageResult<String>;

    async fn get_multipart_metadata(
        &self,
        bucket: &str,
        upload_id: &str,
    ) -> StorageResult<HashMap<String, String>>;

    async fn get_multipart_part_path(
        &self,
        bucket: &str,
        upload_id: &str,
        part_number: u32,
    ) -> StorageResult<PathBuf>;

    async fn get_bucket_config(&self, bucket: &str) -> StorageResult<BucketConfig>;
    async fn set_bucket_config(&self, bucket: &str, config: &BucketConfig) -> StorageResult<()>;

    async fn is_versioning_enabled(&self, bucket: &str) -> StorageResult<bool>;
    async fn set_versioning(&self, bucket: &str, enabled: bool) -> StorageResult<()>;
    async fn get_versioning_status(&self, bucket: &str) -> StorageResult<VersioningStatus>;
    async fn set_versioning_status(
        &self,
        bucket: &str,
        status: VersioningStatus,
    ) -> StorageResult<()>;

    async fn list_object_versions(
        &self,
        bucket: &str,
        key: &str,
    ) -> StorageResult<Vec<VersionInfo>>;

    async fn list_bucket_object_versions(
        &self,
        bucket: &str,
        prefix: Option<&str>,
    ) -> StorageResult<Vec<VersionInfo>>;

    async fn get_object_tags(&self, bucket: &str, key: &str) -> StorageResult<Vec<Tag>>;

    async fn set_object_tags(&self, bucket: &str, key: &str, tags: &[Tag]) -> StorageResult<()>;

    async fn delete_object_tags(&self, bucket: &str, key: &str) -> StorageResult<()>;

    async fn get_object_version_tags(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> StorageResult<Vec<Tag>>;
}
