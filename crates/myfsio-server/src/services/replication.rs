use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError as SyncTrySendError};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::task::JoinSet;

use myfsio_common::types::ListParams;
use myfsio_storage::fs_backend::{metadata_is_corrupted, FsStorageBackend};
use myfsio_storage::traits::{SnapshotSource, StorageEngine};

use crate::services::replication_ledger::{
    LedgerEntry, LedgerKey, LoadResult, ReplicationLedger, ReplicationOpKind,
};
use crate::services::replication_rule_store::ReplicationRuleStore;
use crate::services::s3_client::{
    build_client, build_health_client, check_endpoint_health, check_target_bucket_reachable,
    ClientOptions,
};
use crate::services::site_registry::SiteRegistry;
use crate::stores::connections::{ConnectionStore, RemoteConnection, ResolvedTuning};

pub const MODE_NEW_ONLY: &str = "new_only";
pub const MODE_ALL: &str = "all";
pub const MODE_BIDIRECTIONAL: &str = "bidirectional";

pub fn rule_requires_inbound_ak(mode: &str) -> bool {
    mode == MODE_BIDIRECTIONAL
}

pub const REPLICATION_STATUS_KEY: &str = "__replication_status__";
pub const REPLICATION_STATUS_AT_KEY: &str = "__replication_status_at__";
pub const REPLICATION_STATUS_PENDING: &str = "PENDING";
pub const REPLICATION_STATUS_COMPLETED: &str = "COMPLETED";
pub const REPLICATION_STATUS_FAILED: &str = "FAILED";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplicationStats {
    #[serde(default)]
    pub objects_synced: u64,
    #[serde(default)]
    pub objects_pending: u64,
    #[serde(default)]
    pub objects_orphaned: u64,
    #[serde(default)]
    pub bytes_synced: u64,
    #[serde(default)]
    pub last_sync_at: Option<f64>,
    #[serde(default)]
    pub last_sync_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicationRule {
    pub bucket_name: String,
    pub target_connection_id: String,
    pub target_bucket: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub created_at: Option<f64>,
    #[serde(default)]
    pub stats: ReplicationStats,
    #[serde(default = "default_true")]
    pub sync_deletions: bool,
    #[serde(default)]
    pub last_pull_at: Option<f64>,
    #[serde(default)]
    pub filter_prefix: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_mode() -> String {
    MODE_NEW_ONLY.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicationFailure {
    pub object_key: String,
    pub error_message: String,
    pub timestamp: f64,
    pub failure_count: u32,
    pub bucket_name: String,
    pub action: String,
    #[serde(default)]
    pub last_error_code: Option<String>,
    #[serde(default)]
    pub pending_upload_id: Option<String>,
    #[serde(default)]
    pub pending_source_size: Option<u64>,
    #[serde(default)]
    pub pending_source_etag: Option<String>,
    #[serde(default)]
    pub pending_part_size: Option<u64>,
    #[serde(default)]
    pub permanent: bool,
}

#[derive(Debug, Clone)]
pub struct PendingMpuRef {
    pub upload_id: String,
    pub source_size: u64,
    pub source_etag: String,
    pub part_size: u64,
}

impl PendingMpuRef {
    fn matches_source(&self, current_size: u64, current_etag: Option<&str>) -> bool {
        Some(self.source_etag.as_str()) == current_etag && self.source_size == current_size
    }
}

impl ReplicationFailure {
    fn pending_mpu_if_complete(&self) -> Option<PendingMpuRef> {
        Some(PendingMpuRef {
            upload_id: self.pending_upload_id.clone()?,
            source_size: self.pending_source_size?,
            source_etag: self.pending_source_etag.clone()?,
            part_size: self.pending_part_size?,
        })
    }
}

pub struct ReplicationFailureStore {
    storage_root: PathBuf,
    max_failures_per_bucket: usize,
    cache: Mutex<HashMap<String, Vec<ReplicationFailure>>>,
    pending_persistence: Arc<Mutex<HashMap<String, Option<Vec<ReplicationFailure>>>>>,
    persistence_wakeup: SyncSender<()>,
}

impl ReplicationFailureStore {
    pub fn new(storage_root: PathBuf, max_failures_per_bucket: usize) -> Self {
        let cache = Self::load_cache(&storage_root);
        let pending_persistence: Arc<Mutex<HashMap<String, Option<Vec<ReplicationFailure>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (persistence_wakeup, receiver) = sync_channel(1);
        let writer_root = storage_root.clone();
        let writer_pending = pending_persistence.clone();
        std::thread::Builder::new()
            .name("replication-failure-writer".to_string())
            .spawn(move || {
                while receiver.recv().is_ok() {
                    loop {
                        let snapshots = {
                            let mut pending = writer_pending.lock();
                            if pending.is_empty() {
                                break;
                            }
                            std::mem::take(&mut *pending)
                        };
                        for (bucket, failures) in snapshots {
                            Self::persist_snapshot(
                                &writer_root,
                                max_failures_per_bucket,
                                &bucket,
                                failures.as_deref(),
                            );
                        }
                    }
                }
            })
            .expect("failed to start replication failure writer");
        Self {
            storage_root,
            max_failures_per_bucket,
            cache: Mutex::new(cache),
            pending_persistence,
            persistence_wakeup,
        }
    }

    fn load_cache(storage_root: &Path) -> HashMap<String, Vec<ReplicationFailure>> {
        let mut cache = HashMap::new();
        let buckets_root = storage_root.join(".myfsio.sys").join("buckets");
        let Ok(entries) = std::fs::read_dir(buckets_root) else {
            return cache;
        };
        for entry in entries.flatten() {
            if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                continue;
            }
            let Some(bucket) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            let path = entry.path().join("replication_failures.json");
            cache.insert(bucket, Self::load_path(&path));
        }
        cache
    }

    fn load_path(path: &Path) -> Vec<ReplicationFailure> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(error) => {
                tracing::error!(
                    path = %path.display(),
                    "replication failure log exists but could not be read ({}); continuing with \
                     an empty log for this bucket and leaving the file untouched",
                    error
                );
                return Vec::new();
            }
        };
        let parsed: serde_json::Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                quarantine_unreadable_state(path, &format!("could not be parsed: {}", error));
                return Vec::new();
            }
        };
        parsed
            .get("failures")
            .and_then(|value| serde_json::from_value(value.clone()).ok())
            .unwrap_or_default()
    }

    fn path(&self, bucket: &str) -> PathBuf {
        self.storage_root
            .join(".myfsio.sys")
            .join("buckets")
            .join(bucket)
            .join("replication_failures.json")
    }

    fn load_from_disk(&self, bucket: &str) -> Vec<ReplicationFailure> {
        let path = self.path(bucket);
        Self::load_path(&path)
    }

    fn persist_snapshot(
        storage_root: &Path,
        max_failures_per_bucket: usize,
        bucket: &str,
        failures: Option<&[ReplicationFailure]>,
    ) {
        let path = storage_root
            .join(".myfsio.sys")
            .join("buckets")
            .join(bucket)
            .join("replication_failures.json");
        let Some(failures) = failures else {
            let _ = std::fs::remove_file(path);
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let trimmed = &failures[..failures.len().min(max_failures_per_bucket)];
        let data = serde_json::json!({ "failures": trimmed });
        if let Err(error) = myfsio_common::fs_util::atomic_write_json(&path, &data) {
            tracing::error!(
                path = %path.display(),
                "could not persist the replication failure log ({}); queued retries for this \
                 bucket may be lost on restart",
                error
            );
        }
    }

    fn schedule_persistence(&self, bucket: &str, failures: Option<Vec<ReplicationFailure>>) {
        self.pending_persistence
            .lock()
            .insert(bucket.to_string(), failures);
        match self.persistence_wakeup.try_send(()) {
            Ok(()) | Err(SyncTrySendError::Full(())) => {}
            Err(SyncTrySendError::Disconnected(())) => {
                tracing::error!("Replication failure persistence worker stopped");
            }
        }
    }

    fn mutate<R>(
        &self,
        bucket: &str,
        f: impl FnOnce(&mut Vec<ReplicationFailure>) -> (bool, R),
    ) -> R {
        let (result, snapshot) = {
            let mut cache = self.cache.lock();
            let failures = cache.entry(bucket.to_string()).or_default();
            let (changed, result) = f(failures);
            if changed && failures.len() > self.max_failures_per_bucket {
                failures.truncate(self.max_failures_per_bucket);
            }
            let snapshot = changed.then(|| failures.clone());
            (result, snapshot)
        };
        if let Some(snapshot) = snapshot {
            self.schedule_persistence(bucket, Some(snapshot));
        }
        result
    }

    pub fn load(&self, bucket: &str) -> Vec<ReplicationFailure> {
        if let Some(existing) = self.cache.lock().get(bucket).cloned() {
            return existing.clone();
        }
        let loaded = self.load_from_disk(bucket);
        self.cache.lock().insert(bucket.to_string(), loaded.clone());
        loaded
    }

    pub fn save(&self, bucket: &str, failures: Vec<ReplicationFailure>) {
        let trimmed: Vec<ReplicationFailure> = failures
            .into_iter()
            .take(self.max_failures_per_bucket)
            .collect();
        self.cache
            .lock()
            .insert(bucket.to_string(), trimmed.clone());
        self.schedule_persistence(bucket, Some(trimmed));
    }

    pub fn add(&self, bucket: &str, failure: ReplicationFailure) {
        self.mutate(bucket, |failures| {
            if let Some(existing) = failures
                .iter_mut()
                .find(|f| f.object_key == failure.object_key)
            {
                let action_changed = existing.action != failure.action;
                existing.failure_count += 1;
                existing.timestamp = failure.timestamp;
                existing.error_message = failure.error_message.clone();
                existing.last_error_code = failure.last_error_code.clone();
                existing.action = failure.action.clone();
                existing.permanent = failure.permanent;
                if failure.pending_upload_id.is_some() {
                    existing.pending_upload_id = failure.pending_upload_id.clone();
                    existing.pending_source_size = failure.pending_source_size;
                    existing.pending_source_etag = failure.pending_source_etag.clone();
                    existing.pending_part_size = failure.pending_part_size;
                } else if action_changed || failure.action == "delete" {
                    existing.pending_upload_id = None;
                    existing.pending_source_size = None;
                    existing.pending_source_etag = None;
                    existing.pending_part_size = None;
                }
            } else {
                failures.insert(0, failure);
            }
            (true, ())
        });
    }

    pub fn record_queued_delete(&self, bucket: &str, object_key: &str) {
        self.mutate(bucket, |failures| {
            if let Some(existing) = failures
                .iter_mut()
                .find(|failure| failure.object_key == object_key)
            {
                existing.timestamp = now_secs();
                existing.error_message = "replication delete queued".to_string();
                existing.action = "delete".to_string();
                existing.last_error_code = Some("ReplicationQueued".to_string());
                existing.permanent = false;
                existing.pending_upload_id = None;
                existing.pending_source_size = None;
                existing.pending_source_etag = None;
                existing.pending_part_size = None;
            } else {
                failures.insert(
                    0,
                    ReplicationFailure {
                        object_key: object_key.to_string(),
                        error_message: "replication delete queued".to_string(),
                        timestamp: now_secs(),
                        failure_count: 0,
                        bucket_name: bucket.to_string(),
                        action: "delete".to_string(),
                        last_error_code: Some("ReplicationQueued".to_string()),
                        pending_upload_id: None,
                        pending_source_size: None,
                        pending_source_etag: None,
                        pending_part_size: None,
                        permanent: false,
                    },
                );
            }
            (true, ())
        });
    }

    pub fn clear_pending_mpu(&self, bucket: &str, object_key: &str) -> bool {
        self.mutate(bucket, |failures| {
            let mut changed = false;
            for f in failures.iter_mut() {
                if f.object_key == object_key
                    && (f.pending_upload_id.is_some()
                        || f.pending_source_size.is_some()
                        || f.pending_source_etag.is_some()
                        || f.pending_part_size.is_some())
                {
                    f.pending_upload_id = None;
                    f.pending_source_size = None;
                    f.pending_source_etag = None;
                    f.pending_part_size = None;
                    changed = true;
                }
            }
            (changed, changed)
        })
    }

    pub fn remove(&self, bucket: &str, object_key: &str) -> bool {
        self.mutate(bucket, |failures| {
            let before = failures.len();
            failures.retain(|f| f.object_key != object_key);
            let changed = failures.len() != before;
            (changed, changed)
        })
    }

    pub fn remove_for_action(&self, bucket: &str, object_key: &str, action: &str) -> bool {
        self.mutate(bucket, |failures| {
            let before = failures.len();
            failures.retain(|f| !(f.object_key == object_key && f.action == action));
            let changed = failures.len() != before;
            (changed, changed)
        })
    }

    pub fn clear(&self, bucket: &str) {
        self.cache.lock().insert(bucket.to_string(), Vec::new());
        self.schedule_persistence(bucket, None);
    }

    pub fn get(&self, bucket: &str, object_key: &str) -> Option<ReplicationFailure> {
        self.load(bucket)
            .into_iter()
            .find(|f| f.object_key == object_key)
    }

    pub fn count(&self, bucket: &str) -> usize {
        self.load(bucket).len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchRunKind {
    ResumeAll,
    RetryAll,
}

impl BatchRunKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BatchRunKind::ResumeAll => "resume_all",
            BatchRunKind::RetryAll => "retry_all",
        }
    }
}

pub struct BatchRun {
    pub run_id: String,
    pub bucket: String,
    pub kind: BatchRunKind,
    pub started_at: f64,
    pub enumeration_done: AtomicBool,
    pub total_queued: AtomicUsize,
    pub completed: AtomicUsize,
    pub failed: AtomicUsize,
    pub in_flight: AtomicUsize,
    pub last_object: Mutex<Option<String>>,
    pub finished_at: Mutex<Option<f64>>,
}

impl BatchRun {
    fn new(bucket: String, kind: BatchRunKind) -> Self {
        Self {
            run_id: uuid::Uuid::new_v4().to_string(),
            bucket,
            kind,
            started_at: now_secs(),
            enumeration_done: AtomicBool::new(false),
            total_queued: AtomicUsize::new(0),
            completed: AtomicUsize::new(0),
            failed: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            last_object: Mutex::new(None),
            finished_at: Mutex::new(None),
        }
    }

    pub fn is_finished(&self) -> bool {
        self.enumeration_done.load(Ordering::Acquire)
            && self.in_flight.load(Ordering::Acquire) == 0
            && self.completed.load(Ordering::Acquire) + self.failed.load(Ordering::Acquire)
                >= self.total_queued.load(Ordering::Acquire)
    }
}

const SSE_C_KEY_MD5_METADATA: &str = "x-amz-server-side-encryption-customer-key-MD5";

struct EncryptedSourceRefusal {
    reason: String,
    retryable: bool,
}

impl EncryptedSourceRefusal {
    fn permanent(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            retryable: false,
        }
    }

    fn retryable(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            retryable: true,
        }
    }
}

struct TmpFileGuard(Option<PathBuf>);

type ReplicationReadStream = std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Sync>>;

impl Drop for TmpFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[derive(Clone)]
enum ReplicationSource {
    File(PathBuf),
    Segments {
        paths: myfsio_storage::segments::SegmentPaths,
        total: u64,
    },
}

impl ReplicationSource {
    fn len(&self) -> u64 {
        match self {
            Self::File(path) => std::fs::metadata(path)
                .map(|metadata| metadata.len())
                .unwrap_or(0),
            Self::Segments { total, .. } => *total,
        }
    }

    fn display(&self) -> String {
        match self {
            Self::File(path) => path.display().to_string(),
            Self::Segments { .. } => "linked segment snapshot".to_string(),
        }
    }

    async fn open_range(&self, offset: u64, length: u64) -> std::io::Result<ReplicationReadStream> {
        match self {
            Self::File(path) => {
                use tokio::io::{AsyncReadExt, AsyncSeekExt};
                let mut file = tokio::fs::File::open(path).await?;
                if offset > 0 {
                    file.seek(std::io::SeekFrom::Start(offset)).await?;
                }
                Ok(Box::pin(file.take(length)))
            }
            Self::Segments { paths, .. } => Ok(Box::pin(
                myfsio_storage::segments::LazySegmentRangeReader::open(
                    paths.clone(),
                    offset,
                    length,
                )
                .await?,
            )),
        }
    }
}

struct OutstandingLedgerGuard {
    manager: Arc<ReplicationManager>,
    bucket: String,
    identity: LedgerKey,
}

impl Drop for OutstandingLedgerGuard {
    fn drop(&mut self) {
        self.manager
            .release_outstanding(&self.bucket, &self.identity);
    }
}

struct InFlightGuard {
    run: Option<Arc<BatchRun>>,
    manager: Option<Arc<ReplicationManager>>,
    live_in_flight: Arc<AtomicUsize>,
    live_replicated_total: Arc<AtomicU64>,
    live_failed_total: Arc<AtomicU64>,
    outcome: ReplicateOutcome,
}

impl InFlightGuard {
    fn enter(
        run: Option<Arc<BatchRun>>,
        manager: Option<Arc<ReplicationManager>>,
        live_in_flight: Arc<AtomicUsize>,
        live_replicated_total: Arc<AtomicU64>,
        live_failed_total: Arc<AtomicU64>,
    ) -> Self {
        live_in_flight.fetch_add(1, Ordering::Relaxed);
        if let Some(run) = run.as_ref() {
            run.in_flight.fetch_add(1, Ordering::Relaxed);
        }
        Self {
            run,
            manager,
            live_in_flight,
            live_replicated_total,
            live_failed_total,
            outcome: ReplicateOutcome::Failed,
        }
    }

    fn complete(&mut self, outcome: ReplicateOutcome) {
        self.outcome = outcome;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Some(run) = self.run.as_ref() {
            run.in_flight.fetch_sub(1, Ordering::Relaxed);
        }
        self.live_in_flight.fetch_sub(1, Ordering::Relaxed);
        match self.outcome {
            ReplicateOutcome::Succeeded | ReplicateOutcome::Skipped => {
                if let Some(run) = self.run.as_ref() {
                    run.completed.fetch_add(1, Ordering::Relaxed);
                }
                self.live_replicated_total.fetch_add(1, Ordering::Relaxed);
            }
            ReplicateOutcome::Failed => {
                if let Some(run) = self.run.as_ref() {
                    run.failed.fetch_add(1, Ordering::Relaxed);
                }
                self.live_failed_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let (Some(manager), Some(run)) = (self.manager.as_ref(), self.run.as_ref()) {
            manager.maybe_finalize_run(run);
        }
    }
}

#[derive(Debug, Clone)]
pub struct RetryAllResult {
    pub run_id: Option<String>,
    pub submitted: usize,
    pub skipped: usize,
    pub conflict: Option<BatchRunKind>,
}

#[derive(Debug, Clone)]
pub enum ScheduleRunOutcome {
    Started {
        run_id: String,
    },
    AlreadyRunning {
        run_id: String,
    },
    Conflict {
        existing_run_id: String,
        existing_kind: BatchRunKind,
    },
}

enum InternalStartRun {
    Started(Arc<BatchRun>),
    AlreadyRunning(String),
    Conflict {
        existing_run_id: String,
        existing_kind: BatchRunKind,
    },
}

#[derive(Debug, Clone)]
pub struct HealerStatus {
    pub running: bool,
    pub last_pass_at: Option<f64>,
    pub last_pass_healed: usize,
    pub last_pass_skipped: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplicateOutcome {
    Succeeded,
    Skipped,
    Failed,
}

type StatusLocksMap = Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>;

struct StatusLockHandle {
    map: StatusLocksMap,
    key: String,
    lock: Arc<tokio::sync::Mutex<()>>,
}

impl Drop for StatusLockHandle {
    fn drop(&mut self) {
        let mut guard = self.map.lock();
        if let Some(existing) = guard.get(&self.key) {
            if Arc::ptr_eq(existing, &self.lock) && Arc::strong_count(&self.lock) <= 2 {
                guard.remove(&self.key);
            }
        }
    }
}

struct ReplicationWork {
    bucket: String,
    key: String,
    action: String,
    rule: ReplicationRule,
    connection: RemoteConnection,
    run: Option<Arc<BatchRun>>,
    ledger_identity: LedgerKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicationTriggerOutcome {
    NotApplicable,
    Enqueued,
    Failed,
}

pub struct ReplicationManager {
    storage: Arc<FsStorageBackend>,
    connections: Arc<ConnectionStore>,
    site_registry: Option<Arc<SiteRegistry>>,
    rules: Arc<ReplicationRuleStore>,
    client_options: ClientOptions,
    streaming_threshold_bytes: u64,
    part_stall_timeout: Duration,
    pub failures: Arc<ReplicationFailureStore>,
    work_sender: mpsc::Sender<ReplicationWork>,
    work_receiver: Mutex<Option<mpsc::Receiver<ReplicationWork>>>,
    worker_count: usize,
    workers_started: AtomicBool,
    queue_depth: Arc<AtomicUsize>,
    queue_overflow_total: Arc<AtomicU64>,
    allow_internal_endpoints: bool,
    http_client: aws_smithy_runtime_api::client::http::SharedHttpClient,
    status_locks_handle: StatusLocksMap,
    active_runs: Arc<Mutex<HashMap<String, Arc<BatchRun>>>>,
    last_runs: Arc<Mutex<HashMap<String, Arc<BatchRun>>>>,
    live_in_flight: Arc<AtomicUsize>,
    live_replicated_total: Arc<AtomicU64>,
    live_failed_total: Arc<AtomicU64>,
    ledger: Arc<ReplicationLedger>,
    outstanding_ledger_work: Mutex<HashMap<(String, LedgerKey), usize>>,
    recovery_scan_ops: AtomicU64,
    #[cfg(test)]
    skip_next_ledger_ack: AtomicBool,
    full_reconcile_interval: Option<Duration>,
    last_full_reconcile: Mutex<Option<SystemTime>>,
    healer_running: Arc<AtomicBool>,
    healer_last_pass_at: Arc<Mutex<Option<f64>>>,
    healer_last_pass_healed: Arc<AtomicUsize>,
    healer_last_pass_skipped: Arc<AtomicUsize>,
    encryption: Option<Arc<myfsio_crypto::encryption::EncryptionService>>,
}

impl ReplicationManager {
    pub fn new(
        storage: Arc<FsStorageBackend>,
        connections: Arc<ConnectionStore>,
        site_registry: Option<Arc<SiteRegistry>>,
        storage_root: &Path,
        connect_timeout: Duration,
        read_timeout: Duration,
        max_retries: u32,
        streaming_threshold_bytes: u64,
        max_failures_per_bucket: usize,
        allow_internal_endpoints: bool,
        part_stall_timeout: Duration,
        replication_concurrency: usize,
        replication_queue_capacity: usize,
        full_reconcile_interval: Option<Duration>,
        encryption: Option<Arc<myfsio_crypto::encryption::EncryptionService>>,
    ) -> Self {
        let rules_path = storage_root
            .join(".myfsio.sys")
            .join("config")
            .join("replication_rules.json");
        let rules = Arc::new(ReplicationRuleStore::open(rules_path));
        let failures = Arc::new(ReplicationFailureStore::new(
            storage_root.to_path_buf(),
            max_failures_per_bucket,
        ));
        let client_options = ClientOptions {
            connect_timeout,
            read_timeout,
            max_attempts: max_retries,
        };
        let http_client = crate::services::safe_http_client::build(allow_internal_endpoints);
        let worker_count = replication_concurrency.max(1);
        let (work_sender, work_receiver) = mpsc::channel(replication_queue_capacity.max(1));
        Self {
            storage,
            connections,
            site_registry,
            rules,
            client_options,
            streaming_threshold_bytes,
            part_stall_timeout,
            failures,
            work_sender,
            work_receiver: Mutex::new(Some(work_receiver)),
            worker_count,
            workers_started: AtomicBool::new(false),
            queue_depth: Arc::new(AtomicUsize::new(0)),
            queue_overflow_total: Arc::new(AtomicU64::new(0)),
            allow_internal_endpoints,
            http_client,
            status_locks_handle: Arc::new(Mutex::new(HashMap::new())),
            active_runs: Arc::new(Mutex::new(HashMap::new())),
            last_runs: Arc::new(Mutex::new(HashMap::new())),
            live_in_flight: Arc::new(AtomicUsize::new(0)),
            live_replicated_total: Arc::new(AtomicU64::new(0)),
            live_failed_total: Arc::new(AtomicU64::new(0)),
            ledger: Arc::new(ReplicationLedger::new(storage_root.to_path_buf())),
            outstanding_ledger_work: Mutex::new(HashMap::new()),
            recovery_scan_ops: AtomicU64::new(0),
            #[cfg(test)]
            skip_next_ledger_ack: AtomicBool::new(false),
            full_reconcile_interval,
            last_full_reconcile: Mutex::new(full_reconcile_interval.map(|_| SystemTime::now())),
            healer_running: Arc::new(AtomicBool::new(false)),
            healer_last_pass_at: Arc::new(Mutex::new(None)),
            healer_last_pass_healed: Arc::new(AtomicUsize::new(0)),
            healer_last_pass_skipped: Arc::new(AtomicUsize::new(0)),
            encryption,
        }
    }

    pub fn start_workers(self: Arc<Self>) {
        if self.workers_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let receiver = self
            .work_receiver
            .lock()
            .take()
            .expect("replication workers already started");
        let receiver = Arc::new(tokio::sync::Mutex::new(receiver));
        for _ in 0..self.worker_count {
            let manager = self.clone();
            let receiver = receiver.clone();
            tokio::spawn(async move {
                loop {
                    let work = {
                        let mut receiver = receiver.lock().await;
                        receiver.recv().await
                    };
                    let Some(work) = work else {
                        break;
                    };
                    manager.queue_depth.fetch_sub(1, Ordering::Relaxed);
                    manager.clone().execute_work(work).await;
                }
            });
        }
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            self.initialize_pending_ledgers().await;
        });
    }

    async fn execute_work(self: Arc<Self>, work: ReplicationWork) {
        let mut guard = InFlightGuard::enter(
            work.run.clone(),
            work.run.as_ref().map(|_| self.clone()),
            self.live_in_flight.clone(),
            self.live_replicated_total.clone(),
            self.live_failed_total.clone(),
        );
        let rule_still_active = self.get_rule(&work.bucket).is_some_and(|current| {
            current.enabled && replication_rule_id(&current) == replication_rule_id(&work.rule)
        });
        let _outstanding = OutstandingLedgerGuard {
            manager: self.clone(),
            bucket: work.bucket.clone(),
            identity: work.ledger_identity.clone(),
        };
        let outcome = if rule_still_active {
            self.replicate_task(
                &work.bucket,
                &work.key,
                &work.rule,
                &work.connection,
                &work.action,
                &work.ledger_identity,
            )
            .await
        } else {
            tracing::debug!(
                "Replication skipped for {}/{}: rule removed, disabled or replaced while queued",
                work.bucket,
                work.key
            );
            ReplicateOutcome::Skipped
        };
        if let Some(run) = work.run.as_ref() {
            *run.last_object.lock() = Some(work.key);
        }
        guard.complete(outcome);
    }

    fn reserve_outstanding(
        &self,
        bucket: &str,
        identity: &LedgerKey,
        skip_if_outstanding: bool,
    ) -> bool {
        let mut outstanding = self.outstanding_ledger_work.lock();
        let count = outstanding
            .entry((bucket.to_string(), identity.clone()))
            .or_insert(0);
        if skip_if_outstanding && *count > 0 {
            return false;
        }
        *count += 1;
        true
    }

    #[cfg(test)]
    fn ledger_work_outstanding(&self, bucket: &str, identity: &LedgerKey) -> bool {
        self.outstanding_ledger_work
            .lock()
            .contains_key(&(bucket.to_string(), identity.clone()))
    }

    fn release_outstanding(&self, bucket: &str, identity: &LedgerKey) {
        let mut outstanding = self.outstanding_ledger_work.lock();
        let token = (bucket.to_string(), identity.clone());
        if let Some(count) = outstanding.get_mut(&token) {
            *count -= 1;
            if *count == 0 {
                outstanding.remove(&token);
            }
        }
    }

    fn enqueue_work(&self, work: ReplicationWork) -> bool {
        self.reserve_outstanding(&work.bucket, &work.ledger_identity, false);
        self.send_reserved_work(work)
    }

    fn enqueue_work_if_not_outstanding(&self, work: ReplicationWork) -> bool {
        if !self.reserve_outstanding(&work.bucket, &work.ledger_identity, true) {
            return false;
        }
        self.send_reserved_work(work)
    }

    fn send_reserved_work(&self, work: ReplicationWork) -> bool {
        self.queue_depth.fetch_add(1, Ordering::Relaxed);
        match self.work_sender.try_send(work) {
            Ok(()) => true,
            Err(TrySendError::Full(work)) | Err(TrySendError::Closed(work)) => {
                self.release_outstanding(&work.bucket, &work.ledger_identity);
                self.queue_depth.fetch_sub(1, Ordering::Relaxed);
                self.queue_overflow_total.fetch_add(1, Ordering::Relaxed);
                self.record_queue_overflow(work);
                false
            }
        }
    }

    fn record_queue_overflow(&self, work: ReplicationWork) {
        self.failures.add(
            &work.bucket,
            ReplicationFailure {
                object_key: work.key.clone(),
                error_message: "replication work queue is full".to_string(),
                timestamp: now_secs(),
                failure_count: 1,
                bucket_name: work.bucket.clone(),
                action: work.action,
                last_error_code: Some("ReplicationQueueFull".to_string()),
                pending_upload_id: None,
                pending_source_size: None,
                pending_source_etag: None,
                pending_part_size: None,
                permanent: false,
            },
        );
        if let Some(run) = work.run {
            *run.last_object.lock() = Some(work.key);
            run.failed.fetch_add(1, Ordering::Relaxed);
            self.maybe_finalize_run(&run);
        }
    }

    async fn initialize_pending_ledgers(&self) {
        let active_rules: HashMap<String, ReplicationRule> = self
            .list_rules()
            .into_iter()
            .filter(|rule| rule.enabled)
            .map(|rule| (rule.bucket_name.clone(), rule))
            .collect();
        for bucket in self.ledger.buckets_with_state() {
            if active_rules.contains_key(&bucket) {
                continue;
            }
            if let Err(error) = self.ledger.load(&bucket, None) {
                tracing::warn!(
                    "Failed to prune replication ledger for removed rule {}: {}",
                    bucket,
                    error
                );
                if let Err(reset_error) = self.ledger.reset(&bucket) {
                    tracing::error!(
                        "Failed to reset replication ledger for removed rule {}: {}",
                        bucket,
                        reset_error
                    );
                }
            }
        }
        for rule in active_rules.into_values() {
            self.load_or_recover_and_enqueue(&rule).await;
        }
    }

    async fn load_or_recover_and_enqueue(&self, rule: &ReplicationRule) {
        let rule_id = replication_rule_id(rule);
        let entries = match self.ledger.load(&rule.bucket_name, Some(&rule_id)) {
            Ok(LoadResult::Loaded(entries)) => entries,
            Ok(LoadResult::Missing) => {
                tracing::info!(
                    "Migrating pre-ledger replication state for {}",
                    rule.bucket_name
                );
                self.rebuild_ledger_from_sidecars(rule).await
            }
            Err(error) => {
                tracing::warn!(
                    "Replication ledger for {} is unreadable; rebuilding from sidecars: {}",
                    rule.bucket_name,
                    error
                );
                self.rebuild_ledger_from_sidecars(rule).await
            }
        };
        self.enqueue_ledger_entries(rule, entries).await;
    }

    async fn rebuild_ledger_from_sidecars(&self, rule: &ReplicationRule) -> Vec<LedgerEntry> {
        let lock_key = format!("replication-ledger:{}", rule.bucket_name);
        let handle = self.status_lock_for(&lock_key);
        let _guard = handle.lock.lock().await;
        self.rebuild_ledger_from_sidecars_locked(rule).await
    }

    async fn rebuild_ledger_from_sidecars_locked(
        &self,
        rule: &ReplicationRule,
    ) -> Vec<LedgerEntry> {
        let identities = self.scan_pending_puts(rule).await;
        match self.ledger.replace(&rule.bucket_name, identities) {
            Ok(entries) => {
                for entry in &entries {
                    if entry.identity.kind == ReplicationOpKind::Put {
                        self.set_replication_status(
                            &rule.bucket_name,
                            &entry.identity.key,
                            REPLICATION_STATUS_PENDING,
                        )
                        .await;
                    }
                }
                entries
            }
            Err(error) => {
                tracing::error!(
                    "Failed to rebuild replication ledger for {}: {}",
                    rule.bucket_name,
                    error
                );
                Vec::new()
            }
        }
    }

    async fn scan_pending_puts(&self, rule: &ReplicationRule) -> Vec<LedgerKey> {
        let rule_id = replication_rule_id(rule);
        let mut identities = Vec::new();
        let mut continuation_token = None;
        loop {
            self.recovery_scan_ops.fetch_add(1, Ordering::Relaxed);
            let page = match self
                .storage
                .list_objects(
                    &rule.bucket_name,
                    &ListParams {
                        max_keys: 1000,
                        continuation_token: continuation_token.clone(),
                        prefix: rule.filter_prefix.clone(),
                        start_after: None,
                    },
                )
                .await
            {
                Ok(page) => page,
                Err(error) => {
                    tracing::warn!(
                        "Replication recovery scan failed to list {}: {}",
                        rule.bucket_name,
                        error
                    );
                    break;
                }
            };
            let is_truncated = page.is_truncated;
            let next_token = page.next_continuation_token.clone();
            for object in page.objects {
                self.recovery_scan_ops.fetch_add(1, Ordering::Relaxed);
                let metadata = match self
                    .storage
                    .get_object_metadata(&rule.bucket_name, &object.key)
                    .await
                {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        tracing::debug!(
                            "Replication recovery scan skipped metadata for {}/{}: {}",
                            rule.bucket_name,
                            object.key,
                            error
                        );
                        continue;
                    }
                };
                let status = metadata.get(REPLICATION_STATUS_KEY);
                if status.is_some_and(|status| status != REPLICATION_STATUS_PENDING) {
                    continue;
                }
                identities.push(LedgerKey {
                    rule_id: rule_id.clone(),
                    key: object.key,
                    generation: replication_generation(&metadata),
                    kind: ReplicationOpKind::Put,
                });
            }
            if !is_truncated {
                break;
            }
            continuation_token = next_token;
            if continuation_token.is_none() {
                break;
            }
        }
        identities
    }

    async fn enqueue_ledger_entries(&self, rule: &ReplicationRule, entries: Vec<LedgerEntry>) {
        let Some(connection) = self.connections.get(&rule.target_connection_id) else {
            return;
        };
        for entry in entries {
            self.enqueue_work_if_not_outstanding(ReplicationWork {
                bucket: rule.bucket_name.clone(),
                key: entry.identity.key.clone(),
                action: entry.identity.kind.action().to_string(),
                rule: rule.clone(),
                connection: connection.clone(),
                run: None,
                ledger_identity: entry.identity,
            });
            tokio::task::yield_now().await;
        }
    }

    async fn process_pending_ledger(&self) {
        for rule in self.list_rules().into_iter().filter(|rule| rule.enabled) {
            let rule_id = replication_rule_id(&rule);
            let mut entries = match self.ledger.load(&rule.bucket_name, Some(&rule_id)) {
                Ok(LoadResult::Loaded(entries)) => entries,
                Ok(LoadResult::Missing) | Err(_) => self.rebuild_ledger_from_sidecars(&rule).await,
            };
            let failures = self.failures.load(&rule.bucket_name);
            entries.retain(|entry| {
                !failures
                    .iter()
                    .any(|failure| failure.object_key == entry.identity.key)
            });
            self.enqueue_ledger_entries(&rule, entries).await;
        }
    }

    async fn run_full_reconcile_if_due(&self) {
        let Some(interval) = self.full_reconcile_interval else {
            return;
        };
        let now = SystemTime::now();
        let due = self
            .last_full_reconcile
            .lock()
            .is_none_or(|last| now.duration_since(last).unwrap_or_default() >= interval);
        if !due {
            return;
        }
        *self.last_full_reconcile.lock() = Some(now);
        for rule in self.list_rules().into_iter().filter(|rule| rule.enabled) {
            let identities = self.scan_pending_puts(&rule).await;
            let mut entries = Vec::new();
            for identity in identities {
                match self.ledger.append(&rule.bucket_name, identity) {
                    Ok(entry) => {
                        self.set_replication_status(
                            &rule.bucket_name,
                            &entry.identity.key,
                            REPLICATION_STATUS_PENDING,
                        )
                        .await;
                        entries.push(entry);
                    }
                    Err(error) => {
                        tracing::warn!(
                            "Replication consistency pass could not append ledger entry for {}: {}",
                            rule.bucket_name,
                            error
                        );
                        break;
                    }
                }
            }
            self.enqueue_ledger_entries(&rule, entries).await;
        }
    }

    pub fn site_registry(&self) -> Option<Arc<SiteRegistry>> {
        self.site_registry.clone()
    }

    pub(crate) async fn endpoint_allowed(&self, endpoint: &str) -> Result<(), String> {
        if self.allow_internal_endpoints {
            return Ok(());
        }
        crate::services::endpoint_guard::guard_external_endpoint_async(endpoint).await
    }

    pub(crate) fn http_client(&self) -> aws_smithy_runtime_api::client::http::SharedHttpClient {
        self.http_client.clone()
    }

    pub fn reload_rules(&self) {
        self.rules.reload();
        self.prune_ledgers_for_current_rules();
    }

    pub fn list_rules(&self) -> Vec<ReplicationRule> {
        self.rules.snapshot().into_values().collect()
    }

    fn replication_tmp_dir(&self) -> PathBuf {
        self.rules
            .path()
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(".myfsio.sys"))
            .join("tmp")
    }

    async fn decrypt_source_for_replication(
        &self,
        bucket: &str,
        object_key: &str,
        stored_meta: &HashMap<String, String>,
        enc_info: &myfsio_crypto::encryption::EncryptionMetadata,
        segmented: bool,
    ) -> Result<(ReplicationSource, TmpFileGuard), EncryptedSourceRefusal> {
        if stored_meta.contains_key(SSE_C_KEY_MD5_METADATA) {
            return Err(EncryptedSourceRefusal::permanent(
                "source object is encrypted with a customer-provided key; the server holds no \
                 key to decrypt it for replication",
            ));
        }
        if segmented {
            return Err(EncryptedSourceRefusal::permanent(
                "source object is encrypted and stored in the segments layout; replication \
                 cannot decrypt it",
            ));
        }
        let Some(enc_svc) = self.encryption.as_ref() else {
            return Err(EncryptedSourceRefusal::retryable(
                "source object is encrypted but server-side encryption is unavailable on this \
                 server",
            ));
        };
        let cipher_path = self
            .storage
            .get_object_path(bucket, object_key)
            .await
            .map_err(|e| {
                EncryptedSourceRefusal::retryable(format!("source object is not readable: {}", e))
            })?;
        let tmp_dir = self.replication_tmp_dir();
        tokio::fs::create_dir_all(&tmp_dir).await.map_err(|e| {
            EncryptedSourceRefusal::retryable(format!(
                "replication temp directory unavailable: {}",
                e
            ))
        })?;
        let plaintext_path = tmp_dir.join(format!("repl-dec-{}", uuid::Uuid::new_v4()));
        let guard = TmpFileGuard(Some(plaintext_path.clone()));
        enc_svc
            .decrypt_object(&cipher_path, &plaintext_path, enc_info, None)
            .await
            .map_err(|e| {
                EncryptedSourceRefusal::retryable(format!("source decryption failed: {}", e))
            })?;
        Ok((ReplicationSource::File(plaintext_path), guard))
    }

    pub fn get_rule(&self, bucket: &str) -> Option<ReplicationRule> {
        self.rules.get(bucket)
    }

    pub fn set_rule(&self, rule: ReplicationRule) -> Result<(), String> {
        if let Some(reason) = myfsio_storage::validation::bucket_name_rejection(&rule.bucket_name) {
            return Err(format!("Invalid source bucket name: {}", reason));
        }
        if !myfsio_storage::validation::is_safe_path_segment(&rule.target_bucket) {
            return Err(
                "Invalid target bucket name: must not be empty or contain path separators"
                    .to_string(),
            );
        }
        let bucket = rule.bucket_name.clone();
        let active_rule_id = rule.enabled.then(|| replication_rule_id(&rule));
        self.rules.insert(rule)?;
        match self.ledger.load(&bucket, active_rule_id.as_deref()) {
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(
                    "Failed to prune replication ledger after rule change for {}: {}",
                    bucket,
                    error
                );
                if active_rule_id.is_none() {
                    if let Err(reset_error) = self.ledger.reset(&bucket) {
                        tracing::error!(
                            "Failed to reset disabled replication ledger for {}: {}",
                            bucket,
                            reset_error
                        );
                    }
                }
            }
        }
        Ok(())
    }

    pub fn delete_rule(&self, bucket: &str) -> Result<(), String> {
        self.rules.remove(bucket)?;
        if myfsio_storage::validation::bucket_name_rejection(bucket).is_some() {
            return Ok(());
        }
        if let Err(error) = self.ledger.reset(bucket) {
            tracing::error!(
                "Failed to clear replication ledger after deleting rule for {}: {}",
                bucket,
                error
            );
        }
        Ok(())
    }

    fn prune_ledgers_for_current_rules(&self) {
        let rules = self.rules.snapshot();
        for bucket in self.ledger.buckets_with_state() {
            let active_rule_id = rules
                .get(&bucket)
                .filter(|rule| rule.enabled)
                .map(replication_rule_id);
            if let Err(error) = self.ledger.load(&bucket, active_rule_id.as_deref()) {
                tracing::warn!(
                    "Failed to prune reloaded replication ledger for {}: {}",
                    bucket,
                    error
                );
                if active_rule_id.is_none() {
                    let _ = self.ledger.reset(&bucket);
                }
            }
        }
    }

    pub fn save_rules(&self) -> Result<(), String> {
        self.rules.save()
    }

    fn status_lock_for(&self, lock_key: &str) -> StatusLockHandle {
        let lock = {
            let mut guard = self.status_locks_handle.lock();
            guard
                .entry(lock_key.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        StatusLockHandle {
            map: self.status_locks_handle.clone(),
            key: lock_key.to_string(),
            lock,
        }
    }

    async fn set_replication_status(&self, bucket: &str, key: &str, status: &str) -> bool {
        let lock_key = format!("{}/{}", bucket, key);
        let handle = self.status_lock_for(&lock_key);
        let _guard = handle.lock.lock().await;
        let mut meta = match self.storage.get_object_metadata(bucket, key).await {
            Ok(m) => m,
            Err(_) => return false,
        };
        if meta.get(REPLICATION_STATUS_KEY).map(|s| s.as_str()) == Some(status) {
            return true;
        }
        meta.insert(REPLICATION_STATUS_KEY.to_string(), status.to_string());
        meta.insert(
            REPLICATION_STATUS_AT_KEY.to_string(),
            format!("{:.3}", now_secs()),
        );
        if let Err(e) = self.storage.put_object_metadata(bucket, key, &meta).await {
            tracing::debug!(
                "Failed to record replication status for {}/{}: {}",
                bucket,
                key,
                e
            );
            return false;
        }
        true
    }

    async fn update_last_sync(&self, bucket: &str, key: &str) {
        let recorded = self
            .rules
            .record_progress(bucket, |rule| {
                rule.stats.last_sync_at = Some(now_secs());
                rule.stats.last_sync_key = Some(key.to_string());
            })
            .await;
        if let Err(error) = recorded {
            tracing::error!("{}", error);
        }
    }

    pub async fn trigger(
        self: Arc<Self>,
        bucket: String,
        key: String,
        action: String,
        generation: Option<String>,
    ) -> ReplicationTriggerOutcome {
        let rule = match self.get_rule(&bucket) {
            Some(r) if r.enabled => r,
            _ => return ReplicationTriggerOutcome::NotApplicable,
        };
        let kind = op_kind_for_action(&action);
        if !rule_covers(&rule, &key, kind) {
            return ReplicationTriggerOutcome::NotApplicable;
        }
        let connection = match self.connections.get(&rule.target_connection_id) {
            Some(c) => c,
            None => {
                tracing::warn!(
                    "Replication skipped for {}/{}: connection {} not found",
                    bucket,
                    key,
                    rule.target_connection_id
                );
                return ReplicationTriggerOutcome::Failed;
            }
        };
        let Some(entry) = self
            .prepare_ledger_entry(&bucket, &key, &rule, kind, generation)
            .await
        else {
            return ReplicationTriggerOutcome::Failed;
        };
        if kind != ReplicationOpKind::Put {
            self.failures.record_queued_delete(&bucket, &key);
        }
        self.enqueue_work(ReplicationWork {
            bucket,
            key,
            action: kind.action().to_string(),
            rule,
            connection,
            run: None,
            ledger_identity: entry.identity,
        });
        ReplicationTriggerOutcome::Enqueued
    }

    async fn prepare_ledger_entry(
        &self,
        bucket: &str,
        key: &str,
        rule: &ReplicationRule,
        kind: ReplicationOpKind,
        generation: Option<String>,
    ) -> Option<LedgerEntry> {
        let lock_key = format!("replication-ledger:{}", bucket);
        let handle = self.status_lock_for(&lock_key);
        let _guard = handle.lock.lock().await;
        let generation = match generation {
            Some(generation) if !generation.is_empty() => generation,
            _ if kind == ReplicationOpKind::Put => self
                .storage
                .get_object_metadata(bucket, key)
                .await
                .map(|metadata| replication_generation(&metadata))
                .unwrap_or_else(|_| format!("event-{}", now_micros())),
            _ => format!("event-{}", now_micros()),
        };
        let identity = LedgerKey {
            rule_id: replication_rule_id(rule),
            key: key.to_string(),
            generation,
            kind,
        };
        let entry = match self.ledger.append(bucket, identity.clone()) {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!(
                    "Replication ledger append failed for {}/{}; rebuilding: {}",
                    bucket,
                    key,
                    error
                );
                self.rebuild_ledger_from_sidecars_locked(rule).await;
                match self.ledger.append(bucket, identity) {
                    Ok(entry) => entry,
                    Err(retry_error) => {
                        tracing::error!(
                            "Replication ledger append retry failed for {}/{}: {}",
                            bucket,
                            key,
                            retry_error
                        );
                        return None;
                    }
                }
            }
        };
        if kind == ReplicationOpKind::Put {
            self.set_replication_status(bucket, key, REPLICATION_STATUS_PENDING)
                .await;
        }
        Some(entry)
    }

    async fn enqueue_for_run(
        self: Arc<Self>,
        run: Arc<BatchRun>,
        key: String,
        action: String,
        rule: ReplicationRule,
        connection: RemoteConnection,
    ) {
        let entry = if run.kind == BatchRunKind::RetryAll {
            self.pending_entry_for_action(&rule, &key, &action)
        } else {
            None
        };
        let entry = match entry {
            Some(entry) => entry,
            None => {
                let kind = match action.as_str() {
                    "delete-marker" => ReplicationOpKind::DeleteMarker,
                    "delete" => ReplicationOpKind::Delete,
                    _ => ReplicationOpKind::Put,
                };
                let Some(entry) = self
                    .prepare_ledger_entry(&run.bucket, &key, &rule, kind, None)
                    .await
                else {
                    run.failed.fetch_add(1, Ordering::Relaxed);
                    self.maybe_finalize_run(&run);
                    return;
                };
                entry
            }
        };
        self.enqueue_work(ReplicationWork {
            bucket: run.bucket.clone(),
            key,
            action: entry.identity.kind.action().to_string(),
            rule,
            connection,
            run: Some(run),
            ledger_identity: entry.identity,
        });
    }

    fn pending_entry_for_action(
        &self,
        rule: &ReplicationRule,
        key: &str,
        action: &str,
    ) -> Option<LedgerEntry> {
        let rule_id = replication_rule_id(rule);
        let LoadResult::Loaded(entries) =
            self.ledger.load(&rule.bucket_name, Some(&rule_id)).ok()?
        else {
            return None;
        };
        entries
            .into_iter()
            .find(|entry| entry.identity.key == key && entry.identity.kind.action() == action)
    }

    fn maybe_finalize_run(&self, run: &Arc<BatchRun>) {
        if !run.is_finished() {
            return;
        }
        {
            let mut finished_at = run.finished_at.lock();
            if finished_at.is_some() {
                return;
            }
            *finished_at = Some(now_secs());
        }
        let bucket = run.bucket.clone();
        let removed = {
            let mut active = self.active_runs.lock();
            active.remove(&bucket)
        };
        if let Some(removed_run) = removed {
            self.last_runs.lock().insert(bucket, removed_run);
        }
    }

    async fn sync_existing_objects_with_run(
        self: Arc<Self>,
        bucket: String,
        run: Arc<BatchRun>,
    ) -> usize {
        let rule = match self.get_rule(&bucket) {
            Some(r) if r.enabled => r,
            _ => {
                run.enumeration_done.store(true, Ordering::Release);
                self.maybe_finalize_run(&run);
                return 0;
            }
        };
        let connection = match self.connections.get(&rule.target_connection_id) {
            Some(c) => c,
            None => {
                tracing::warn!(
                    "Cannot replicate existing objects for {}: connection {} not found",
                    bucket,
                    rule.target_connection_id
                );
                run.enumeration_done.store(true, Ordering::Release);
                self.maybe_finalize_run(&run);
                return 0;
            }
        };
        if !self
            .check_target_bucket(&connection, &rule.target_bucket)
            .await
        {
            tracing::warn!(
                "Cannot replicate existing objects for {}: endpoint {} is unreachable",
                bucket,
                connection.endpoint_url
            );
            run.enumeration_done.store(true, Ordering::Release);
            self.maybe_finalize_run(&run);
            return 0;
        }

        let mut continuation_token: Option<String> = None;
        let mut submitted = 0usize;

        loop {
            let page = match self
                .storage
                .list_objects(
                    &bucket,
                    &ListParams {
                        max_keys: 1000,
                        continuation_token: continuation_token.clone(),
                        prefix: rule.filter_prefix.clone(),
                        start_after: None,
                    },
                )
                .await
            {
                Ok(page) => page,
                Err(err) => {
                    tracing::error!(
                        "Failed to list existing objects for replication in {}: {}",
                        bucket,
                        err
                    );
                    break;
                }
            };

            let next_token = page.next_continuation_token.clone();
            let is_truncated = page.is_truncated;

            run.total_queued
                .fetch_add(page.objects.len(), Ordering::Relaxed);
            for object in page.objects {
                submitted += 1;
                self.clone()
                    .enqueue_for_run(
                        run.clone(),
                        object.key,
                        "write".to_string(),
                        rule.clone(),
                        connection.clone(),
                    )
                    .await;
            }

            if !is_truncated {
                break;
            }

            continuation_token = next_token;
            if continuation_token.is_none() {
                break;
            }
        }

        run.enumeration_done.store(true, Ordering::Release);
        self.maybe_finalize_run(&run);
        submitted
    }

    fn try_start_run(&self, bucket: &str, kind: BatchRunKind) -> InternalStartRun {
        let mut active = self.active_runs.lock();
        if let Some(existing) = active.get(bucket) {
            if existing.kind == kind {
                return InternalStartRun::AlreadyRunning(existing.run_id.clone());
            }
            return InternalStartRun::Conflict {
                existing_run_id: existing.run_id.clone(),
                existing_kind: existing.kind,
            };
        }
        let run = Arc::new(BatchRun::new(bucket.to_string(), kind));
        active.insert(bucket.to_string(), run.clone());
        InternalStartRun::Started(run)
    }

    pub fn schedule_existing_objects_sync(self: Arc<Self>, bucket: String) -> ScheduleRunOutcome {
        let run = match self.try_start_run(&bucket, BatchRunKind::ResumeAll) {
            InternalStartRun::Started(run) => run,
            InternalStartRun::AlreadyRunning(run_id) => {
                return ScheduleRunOutcome::AlreadyRunning { run_id };
            }
            InternalStartRun::Conflict {
                existing_run_id,
                existing_kind,
            } => {
                return ScheduleRunOutcome::Conflict {
                    existing_run_id,
                    existing_kind,
                };
            }
        };
        let run_id = run.run_id.clone();
        let manager = self.clone();
        tokio::spawn(async move {
            let submitted = manager
                .sync_existing_objects_with_run(bucket.clone(), run)
                .await;
            if submitted > 0 {
                tracing::info!(
                    "Scheduled {} existing object(s) for replication in {}",
                    submitted,
                    bucket
                );
            }
        });
        ScheduleRunOutcome::Started { run_id }
    }

    async fn replicate_task(
        &self,
        bucket: &str,
        object_key: &str,
        rule: &ReplicationRule,
        conn: &RemoteConnection,
        action: &str,
        ledger_identity: &LedgerKey,
    ) -> ReplicateOutcome {
        if object_key.starts_with('/') || object_key.starts_with('\\') {
            tracing::error!("Invalid object key (path traversal): {}", object_key);
            return ReplicateOutcome::Failed;
        }

        if rule_requires_inbound_ak(&rule.mode) {
            if let Some(registry) = self.site_registry.as_ref() {
                if let Some(peer) = registry.find_peer_by_connection_id(&rule.target_connection_id)
                {
                    let ak_set = peer
                        .peer_inbound_access_key
                        .as_deref()
                        .map(|s| !s.is_empty())
                        .unwrap_or(false);
                    if !ak_set {
                        tracing::error!(
                            "Replication BLOCKED for {}/{}: bidirectional rule targets peer site '{}' but its peer_inbound_access_key is not configured. Refusing to push to avoid replication loop. Set the peer's inbound access key on /ui/sites before this rule can sync.",
                            bucket,
                            object_key,
                            peer.site_id
                        );
                        self.failures.add(
                            bucket,
                            ReplicationFailure {
                                object_key: object_key.to_string(),
                                error_message: format!(
                                    "bidirectional rule blocked: peer '{}' has no peer_inbound_access_key configured (would cause replication loop)",
                                    peer.site_id
                                ),
                                timestamp: now_secs(),
                                failure_count: 1,
                                bucket_name: bucket.to_string(),
                                action: action.to_string(),
                                last_error_code: Some("BidirectionalLoopGuard".to_string()),
                                pending_upload_id: None,
                                pending_source_size: None,
                                pending_source_etag: None,
                                pending_part_size: None,
                                permanent: false,
                            },
                        );
                        self.set_replication_status(bucket, object_key, REPLICATION_STATUS_FAILED)
                            .await;
                        return ReplicateOutcome::Failed;
                    }
                }
            }
        }

        if let Err(reason) = self.endpoint_allowed(&conn.endpoint_url).await {
            tracing::warn!(
                "Replication blocked for {}/{}: connection '{}' endpoint rejected ({}). Set ALLOW_INTERNAL_ENDPOINTS=true to allow.",
                bucket,
                object_key,
                conn.name,
                reason
            );
            self.failures.add(
                bucket,
                ReplicationFailure {
                    object_key: object_key.to_string(),
                    error_message: format!("endpoint rejected: {}", reason),
                    timestamp: now_secs(),
                    failure_count: 1,
                    bucket_name: bucket.to_string(),
                    action: action.to_string(),
                    last_error_code: Some("InternalEndpointBlocked".to_string()),
                    pending_upload_id: None,
                    pending_source_size: None,
                    pending_source_etag: None,
                    pending_part_size: None,
                    permanent: false,
                },
            );
            self.set_replication_status(bucket, object_key, REPLICATION_STATUS_FAILED)
                .await;
            return ReplicateOutcome::Failed;
        }

        let tuning = conn.resolved_tuning();
        let client = build_client(conn, &self.client_options, self.http_client.clone());

        if action == "delete" {
            match client
                .delete_object()
                .bucket(&rule.target_bucket)
                .key(object_key)
                .send()
                .await
            {
                Ok(_) => {
                    tracing::info!(
                        "Replicated DELETE {}/{} to {} ({})",
                        bucket,
                        object_key,
                        conn.name,
                        rule.target_bucket
                    );
                    self.update_last_sync(bucket, object_key).await;
                    self.failures.remove(bucket, object_key);
                    self.ack_ledger_entry(bucket, ledger_identity);
                    return ReplicateOutcome::Succeeded;
                }
                Err(err) => {
                    let code = sdk_error_code(&err);
                    tracing::error!(
                        "Replication DELETE failed {}/{}: {:?}",
                        bucket,
                        object_key,
                        err
                    );
                    self.failures.add(
                        bucket,
                        ReplicationFailure {
                            object_key: object_key.to_string(),
                            error_message: sdk_error_summary(&err),
                            timestamp: now_secs(),
                            failure_count: 1,
                            bucket_name: bucket.to_string(),
                            action: "delete".to_string(),
                            last_error_code: code,
                            pending_upload_id: None,
                            pending_source_size: None,
                            pending_source_etag: None,
                            pending_part_size: None,
                            permanent: false,
                        },
                    );
                    return ReplicateOutcome::Failed;
                }
            }
        }

        if let Ok(src_meta) = self.storage.get_object_metadata(bucket, object_key).await {
            if metadata_is_corrupted(&src_meta) {
                tracing::warn!(
                    "Replication skipped for {}/{}: source object is poisoned (corrupted)",
                    bucket,
                    object_key
                );
                self.ack_ledger_entry(bucket, ledger_identity);
                self.failures.remove_for_action(bucket, object_key, action);
                return ReplicateOutcome::Skipped;
            }
        }

        let stored_meta = self
            .storage
            .get_object_metadata(bucket, object_key)
            .await
            .unwrap_or_default();
        let segmented = stored_meta.contains_key(myfsio_storage::segments::META_KEY_SEGMENTS);
        let source_encryption =
            myfsio_crypto::encryption::EncryptionMetadata::from_metadata(&stored_meta);
        let (source, _materialized_guard) = if let Some(enc_info) = source_encryption {
            match self
                .decrypt_source_for_replication(
                    bucket,
                    object_key,
                    &stored_meta,
                    &enc_info,
                    segmented,
                )
                .await
            {
                Ok(pair) => pair,
                Err(refusal) => {
                    tracing::error!(
                        "Replication refused for {}/{}: {}",
                        bucket,
                        object_key,
                        refusal.reason
                    );
                    self.failures.add(
                        bucket,
                        ReplicationFailure {
                            object_key: object_key.to_string(),
                            error_message: refusal.reason,
                            timestamp: now_secs(),
                            failure_count: 1,
                            bucket_name: bucket.to_string(),
                            action: action.to_string(),
                            last_error_code: Some("EncryptedSourceUnsupported".to_string()),
                            pending_upload_id: None,
                            pending_source_size: None,
                            pending_source_etag: None,
                            pending_part_size: None,
                            permanent: !refusal.retryable,
                        },
                    );
                    self.set_replication_status(bucket, object_key, REPLICATION_STATUS_FAILED)
                        .await;
                    return ReplicateOutcome::Failed;
                }
            }
        } else if segmented {
            let snapshot_path = self
                .rules
                .path()
                .parent()
                .and_then(Path::parent)
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(".myfsio.sys"))
                .join("tmp")
                .join(format!("repl-src-{}", uuid::Uuid::new_v4()));
            match self
                .storage
                .snapshot_object_to_link(bucket, object_key, &snapshot_path)
                .await
            {
                Ok((_, SnapshotSource::Segments { source, total, .. })) => {
                    let paths = source.reopenable();
                    (
                        ReplicationSource::Segments { paths, total },
                        TmpFileGuard(None),
                    )
                }
                Ok((_, SnapshotSource::EagerSegments { .. })) | Err(_) => {
                    match self
                        .storage
                        .materialize_object_to_tmp(bucket, object_key)
                        .await
                    {
                        Ok(path) => {
                            let guard = TmpFileGuard(Some(path.clone()));
                            (ReplicationSource::File(path), guard)
                        }
                        Err(error) => {
                            tracing::error!(
                                "Failed to snapshot segmented source {}/{} for replication: {}",
                                bucket,
                                object_key,
                                error
                            );
                            return ReplicateOutcome::Failed;
                        }
                    }
                }
                Ok((_, SnapshotSource::LinkedFile(path))) => {
                    let guard = TmpFileGuard(Some(path.clone()));
                    (ReplicationSource::File(path), guard)
                }
            }
        } else {
            match self.storage.get_object_path(bucket, object_key).await {
                Ok(path) => (ReplicationSource::File(path), TmpFileGuard(None)),
                Err(
                    myfsio_storage::error::StorageError::ObjectNotFound { .. }
                    | myfsio_storage::error::StorageError::DeleteMarker { .. }
                    | myfsio_storage::error::StorageError::ObjectCorrupted { .. }
                    | myfsio_storage::error::StorageError::BucketNotFound(_),
                ) => {
                    tracing::warn!(
                        "Replication skipped for {}/{}: source object no longer exists",
                        bucket,
                        object_key
                    );
                    self.ack_ledger_entry(bucket, ledger_identity);
                    self.failures.remove_for_action(bucket, object_key, action);
                    return ReplicateOutcome::Skipped;
                }
                Err(error) => {
                    tracing::error!(
                        "Source object not readable: {}/{}: {}",
                        bucket,
                        object_key,
                        error
                    );
                    return ReplicateOutcome::Failed;
                }
            }
        };
        let file_size = source.len();
        let mut obj_meta = ReplicationObjectMeta::from_internal_metadata(&stored_meta);
        if obj_meta.content_type.is_none() {
            obj_meta.content_type = mime_guess::from_path(object_key)
                .first_raw()
                .map(|s| s.to_string());
        }
        if let Ok(tags) = self.storage.get_object_tags(bucket, object_key).await {
            if !tags.is_empty() {
                obj_meta.tagging_header = Some(
                    tags.iter()
                        .map(|t| {
                            format!(
                                "{}={}",
                                percent_encoding::utf8_percent_encode(
                                    &t.key,
                                    percent_encoding::NON_ALPHANUMERIC,
                                ),
                                percent_encoding::utf8_percent_encode(
                                    &t.value,
                                    percent_encoding::NON_ALPHANUMERIC,
                                ),
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("&"),
                );
            }
        }

        if action != "delete" {
            if let Some(local_etag) = stored_meta
                .get("__etag__")
                .map(|s| s.trim_matches('"').to_string())
                .filter(|s| !s.is_empty() && !s.contains('-'))
            {
                if let Ok(head) = client
                    .head_object()
                    .bucket(&rule.target_bucket)
                    .key(object_key)
                    .send()
                    .await
                {
                    let target_size = head.content_length().unwrap_or(-1);
                    let target_etag = head
                        .e_tag()
                        .map(|s| s.trim_matches('"').to_string())
                        .unwrap_or_default();
                    if target_size as u64 == file_size
                        && !target_etag.is_empty()
                        && !target_etag.contains('-')
                        && target_etag.eq_ignore_ascii_case(&local_etag)
                    {
                        tracing::debug!(
                            "Replication skipped {}/{} to {} ({}): target already up-to-date (etag match)",
                            bucket,
                            object_key,
                            conn.name,
                            rule.target_bucket
                        );
                        self.update_last_sync(bucket, object_key).await;
                        self.failures.remove(bucket, object_key);
                        if self
                            .set_replication_status(
                                bucket,
                                object_key,
                                REPLICATION_STATUS_COMPLETED,
                            )
                            .await
                        {
                            self.ack_ledger_entry(bucket, ledger_identity);
                        }
                        return ReplicateOutcome::Skipped;
                    }
                }
            }
        }

        self.set_replication_status(bucket, object_key, REPLICATION_STATUS_PENDING)
            .await;

        let source_etag: Option<String> = stored_meta
            .get("__etag__")
            .map(|s| s.trim_matches('"').to_string())
            .filter(|s| !s.is_empty());

        let resume = self
            .failures
            .get(bucket, object_key)
            .and_then(|f| f.pending_mpu_if_complete())
            .and_then(|pending| {
                if pending.matches_source(file_size, source_etag.as_deref()) {
                    Some(pending)
                } else {
                    tracing::info!(
                        "Discarding stale resume upload_id {} for {}/{}: source identity changed (saved size={}, etag={}; current size={}, etag={})",
                        pending.upload_id,
                        bucket,
                        object_key,
                        pending.source_size,
                        pending.source_etag,
                        file_size,
                        source_etag.as_deref().unwrap_or("<none>"),
                    );
                    self.failures.clear_pending_mpu(bucket, object_key);
                    None
                }
            });

        let upload_result = upload_object(
            &client,
            &rule.target_bucket,
            object_key,
            &source,
            file_size,
            self.streaming_threshold_bytes,
            Some(&obj_meta),
            &tuning,
            resume.as_ref(),
            source_etag.as_deref(),
            self.part_stall_timeout,
        )
        .await;

        let final_result = match upload_result {
            Err(err) if err.is_no_such_bucket => {
                tracing::info!(
                    "Target bucket {} not found, creating it",
                    rule.target_bucket
                );
                match client
                    .create_bucket()
                    .bucket(&rule.target_bucket)
                    .send()
                    .await
                {
                    Ok(_) | Err(_) => {
                        upload_object(
                            &client,
                            &rule.target_bucket,
                            object_key,
                            &source,
                            file_size,
                            self.streaming_threshold_bytes,
                            Some(&obj_meta),
                            &tuning,
                            None,
                            source_etag.as_deref(),
                            self.part_stall_timeout,
                        )
                        .await
                    }
                }
            }
            other => other,
        };

        match final_result {
            Ok(()) => {
                tracing::info!(
                    "Replicated {}/{} to {} ({})",
                    bucket,
                    object_key,
                    conn.name,
                    rule.target_bucket
                );
                self.update_last_sync(bucket, object_key).await;
                self.failures.remove(bucket, object_key);
                if self
                    .set_replication_status(bucket, object_key, REPLICATION_STATUS_COMPLETED)
                    .await
                {
                    self.ack_ledger_entry(bucket, ledger_identity);
                }
                ReplicateOutcome::Succeeded
            }
            Err(err) => {
                let code = err.code.clone();
                let clears_pending = err.clears_pending;
                let (
                    pending_upload_id,
                    pending_source_size,
                    pending_source_etag,
                    pending_part_size,
                ) = match err.pending_mpu.clone() {
                    Some(p) => (
                        Some(p.upload_id),
                        Some(p.source_size),
                        Some(p.source_etag),
                        Some(p.part_size),
                    ),
                    None => (None, None, None, None),
                };
                tracing::error!(
                    "Replication failed {}/{}: {}",
                    bucket,
                    object_key,
                    err.log_detail()
                );
                if clears_pending {
                    self.failures.clear_pending_mpu(bucket, object_key);
                }
                self.failures.add(
                    bucket,
                    ReplicationFailure {
                        object_key: object_key.to_string(),
                        error_message: err.message,
                        timestamp: now_secs(),
                        failure_count: 1,
                        bucket_name: bucket.to_string(),
                        action: action.to_string(),
                        last_error_code: code,
                        pending_upload_id,
                        pending_source_size,
                        pending_source_etag,
                        pending_part_size,
                        permanent: false,
                    },
                );
                self.set_replication_status(bucket, object_key, REPLICATION_STATUS_FAILED)
                    .await;
                ReplicateOutcome::Failed
            }
        }
    }

    fn ack_ledger_entry(&self, bucket: &str, identity: &LedgerKey) {
        #[cfg(test)]
        if self.skip_next_ledger_ack.swap(false, Ordering::AcqRel) {
            return;
        }
        if let Err(error) = self.ledger.ack(bucket, identity) {
            tracing::warn!(
                "Failed to acknowledge replication ledger entry for {}/{}: {}",
                bucket,
                identity.key,
                error
            );
        }
    }

    pub async fn check_endpoint(&self, conn: &RemoteConnection) -> bool {
        if let Err(reason) = self.endpoint_allowed(&conn.endpoint_url).await {
            tracing::warn!(
                "Endpoint health check blocked for connection '{}': {}",
                conn.name,
                reason
            );
            return false;
        }
        let client = build_health_client(conn, &self.client_options, self.http_client.clone());
        check_endpoint_health(&client).await
    }

    pub async fn check_target_bucket(&self, conn: &RemoteConnection, target_bucket: &str) -> bool {
        if let Err(reason) = self.endpoint_allowed(&conn.endpoint_url).await {
            tracing::warn!(
                "Target-bucket reachability check blocked for connection '{}': {}",
                conn.name,
                reason
            );
            return false;
        }
        let client = build_client(conn, &self.client_options, self.http_client.clone());
        check_target_bucket_reachable(&client, target_bucket).await
    }

    pub async fn retry_failed(&self, bucket: &str, object_key: &str) -> bool {
        let failure = match self.failures.get(bucket, object_key) {
            Some(f) => f,
            None => return false,
        };
        let rule = match self.get_rule(bucket) {
            Some(r) if r.enabled => r,
            _ => return false,
        };
        let conn = match self.connections.get(&rule.target_connection_id) {
            Some(c) => c,
            None => return false,
        };
        if !self.check_target_bucket(&conn, &rule.target_bucket).await {
            tracing::warn!(
                "Cannot retry {}/{}: endpoint {} is not reachable",
                bucket,
                object_key,
                conn.endpoint_url
            );
            return false;
        }
        let entry = match self.pending_entry_for_action(&rule, object_key, &failure.action) {
            Some(entry) => entry,
            None => {
                let kind = if failure.action == "delete" {
                    ReplicationOpKind::Delete
                } else {
                    ReplicationOpKind::Put
                };
                let Some(entry) = self
                    .prepare_ledger_entry(bucket, object_key, &rule, kind, None)
                    .await
                else {
                    return false;
                };
                entry
            }
        };
        self.replicate_task(
            bucket,
            object_key,
            &rule,
            &conn,
            &failure.action,
            &entry.identity,
        )
        .await
            != ReplicateOutcome::Failed
    }

    pub async fn retry_all(self: Arc<Self>, bucket: &str) -> RetryAllResult {
        let failures = self.failures.load(bucket);
        if failures.is_empty() {
            return RetryAllResult {
                run_id: None,
                submitted: 0,
                skipped: 0,
                conflict: None,
            };
        }
        let rule = match self.get_rule(bucket) {
            Some(r) if r.enabled => r,
            _ => {
                return RetryAllResult {
                    run_id: None,
                    submitted: 0,
                    skipped: failures.len(),
                    conflict: None,
                }
            }
        };
        let conn = match self.connections.get(&rule.target_connection_id) {
            Some(c) => c,
            None => {
                return RetryAllResult {
                    run_id: None,
                    submitted: 0,
                    skipped: failures.len(),
                    conflict: None,
                }
            }
        };
        if !self.check_target_bucket(&conn, &rule.target_bucket).await {
            tracing::warn!(
                "Cannot retry {} failure(s) in {}: endpoint {} is not reachable",
                failures.len(),
                bucket,
                conn.endpoint_url
            );
            return RetryAllResult {
                run_id: None,
                submitted: 0,
                skipped: failures.len(),
                conflict: None,
            };
        }

        let run = match self.try_start_run(bucket, BatchRunKind::RetryAll) {
            InternalStartRun::Started(run) => run,
            InternalStartRun::AlreadyRunning(run_id) => {
                return RetryAllResult {
                    run_id: Some(run_id),
                    submitted: 0,
                    skipped: failures.len(),
                    conflict: None,
                };
            }
            InternalStartRun::Conflict {
                existing_run_id,
                existing_kind,
            } => {
                return RetryAllResult {
                    run_id: Some(existing_run_id),
                    submitted: 0,
                    skipped: failures.len(),
                    conflict: Some(existing_kind),
                };
            }
        };
        let run_id = run.run_id.clone();
        let total = failures.len();
        run.total_queued.store(total, Ordering::Relaxed);

        let mut submitted = 0usize;
        for failure in failures {
            self.clone()
                .enqueue_for_run(
                    run.clone(),
                    failure.object_key,
                    failure.action,
                    rule.clone(),
                    conn.clone(),
                )
                .await;
            submitted += 1;
        }
        run.enumeration_done.store(true, Ordering::Release);
        self.maybe_finalize_run(&run);

        RetryAllResult {
            run_id: Some(run_id),
            submitted,
            skipped: 0,
            conflict: None,
        }
    }

    pub fn get_failure_count(&self, bucket: &str) -> usize {
        self.failures.count(bucket)
    }

    pub fn current_run(&self, bucket: &str) -> Option<Arc<BatchRun>> {
        self.active_runs.lock().get(bucket).cloned()
    }

    pub fn last_run(&self, bucket: &str) -> Option<Arc<BatchRun>> {
        self.last_runs.lock().get(bucket).cloned()
    }

    pub fn live_in_flight(&self) -> usize {
        self.live_in_flight.load(Ordering::Relaxed)
    }

    pub fn live_replicated_total(&self) -> u64 {
        self.live_replicated_total.load(Ordering::Relaxed)
    }

    pub fn live_failed_total(&self) -> u64 {
        self.live_failed_total.load(Ordering::Relaxed)
    }

    pub fn queue_depth(&self) -> usize {
        self.queue_depth.load(Ordering::Relaxed)
    }

    pub fn queue_overflow_total(&self) -> u64 {
        self.queue_overflow_total.load(Ordering::Relaxed)
    }

    pub fn healer_status(&self) -> HealerStatus {
        HealerStatus {
            running: self.healer_running.load(Ordering::Relaxed),
            last_pass_at: *self.healer_last_pass_at.lock(),
            last_pass_healed: self.healer_last_pass_healed.load(Ordering::Relaxed),
            last_pass_skipped: self.healer_last_pass_skipped.load(Ordering::Relaxed),
        }
    }

    pub fn get_failed_items(
        &self,
        bucket: &str,
        limit: usize,
        offset: usize,
    ) -> Vec<ReplicationFailure> {
        self.failures
            .load(bucket)
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect()
    }

    pub fn dismiss_failure(&self, bucket: &str, key: &str) -> bool {
        self.failures.remove(bucket, key)
    }

    pub fn clear_failures(&self, bucket: &str) {
        self.failures.clear(bucket);
    }

    pub fn rules_snapshot(&self) -> HashMap<String, ReplicationRule> {
        self.rules.snapshot()
    }

    pub async fn update_last_pull(&self, bucket: &str, at: f64) {
        let recorded = self
            .rules
            .record_progress(bucket, |rule| rule.last_pull_at = Some(at))
            .await;
        if let Err(error) = recorded {
            tracing::error!("{}", error);
        }
    }

    pub fn client_options(&self) -> &ClientOptions {
        &self.client_options
    }

    pub fn start_healer(self: Arc<Self>, interval: Duration, max_attempts: u32) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                self.heal_once(max_attempts).await;
            }
        });
    }

    async fn heal_once(&self, max_attempts: u32) {
        self.healer_running.store(true, Ordering::Release);
        let buckets: Vec<String> = self
            .rules
            .snapshot()
            .into_iter()
            .filter(|(_, r)| r.enabled)
            .map(|(b, _)| b)
            .collect();
        let now = now_secs();
        let mut healed = 0usize;
        let mut skipped = 0usize;
        for bucket in buckets {
            let rule = match self.get_rule(&bucket) {
                Some(r) if r.enabled => r,
                _ => continue,
            };
            let conn = match self.connections.get(&rule.target_connection_id) {
                Some(c) => c,
                None => continue,
            };
            let failures = self.failures.load(&bucket);
            if failures.is_empty() {
                continue;
            }
            for f in failures {
                if healer_should_skip(&f, max_attempts) {
                    skipped += 1;
                    continue;
                }
                let backoff_secs = healer_backoff_seconds(f.failure_count);
                if now - f.timestamp < backoff_secs as f64 {
                    skipped += 1;
                    continue;
                }
                let entry = match self.pending_entry_for_action(&rule, &f.object_key, &f.action) {
                    Some(entry) => entry,
                    None => {
                        let kind = if f.action == "delete" {
                            ReplicationOpKind::Delete
                        } else {
                            ReplicationOpKind::Put
                        };
                        let Some(entry) = self
                            .prepare_ledger_entry(&bucket, &f.object_key, &rule, kind, None)
                            .await
                        else {
                            skipped += 1;
                            continue;
                        };
                        entry
                    }
                };
                self.replicate_task(
                    &bucket,
                    &f.object_key,
                    &rule,
                    &conn,
                    &f.action,
                    &entry.identity,
                )
                .await;
                healed += 1;
            }
        }
        self.process_pending_ledger().await;
        self.run_full_reconcile_if_due().await;
        self.healer_last_pass_healed
            .store(healed, Ordering::Relaxed);
        self.healer_last_pass_skipped
            .store(skipped, Ordering::Relaxed);
        *self.healer_last_pass_at.lock() = Some(now_secs());
        self.healer_running.store(false, Ordering::Release);
        if healed > 0 || skipped > 0 {
            tracing::debug!(
                "Replication healer pass complete: attempted={} skipped={}",
                healed,
                skipped
            );
        }
    }
}

fn healer_should_skip(failure: &ReplicationFailure, max_attempts: u32) -> bool {
    failure.permanent || failure.failure_count >= max_attempts
}

fn healer_backoff_seconds(failure_count: u32) -> u64 {
    let exp = failure_count.min(6);
    let secs: u64 = 60u64.saturating_mul(1u64 << exp);
    secs.min(3600)
}

#[derive(Debug, Clone)]
pub struct ReplicationUploadError {
    pub code: Option<String>,
    pub message: String,
    pub detail: Option<String>,
    pub is_no_such_bucket: bool,
    pub pending_mpu: Option<PendingMpuRef>,
    pub clears_pending: bool,
}

impl ReplicationUploadError {
    fn log_detail(&self) -> &str {
        self.detail.as_deref().unwrap_or(&self.message)
    }

    fn is_no_such_upload(&self) -> bool {
        self.log_detail().contains("NoSuchUpload")
    }
}

impl std::fmt::Display for ReplicationUploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

fn map_sdk_err<E>(err: aws_sdk_s3::error::SdkError<E>) -> ReplicationUploadError
where
    E: aws_sdk_s3::error::ProvideErrorMetadata + std::error::Error + 'static,
{
    let detail = format!("{:?}", err);
    let code = sdk_error_code(&err);
    let is_no_such_bucket = code.as_deref() == Some("NoSuchBucket")
        || (code.is_none() && detail.contains("NoSuchBucket"));
    ReplicationUploadError {
        code,
        message: sdk_error_summary(&err),
        detail: Some(detail),
        is_no_such_bucket,
        pending_mpu: None,
        clears_pending: false,
    }
}

fn sdk_error_summary<E>(err: &aws_sdk_s3::error::SdkError<E>) -> String
where
    E: aws_sdk_s3::error::ProvideErrorMetadata + std::error::Error + 'static,
{
    if let aws_sdk_s3::error::SdkError::ServiceError(svc) = err {
        let label = match svc.err().code() {
            Some(code) => code.to_string(),
            None => format!("HTTP {}", svc.raw().status().as_u16()),
        };
        return match svc.err().message() {
            Some(message) if !message.is_empty() => format!("{}: {}", label, message),
            _ => label,
        };
    }
    error_chain_summary(err)
}

fn error_chain_summary(err: &dyn std::error::Error) -> String {
    let mut summary = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !summary.contains(&text) {
            summary.push_str(": ");
            summary.push_str(&text);
        }
        source = cause.source();
    }
    summary
}

fn sdk_error_code<E, R>(err: &aws_sdk_s3::error::SdkError<E, R>) -> Option<String>
where
    E: aws_sdk_s3::error::ProvideErrorMetadata,
{
    if let aws_sdk_s3::error::SdkError::ServiceError(svc) = err {
        if let Some(code) = svc.err().code() {
            return Some(code.to_string());
        }
    }
    None
}

#[derive(Default, Clone)]
pub struct ReplicationObjectMeta {
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub content_disposition: Option<String>,
    pub content_language: Option<String>,
    pub cache_control: Option<String>,
    pub expires: Option<String>,
    pub storage_class: Option<String>,
    pub website_redirect_location: Option<String>,
    pub user_metadata: HashMap<String, String>,
    pub tagging_header: Option<String>,
}

impl ReplicationObjectMeta {
    pub fn from_internal_metadata(meta: &HashMap<String, String>) -> Self {
        let mut user_metadata = HashMap::new();
        for (k, v) in meta {
            if k.starts_with("__") {
                continue;
            }
            if k.starts_with("x-amz-") {
                continue;
            }
            user_metadata.insert(k.clone(), v.clone());
        }
        Self {
            content_type: meta.get("__content_type__").cloned(),
            content_encoding: meta.get("__content_encoding__").cloned(),
            content_disposition: meta.get("__content_disposition__").cloned(),
            content_language: meta.get("__content_language__").cloned(),
            cache_control: meta.get("__cache_control__").cloned(),
            expires: meta.get("__expires__").cloned(),
            storage_class: meta.get("__storage_class__").cloned(),
            website_redirect_location: meta.get("__website_redirect_location__").cloned(),
            user_metadata,
            tagging_header: None,
        }
    }
}

const MULTIPART_MAX_PARTS: u64 = 10_000;

fn compute_part_size(file_size: u64, tuning: &ResolvedTuning) -> u64 {
    let min_for_parts_cap = file_size.div_ceil(MULTIPART_MAX_PARTS);
    tuning.part_size_bytes.max(min_for_parts_cap)
}

async fn upload_object(
    client: &aws_sdk_s3::Client,
    bucket: &str,
    key: &str,
    source: &ReplicationSource,
    file_size: u64,
    streaming_threshold: u64,
    obj_meta: Option<&ReplicationObjectMeta>,
    tuning: &ResolvedTuning,
    resume: Option<&PendingMpuRef>,
    source_etag: Option<&str>,
    stall_timeout: Duration,
) -> Result<(), ReplicationUploadError> {
    if file_size >= streaming_threshold && file_size > tuning.part_size_bytes {
        upload_object_multipart(
            client,
            bucket,
            key,
            source,
            file_size,
            obj_meta,
            tuning,
            resume,
            source_etag,
            stall_timeout,
        )
        .await
    } else {
        upload_object_single(
            client,
            bucket,
            key,
            source,
            file_size,
            streaming_threshold,
            obj_meta,
        )
        .await
    }
}

async fn upload_object_single(
    client: &aws_sdk_s3::Client,
    bucket: &str,
    key: &str,
    source: &ReplicationSource,
    file_size: u64,
    streaming_threshold: u64,
    obj_meta: Option<&ReplicationObjectMeta>,
) -> Result<(), ReplicationUploadError> {
    let mut req = client
        .put_object()
        .bucket(bucket)
        .key(key)
        .content_length(file_size as i64);
    if let Some(meta) = obj_meta {
        req = apply_meta_to_put_object(req, meta);
    }

    let body =
        match source {
            ReplicationSource::File(path) if file_size >= streaming_threshold => {
                ByteStream::from_path(path)
                    .await
                    .map_err(|e| ReplicationUploadError {
                        code: None,
                        message: format!("failed to open {} for upload: {}", path.display(), e),
                        detail: None,
                        is_no_such_bucket: false,
                        pending_mpu: None,
                        clears_pending: false,
                    })?
            }
            ReplicationSource::File(path) => {
                let bytes = tokio::fs::read(path)
                    .await
                    .map_err(|e| ReplicationUploadError {
                        code: None,
                        message: format!("failed to read {}: {}", path.display(), e),
                        detail: None,
                        is_no_such_bucket: false,
                        pending_mpu: None,
                        clears_pending: false,
                    })?;
                ByteStream::from(bytes)
            }
            ReplicationSource::Segments { .. } => {
                let reader = source.open_range(0, file_size).await.map_err(|error| {
                    ReplicationUploadError {
                        code: None,
                        message: format!("failed to open linked segments for upload: {}", error),
                        detail: None,
                        is_no_such_bucket: false,
                        pending_mpu: None,
                        clears_pending: false,
                    }
                })?;
                byte_stream_from_reader(reader, 1024 * 1024)
            }
        };

    req.body(body).send().await.map(|_| ()).map_err(map_sdk_err)
}

#[derive(Debug, Clone)]
struct PartPlan {
    part_number: i32,
    offset: u64,
    length: u64,
}

const MPU_MAX_RESUME_PASSES: usize = 2;

async fn upload_object_multipart(
    client: &aws_sdk_s3::Client,
    bucket: &str,
    key: &str,
    source: &ReplicationSource,
    file_size: u64,
    obj_meta: Option<&ReplicationObjectMeta>,
    tuning: &ResolvedTuning,
    resume: Option<&PendingMpuRef>,
    source_etag: Option<&str>,
    stall_timeout: Duration,
) -> Result<(), ReplicationUploadError> {
    let part_size = compute_part_size(file_size, tuning);
    let total_parts = file_size.div_ceil(part_size);
    if total_parts == 0 || total_parts > MULTIPART_MAX_PARTS {
        return Err(ReplicationUploadError {
            code: None,
            message: format!(
                "computed invalid part plan for {}: size={} parts={} part_size={}",
                key, file_size, total_parts, part_size
            ),
            detail: None,
            is_no_such_bucket: false,
            pending_mpu: None,
            clears_pending: false,
        });
    }

    let pending_for_error = |upload_id: String| -> Option<PendingMpuRef> {
        let etag = source_etag?;
        Some(PendingMpuRef {
            upload_id,
            source_size: file_size,
            source_etag: etag.to_string(),
            part_size,
        })
    };

    let validated_resume = match resume {
        Some(pending) if pending.part_size == part_size => Some(pending),
        Some(pending) => {
            tracing::info!(
                "Discarding resume upload_id {} for {}/{}: part_size changed (saved={}, current={}); aborting orphaned MPU",
                pending.upload_id,
                bucket,
                key,
                pending.part_size,
                part_size,
            );
            let _ = client
                .abort_multipart_upload()
                .bucket(bucket)
                .key(key)
                .upload_id(&pending.upload_id)
                .send()
                .await;
            None
        }
        None => None,
    };
    let part_size_changed = resume.is_some() && validated_resume.is_none();

    let resolution = resolve_upload_id_for_resume(client, bucket, key, obj_meta, validated_resume)
        .await
        .map_err(|mut e| {
            if part_size_changed {
                e.clears_pending = true;
            }
            e
        })?;
    let upload_id = resolution.upload_id;
    let already_completed = resolution.completed;
    let stale_pending_resolved = part_size_changed || resolution.stale_resolved;

    let mut completed_parts: Vec<CompletedPart> = already_completed
        .iter()
        .map(|(num, etag)| {
            CompletedPart::builder()
                .part_number(*num)
                .e_tag(etag.clone())
                .build()
        })
        .collect();

    if !already_completed.is_empty() {
        tracing::info!(
            "Resuming MPU for {}/{} (upload_id={}): {} of {} parts already on target",
            bucket,
            key,
            upload_id,
            already_completed.len(),
            total_parts
        );
    }

    let mut remaining: Vec<PartPlan> = (1..=total_parts as i32)
        .filter(|n| !already_completed.contains_key(n))
        .map(|part_number| {
            let offset = (part_number as u64 - 1) * part_size;
            let length = std::cmp::min(part_size, file_size - offset);
            PartPlan {
                part_number,
                offset,
                length,
            }
        })
        .collect();

    let mut last_error: Option<ReplicationUploadError> = None;
    for pass in 0..MPU_MAX_RESUME_PASSES {
        if remaining.is_empty() {
            break;
        }
        let pass_result = run_part_pass(
            client,
            bucket,
            key,
            &upload_id,
            source,
            &remaining,
            tuning,
            stall_timeout,
        )
        .await;
        match pass_result {
            PartPassOutcome::AllDone(mut done) => {
                completed_parts.append(&mut done);
                remaining.clear();
            }
            PartPassOutcome::Partial {
                mut done,
                failed,
                last_error: err,
            } => {
                completed_parts.append(&mut done);
                last_error = Some(err);
                tracing::warn!(
                    "MPU pass {}: {} of {} part(s) failed for {}/{}, will retry next pass",
                    pass,
                    failed.len(),
                    remaining.len(),
                    bucket,
                    key
                );
                remaining = failed;
                if pass + 1 < MPU_MAX_RESUME_PASSES {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
            PartPassOutcome::Permanent(mut err) => {
                let _ = client
                    .abort_multipart_upload()
                    .bucket(bucket)
                    .key(key)
                    .upload_id(&upload_id)
                    .send()
                    .await;
                err.clears_pending = true;
                return Err(err);
            }
        }
    }

    if !remaining.is_empty() {
        let err = last_error.unwrap_or_else(|| ReplicationUploadError {
            code: Some("PartialUpload".to_string()),
            message: "multipart upload incomplete".to_string(),
            detail: None,
            is_no_such_bucket: false,
            pending_mpu: None,
            clears_pending: false,
        });
        let pending = pending_for_error(upload_id.clone());
        let aborted = pending.is_none();
        if aborted {
            let _ = client
                .abort_multipart_upload()
                .bucket(bucket)
                .key(key)
                .upload_id(&upload_id)
                .send()
                .await;
        }
        let context = format!(
            "MPU incomplete for {}/{}: {} part(s) still failing after {} pass(es); {}",
            bucket,
            key,
            remaining.len(),
            MPU_MAX_RESUME_PASSES,
            if pending.is_some() {
                "preserving upload_id for resume"
            } else {
                "no source-identity available, aborting MPU"
            }
        );
        return Err(ReplicationUploadError {
            message: format!("{}: {}", context, err.message),
            detail: Some(format!("{}: {}", context, err.log_detail())),
            code: err.code.or_else(|| Some("PartialUpload".to_string())),
            is_no_such_bucket: false,
            pending_mpu: pending,
            clears_pending: aborted || stale_pending_resolved,
        });
    }

    completed_parts.sort_by_key(|p| p.part_number().unwrap_or(0));
    let completed = CompletedMultipartUpload::builder()
        .set_parts(Some(completed_parts))
        .build();

    if let Err(e) = client
        .complete_multipart_upload()
        .bucket(bucket)
        .key(key)
        .upload_id(&upload_id)
        .multipart_upload(completed)
        .send()
        .await
    {
        let mut mapped = map_sdk_err(e);
        if mapped.is_no_such_upload() {
            mapped.clears_pending = true;
            return Err(mapped);
        }
        if !is_transient_upload_error(&mapped) {
            tracing::error!(
                "CompleteMultipartUpload returned permanent error for {}/{} (upload_id={}, code={:?}); aborting MPU and not preserving for retry: {}",
                bucket,
                key,
                upload_id,
                mapped.code,
                mapped.log_detail()
            );
            let _ = client
                .abort_multipart_upload()
                .bucket(bucket)
                .key(key)
                .upload_id(&upload_id)
                .send()
                .await;
            mapped.clears_pending = true;
            return Err(mapped);
        }
        let pending = pending_for_error(upload_id.clone());
        let aborted = pending.is_none();
        if aborted {
            let _ = client
                .abort_multipart_upload()
                .bucket(bucket)
                .key(key)
                .upload_id(&upload_id)
                .send()
                .await;
        }
        return Err(ReplicationUploadError {
            pending_mpu: pending,
            clears_pending: aborted || stale_pending_resolved,
            ..mapped
        });
    }

    Ok(())
}

struct ResumeResolution {
    upload_id: String,
    completed: HashMap<i32, String>,
    stale_resolved: bool,
}

async fn resolve_upload_id_for_resume(
    client: &aws_sdk_s3::Client,
    bucket: &str,
    key: &str,
    obj_meta: Option<&ReplicationObjectMeta>,
    resume: Option<&PendingMpuRef>,
) -> Result<ResumeResolution, ReplicationUploadError> {
    let mut stale_resolved = false;
    if let Some(pending) = resume {
        match list_completed_parts(client, bucket, key, &pending.upload_id).await {
            Ok(parts) => {
                return Ok(ResumeResolution {
                    upload_id: pending.upload_id.clone(),
                    completed: parts,
                    stale_resolved: false,
                });
            }
            Err(err) if err.is_no_such_upload() => {
                tracing::info!(
                    "Resume upload_id {} for {}/{} no longer valid ({}), starting fresh",
                    pending.upload_id,
                    bucket,
                    key,
                    err.log_detail()
                );
                stale_resolved = true;
            }
            Err(err) => return Err(err),
        }
    }

    let mut create_req = client.create_multipart_upload().bucket(bucket).key(key);
    if let Some(meta) = obj_meta {
        create_req = apply_meta_to_create_mpu(create_req, meta);
    }
    let create_resp = create_req.send().await.map_err(|e| {
        let mut mapped = map_sdk_err(e);
        if stale_resolved {
            mapped.clears_pending = true;
        }
        mapped
    })?;
    let upload_id = create_resp
        .upload_id()
        .map(|s| s.to_string())
        .ok_or_else(|| ReplicationUploadError {
            code: None,
            message: "CreateMultipartUpload returned no UploadId".to_string(),
            detail: None,
            is_no_such_bucket: false,
            pending_mpu: None,
            clears_pending: stale_resolved,
        })?;
    Ok(ResumeResolution {
        upload_id,
        completed: HashMap::new(),
        stale_resolved,
    })
}

async fn list_completed_parts(
    client: &aws_sdk_s3::Client,
    bucket: &str,
    key: &str,
    upload_id: &str,
) -> Result<HashMap<i32, String>, ReplicationUploadError> {
    let mut parts = HashMap::new();
    let mut marker: Option<i32> = None;
    loop {
        let mut req = client
            .list_parts()
            .bucket(bucket)
            .key(key)
            .upload_id(upload_id);
        if let Some(m) = marker {
            req = req.part_number_marker(m.to_string());
        }
        let resp = req.send().await.map_err(map_sdk_err)?;
        for p in resp.parts() {
            if let (Some(num), Some(etag)) = (p.part_number(), p.e_tag()) {
                parts.insert(num, etag.to_string());
            }
        }
        if !resp.is_truncated().unwrap_or(false) {
            break;
        }
        marker = resp.next_part_number_marker().and_then(|s| s.parse().ok());
        if marker.is_none() {
            break;
        }
    }
    Ok(parts)
}

enum PartPassOutcome {
    AllDone(Vec<CompletedPart>),
    Partial {
        done: Vec<CompletedPart>,
        failed: Vec<PartPlan>,
        last_error: ReplicationUploadError,
    },
    Permanent(ReplicationUploadError),
}

async fn run_part_pass(
    client: &aws_sdk_s3::Client,
    bucket: &str,
    key: &str,
    upload_id: &str,
    source: &ReplicationSource,
    plan: &[PartPlan],
    tuning: &ResolvedTuning,
    stall_timeout: Duration,
) -> PartPassOutcome {
    let concurrency = tuning.multipart_concurrency.max(1);
    let buffer_bytes = tuning.part_buffer_bytes;
    let max_in_place = tuning.mpu_in_place_retries;
    let lower_sdk_retry = max_in_place > 1;
    let mut tasks: JoinSet<(PartPlan, Result<CompletedPart, ReplicationUploadError>)> =
        JoinSet::new();
    let mut idx = 0usize;
    let mut done: Vec<CompletedPart> = Vec::new();
    let mut failed: Vec<PartPlan> = Vec::new();
    let mut permanent: Option<ReplicationUploadError> = None;
    let mut last_error: Option<ReplicationUploadError> = None;

    loop {
        while permanent.is_none() && tasks.len() < concurrency && idx < plan.len() {
            let p = plan[idx].clone();
            let client = client.clone();
            let bucket = bucket.to_string();
            let key = key.to_string();
            let upload_id = upload_id.to_string();
            let source = source.clone();
            tasks.spawn(async move {
                let res = upload_one_part_with_retry(
                    &client,
                    &bucket,
                    &key,
                    &upload_id,
                    &source,
                    p.offset,
                    p.length,
                    p.part_number,
                    buffer_bytes,
                    max_in_place,
                    lower_sdk_retry,
                    stall_timeout,
                )
                .await;
                (p, res)
            });
            idx += 1;
        }

        match tasks.join_next().await {
            Some(Ok((_, Ok(part)))) => done.push(part),
            Some(Ok((p, Err(e)))) => {
                if !is_transient_upload_error(&e) {
                    if permanent.is_none() {
                        permanent = Some(e.clone());
                        tasks.abort_all();
                    }
                } else {
                    failed.push(p);
                }
                last_error = Some(e);
            }
            Some(Err(join_err)) => {
                if join_err.is_cancelled() {
                    last_error.get_or_insert_with(|| ReplicationUploadError {
                        code: Some("PartCancelled".to_string()),
                        message: format!("part upload task cancelled: {}", join_err),
                        detail: None,
                        is_no_such_bucket: false,
                        pending_mpu: None,
                        clears_pending: false,
                    });
                } else {
                    tracing::error!("Part upload task panicked: {}", join_err);
                    let err = ReplicationUploadError {
                        code: Some("PartTaskPanic".to_string()),
                        message: format!("part upload task panicked: {}", join_err),
                        detail: None,
                        is_no_such_bucket: false,
                        pending_mpu: None,
                        clears_pending: false,
                    };
                    last_error = Some(err.clone());
                    if permanent.is_none() {
                        permanent = Some(err);
                        tasks.abort_all();
                    }
                }
            }
            None => break,
        }
    }

    if let Some(perm) = permanent {
        return PartPassOutcome::Permanent(perm);
    }
    if failed.is_empty() {
        PartPassOutcome::AllDone(done)
    } else {
        PartPassOutcome::Partial {
            done,
            failed,
            last_error: last_error.unwrap_or_else(|| ReplicationUploadError {
                code: Some("PartialUpload".to_string()),
                message: "one or more parts failed".to_string(),
                detail: None,
                is_no_such_bucket: false,
                pending_mpu: None,
                clears_pending: false,
            }),
        }
    }
}

async fn upload_one_part_with_retry(
    client: &aws_sdk_s3::Client,
    bucket: &str,
    key: &str,
    upload_id: &str,
    source: &ReplicationSource,
    offset: u64,
    length: u64,
    part_number: i32,
    buffer_bytes: usize,
    max_in_place: u32,
    lower_sdk_retry: bool,
    stall_timeout: Duration,
) -> Result<CompletedPart, ReplicationUploadError> {
    let mut attempt: u32 = 0;
    loop {
        match upload_one_part(
            client,
            bucket,
            key,
            upload_id,
            source,
            offset,
            length,
            part_number,
            buffer_bytes,
            lower_sdk_retry,
            stall_timeout,
        )
        .await
        {
            Ok(p) => return Ok(p),
            Err(e) if attempt < max_in_place && is_transient_upload_error(&e) => {
                let backoff_secs = 1u64 << attempt.min(4);
                tracing::warn!(
                    "in-MPU retry part {} (attempt {}/{}) after transient error: {}",
                    part_number,
                    attempt + 1,
                    max_in_place,
                    e.log_detail()
                );
                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

fn is_transient_upload_error(err: &ReplicationUploadError) -> bool {
    if err.is_no_such_bucket {
        return false;
    }
    match err.code.as_deref() {
        None => true,
        Some(code) => matches!(
            code,
            "RequestTimeout"
                | "SlowDown"
                | "InternalError"
                | "ServiceUnavailable"
                | "BadDigest"
                | "BodyStalled"
                | "PartialUpload"
        ),
    }
}

async fn upload_one_part(
    client: &aws_sdk_s3::Client,
    bucket: &str,
    key: &str,
    upload_id: &str,
    source: &ReplicationSource,
    offset: u64,
    length: u64,
    part_number: i32,
    buffer_bytes: usize,
    lower_sdk_retry: bool,
    stall_timeout: Duration,
) -> Result<CompletedPart, ReplicationUploadError> {
    let progress = ProgressTracker::new();
    let body = build_progress_body(source, offset, length, buffer_bytes, progress.clone())
        .await
        .map_err(|e| ReplicationUploadError {
            code: None,
            message: format!(
                "failed to open part {} ({} bytes from offset {} of {}): {}",
                part_number,
                length,
                offset,
                source.display(),
                e
            ),
            detail: None,
            is_no_such_bucket: false,
            pending_mpu: None,
            clears_pending: false,
        })?;

    let req = client
        .upload_part()
        .bucket(bucket)
        .key(key)
        .upload_id(upload_id)
        .part_number(part_number)
        .content_length(length as i64)
        .body(body);

    let send_fut = async {
        if lower_sdk_retry {
            let override_cfg = aws_sdk_s3::config::Builder::default().retry_config(
                aws_smithy_types::retry::RetryConfig::standard().with_max_attempts(1),
            );
            req.customize()
                .config_override(override_cfg)
                .send()
                .await
                .map_err(map_sdk_err)
        } else {
            req.send().await.map_err(map_sdk_err)
        }
    };

    let watchdog = body_stall_watchdog(progress.clone(), stall_timeout);

    tokio::pin!(send_fut);
    tokio::pin!(watchdog);

    let resp = tokio::select! {
        biased;
        result = &mut send_fut => result?,
        _ = &mut watchdog => {
            return Err(ReplicationUploadError {
                code: Some("BodyStalled".to_string()),
                message: format!(
                    "part {} upload stalled: no body progress for > {:?} (bytes read so far: {})",
                    part_number,
                    stall_timeout,
                    progress.bytes_read()
                ),
                detail: None,
                is_no_such_bucket: false,
                pending_mpu: None,
                clears_pending: false,
            });
        }
    };

    Ok(CompletedPart::builder()
        .part_number(part_number)
        .set_e_tag(resp.e_tag().map(|s| s.to_string()))
        .build())
}

async fn build_progress_body(
    source: &ReplicationSource,
    offset: u64,
    length: u64,
    buffer_bytes: usize,
    progress: Arc<ProgressTracker>,
) -> std::io::Result<ByteStream> {
    let reader = source.open_range(offset, length).await?;
    let progress_reader = ProgressReader::new(reader, progress);
    let cap = buffer_bytes.max(64 * 1024);
    Ok(byte_stream_from_reader(Box::pin(progress_reader), cap))
}

fn byte_stream_from_reader(reader: ReplicationReadStream, capacity: usize) -> ByteStream {
    let stream = tokio_util::io::ReaderStream::with_capacity(reader, capacity);
    use futures::stream::TryStreamExt;
    let framed = stream.map_ok(http_body::Frame::data);
    let body = http_body_util::StreamBody::new(framed);
    let mapped =
        http_body_util::BodyExt::map_err(body, |e| -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(e)
        });
    let sdk_body = aws_smithy_types::body::SdkBody::from_body_1_x(mapped);
    ByteStream::new(sdk_body)
}

async fn body_stall_watchdog(progress: Arc<ProgressTracker>, stall_timeout: Duration) {
    let stall_micros = stall_timeout.as_micros() as u64;
    let check = Duration::from_millis(500).min(stall_timeout.max(Duration::from_millis(500)) / 4);
    loop {
        tokio::time::sleep(check).await;
        let last = progress.last_progress_micros();
        let now = now_micros();
        if now.saturating_sub(last) > stall_micros {
            return;
        }
    }
}

struct ProgressTracker {
    last_progress_micros: AtomicU64,
    bytes_read: AtomicU64,
}

impl ProgressTracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            last_progress_micros: AtomicU64::new(now_micros()),
            bytes_read: AtomicU64::new(0),
        })
    }
    fn record(&self, n: usize) {
        self.last_progress_micros
            .store(now_micros(), Ordering::Relaxed);
        self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
    }
    fn last_progress_micros(&self) -> u64 {
        self.last_progress_micros.load(Ordering::Relaxed)
    }
    fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }
}

struct ProgressReader<R> {
    inner: R,
    progress: Arc<ProgressTracker>,
}

impl<R> ProgressReader<R> {
    fn new(inner: R, progress: Arc<ProgressTracker>) -> Self {
        Self { inner, progress }
    }
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ProgressReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            let n = buf.filled().len() - before;
            if n > 0 {
                self.progress.record(n);
            }
        }
        result
    }
}

fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

fn apply_meta_to_put_object(
    mut req: aws_sdk_s3::operation::put_object::builders::PutObjectFluentBuilder,
    meta: &ReplicationObjectMeta,
) -> aws_sdk_s3::operation::put_object::builders::PutObjectFluentBuilder {
    if let Some(ref ct) = meta.content_type {
        req = req.content_type(ct);
    }
    if let Some(ref v) = meta.content_encoding {
        req = req.content_encoding(v);
    }
    if let Some(ref v) = meta.content_disposition {
        req = req.content_disposition(v);
    }
    if let Some(ref v) = meta.content_language {
        req = req.content_language(v);
    }
    if let Some(ref v) = meta.cache_control {
        req = req.cache_control(v);
    }
    if let Some(ref v) = meta.expires {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(v) {
            req = req.expires(aws_smithy_types::DateTime::from_secs(dt.timestamp()));
        } else if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(v) {
            req = req.expires(aws_smithy_types::DateTime::from_secs(dt.timestamp()));
        }
    }
    if let Some(ref v) = meta.storage_class {
        req = req.storage_class(aws_sdk_s3::types::StorageClass::from(v.as_str()));
    }
    if let Some(ref v) = meta.website_redirect_location {
        req = req.website_redirect_location(v);
    }
    if let Some(ref v) = meta.tagging_header {
        req = req.tagging(v);
    }
    for (k, v) in &meta.user_metadata {
        req = req.metadata(k, v);
    }
    req
}

fn apply_meta_to_create_mpu(
    mut req: aws_sdk_s3::operation::create_multipart_upload::builders::CreateMultipartUploadFluentBuilder,
    meta: &ReplicationObjectMeta,
) -> aws_sdk_s3::operation::create_multipart_upload::builders::CreateMultipartUploadFluentBuilder {
    if let Some(ref ct) = meta.content_type {
        req = req.content_type(ct);
    }
    if let Some(ref v) = meta.content_encoding {
        req = req.content_encoding(v);
    }
    if let Some(ref v) = meta.content_disposition {
        req = req.content_disposition(v);
    }
    if let Some(ref v) = meta.content_language {
        req = req.content_language(v);
    }
    if let Some(ref v) = meta.cache_control {
        req = req.cache_control(v);
    }
    if let Some(ref v) = meta.expires {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(v) {
            req = req.expires(aws_smithy_types::DateTime::from_secs(dt.timestamp()));
        } else if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(v) {
            req = req.expires(aws_smithy_types::DateTime::from_secs(dt.timestamp()));
        }
    }
    if let Some(ref v) = meta.storage_class {
        req = req.storage_class(aws_sdk_s3::types::StorageClass::from(v.as_str()));
    }
    if let Some(ref v) = meta.website_redirect_location {
        req = req.website_redirect_location(v);
    }
    if let Some(ref v) = meta.tagging_header {
        req = req.tagging(v);
    }
    for (k, v) in &meta.user_metadata {
        req = req.metadata(k, v);
    }
    req
}

pub(crate) fn load_rules(path: &Path) -> HashMap<String, ReplicationRule> {
    if !path.exists() {
        return HashMap::new();
    }
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let rules: HashMap<String, ReplicationRule> = match serde_json::from_str(&text) {
                Ok(rules) => rules,
                Err(error) => {
                    quarantine_unreadable_rules(path, &format!("could not be parsed: {}", error));
                    return HashMap::new();
                }
            };
            rules
                .into_iter()
                .filter(|(key, rule)| {
                    if key != &rule.bucket_name {
                        tracing::error!(
                            rule = key,
                            source_bucket = rule.bucket_name,
                            "ignoring persisted replication rule whose map key does not match its \
                             source bucket name; it could never have been looked up"
                        );
                        return false;
                    }
                    match myfsio_storage::validation::bucket_name_rejection(&rule.bucket_name) {
                        Some(reason) => {
                            tracing::error!(
                                rule = key,
                                source_bucket = rule.bucket_name,
                                "ignoring persisted replication rule because its source bucket \
                                 name is not a valid bucket name ({}); no local bucket can have \
                                 this name, so the rule could never have replicated. Recreate the \
                                 rule against the correct bucket.",
                                reason
                            );
                            false
                        }
                        None => true,
                    }
                })
                .collect()
        }
        Err(error) => {
            tracing::error!(
                path = %path.display(),
                "replication rules file exists but could not be read ({}); starting with no \
                 replication rules and leaving the file untouched. Replication is inactive until \
                 this is resolved.",
                error
            );
            HashMap::new()
        }
    }
}

fn quarantine_unreadable_rules(path: &Path, reason: &str) {
    quarantine_unreadable_state(path, reason)
}

fn quarantine_unreadable_state(path: &Path, reason: &str) {
    let quarantined = path.with_extension(format!("json.corrupt-{}", uuid::Uuid::new_v4()));
    match std::fs::rename(path, &quarantined) {
        Ok(()) => tracing::error!(
            path = %path.display(),
            preserved_as = %quarantined.display(),
            "{} {}; the damaged file was preserved and this state is starting empty. Restore \
             the preserved file or recreate the state.",
            path.display(),
            reason
        ),
        Err(error) => tracing::error!(
            path = %path.display(),
            "{} {}; it could not be preserved either ({}). This state is starting empty and \
             the next write will overwrite it.",
            path.display(),
            reason,
            error
        ),
    }
}

fn replication_rule_id(rule: &ReplicationRule) -> String {
    let mut hasher = Sha256::new();
    for value in [
        rule.bucket_name.as_str(),
        rule.target_connection_id.as_str(),
        rule.target_bucket.as_str(),
        rule.mode.as_str(),
        rule.filter_prefix.as_deref().unwrap_or(""),
    ] {
        hasher.update(value.as_bytes());
        hasher.update([0]);
    }
    hasher.update([u8::from(rule.sync_deletions)]);
    format!("{:x}", hasher.finalize())
}

fn replication_generation(metadata: &HashMap<String, String>) -> String {
    if let Some(version_id) = metadata
        .get("__version_id__")
        .filter(|version_id| !version_id.is_empty())
    {
        return format!("version:{}", version_id);
    }
    let last_modified = metadata
        .get("__last_modified__")
        .map(String::as_str)
        .unwrap_or("");
    let etag = metadata.get("__etag__").map(String::as_str).unwrap_or("");
    if !last_modified.is_empty() || !etag.is_empty() {
        return format!("generation:{}:{}", last_modified, etag);
    }
    format!("event-{}", now_micros())
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn op_kind_for_action(action: &str) -> ReplicationOpKind {
    match action {
        "delete-marker" => ReplicationOpKind::DeleteMarker,
        "delete" => ReplicationOpKind::Delete,
        _ => ReplicationOpKind::Put,
    }
}

fn rule_covers(rule: &ReplicationRule, key: &str, kind: ReplicationOpKind) -> bool {
    if kind != ReplicationOpKind::Put && !rule.sync_deletions {
        return false;
    }
    match rule.filter_prefix.as_deref() {
        Some(prefix) => key.starts_with(prefix),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_run_atomics_are_consistent_under_parallel_increments() {
        let run = Arc::new(BatchRun::new(
            "test-bucket".to_string(),
            BatchRunKind::ResumeAll,
        ));
        run.total_queued.store(100, Ordering::Relaxed);

        let mut handles = Vec::new();
        for i in 0..100 {
            let run = run.clone();
            handles.push(std::thread::spawn(move || {
                run.in_flight.fetch_add(1, Ordering::Relaxed);
                if i % 7 == 0 {
                    run.failed.fetch_add(1, Ordering::Relaxed);
                } else {
                    run.completed.fetch_add(1, Ordering::Relaxed);
                }
                run.in_flight.fetch_sub(1, Ordering::Relaxed);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        run.enumeration_done.store(true, Ordering::Release);

        let completed = run.completed.load(Ordering::Acquire);
        let failed = run.failed.load(Ordering::Acquire);
        let in_flight = run.in_flight.load(Ordering::Acquire);
        let total = run.total_queued.load(Ordering::Acquire);

        assert_eq!(completed + failed, 100);
        assert_eq!(total, 100);
        assert_eq!(in_flight, 0);
        assert!(run.is_finished());
    }

    #[test]
    fn failure_store_concurrent_add_preserves_all_records() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(ReplicationFailureStore::new(tmp.path().to_path_buf(), 1000));
        let mut handles = Vec::new();
        for i in 0..64 {
            let store = store.clone();
            handles.push(std::thread::spawn(move || {
                store.add("bucket", empty_failure(&format!("key-{}", i)));
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(store.count("bucket"), 64);
    }

    #[test]
    fn inflight_guard_counts_failed_on_drop_without_complete() {
        let run = Arc::new(BatchRun::new("b".to_string(), BatchRunKind::ResumeAll));
        run.total_queued.store(1, Ordering::Relaxed);
        let live = Arc::new(AtomicUsize::new(0));
        let repl = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        {
            let _guard = InFlightGuard::enter(
                Some(run.clone()),
                None,
                live.clone(),
                repl.clone(),
                failed.clone(),
            );
            assert_eq!(run.in_flight.load(Ordering::Relaxed), 1);
            assert_eq!(live.load(Ordering::Relaxed), 1);
        }
        assert_eq!(run.in_flight.load(Ordering::Relaxed), 0);
        assert_eq!(live.load(Ordering::Relaxed), 0);
        assert_eq!(run.failed.load(Ordering::Relaxed), 1);
        assert_eq!(failed.load(Ordering::Relaxed), 1);
        assert_eq!(run.completed.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn inflight_guard_counts_completed_after_complete() {
        let run = Arc::new(BatchRun::new("b".to_string(), BatchRunKind::ResumeAll));
        let live = Arc::new(AtomicUsize::new(0));
        let repl = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        {
            let mut guard = InFlightGuard::enter(
                Some(run.clone()),
                None,
                live.clone(),
                repl.clone(),
                failed.clone(),
            );
            guard.complete(ReplicateOutcome::Succeeded);
        }
        assert_eq!(run.completed.load(Ordering::Relaxed), 1);
        assert_eq!(repl.load(Ordering::Relaxed), 1);
        assert_eq!(run.failed.load(Ordering::Relaxed), 0);
        assert_eq!(run.in_flight.load(Ordering::Relaxed), 0);
        assert_eq!(live.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn batch_run_not_finished_while_in_flight() {
        let run = BatchRun::new("b".to_string(), BatchRunKind::RetryAll);
        run.total_queued.store(5, Ordering::Relaxed);
        run.completed.store(2, Ordering::Relaxed);
        run.in_flight.store(1, Ordering::Relaxed);
        run.enumeration_done.store(true, Ordering::Release);
        assert!(!run.is_finished());

        run.in_flight.store(0, Ordering::Relaxed);
        run.failed.store(3, Ordering::Relaxed);
        assert!(run.is_finished());
    }

    #[test]
    fn batch_run_not_finished_until_enumeration_done() {
        let run = BatchRun::new("b".to_string(), BatchRunKind::ResumeAll);
        run.total_queued.store(0, Ordering::Relaxed);
        run.completed.store(0, Ordering::Relaxed);
        run.in_flight.store(0, Ordering::Relaxed);
        assert!(!run.is_finished());
        run.enumeration_done.store(true, Ordering::Release);
        assert!(run.is_finished());
    }

    #[test]
    fn batch_run_kind_string_repr() {
        assert_eq!(BatchRunKind::ResumeAll.as_str(), "resume_all");
        assert_eq!(BatchRunKind::RetryAll.as_str(), "retry_all");
    }

    #[test]
    fn try_start_run_same_kind_returns_already_running() {
        let manager = build_test_manager();
        let first = match manager.try_start_run("b", BatchRunKind::ResumeAll) {
            InternalStartRun::Started(run) => run.run_id.clone(),
            other => panic!("expected Started, got {:?}", debug_internal(&other)),
        };
        match manager.try_start_run("b", BatchRunKind::ResumeAll) {
            InternalStartRun::AlreadyRunning(rid) => assert_eq!(rid, first),
            other => panic!(
                "expected AlreadyRunning for same-kind, got {:?}",
                debug_internal(&other)
            ),
        }
    }

    #[test]
    fn try_start_run_different_kind_returns_conflict() {
        let manager = build_test_manager();
        let first_id = match manager.try_start_run("b", BatchRunKind::RetryAll) {
            InternalStartRun::Started(run) => run.run_id.clone(),
            other => panic!("expected Started, got {:?}", debug_internal(&other)),
        };
        match manager.try_start_run("b", BatchRunKind::ResumeAll) {
            InternalStartRun::Conflict {
                existing_run_id,
                existing_kind,
            } => {
                assert_eq!(existing_run_id, first_id);
                assert_eq!(existing_kind, BatchRunKind::RetryAll);
            }
            other => panic!(
                "expected Conflict for different-kind, got {:?}",
                debug_internal(&other)
            ),
        }
    }

    fn encrypted_source_metadata(sse_c: bool) -> HashMap<String, String> {
        let mut meta = HashMap::new();
        meta.insert(
            "x-amz-server-side-encryption".to_string(),
            "AES256".to_string(),
        );
        meta.insert("x-amz-encryption-nonce".to_string(), "bm9uY2U=".to_string());
        if sse_c {
            meta.insert(SSE_C_KEY_MD5_METADATA.to_string(), "a2V5bWQ1".to_string());
        }
        meta
    }

    #[tokio::test]
    async fn replication_refuses_a_customer_key_encrypted_source() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let manager = build_test_manager_at(tmp.path());
        let meta = encrypted_source_metadata(true);
        let enc = myfsio_crypto::encryption::EncryptionMetadata::from_metadata(&meta)
            .expect("encryption metadata");
        let error = manager
            .decrypt_source_for_replication("bucket", "key", &meta, &enc, false)
            .await;
        let error = match error {
            Ok(_) => panic!("an SSE-C source must not be replicated"),
            Err(error) => error,
        };
        assert!(
            error.reason.contains("customer-provided key") && !error.retryable,
            "unexpected refusal: {}",
            error.reason
        );
    }

    #[tokio::test]
    async fn replication_refuses_an_encrypted_source_without_an_encryption_service() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let manager = build_test_manager_at(tmp.path());
        let meta = encrypted_source_metadata(false);
        let enc = myfsio_crypto::encryption::EncryptionMetadata::from_metadata(&meta)
            .expect("encryption metadata");
        let error = manager
            .decrypt_source_for_replication("bucket", "key", &meta, &enc, false)
            .await;
        let error = match error {
            Ok(_) => panic!("an encrypted source must not be replicated as ciphertext"),
            Err(error) => error,
        };
        assert!(
            error
                .reason
                .contains("server-side encryption is unavailable")
                && error.retryable,
            "unexpected refusal: {}",
            error.reason
        );
    }

    #[tokio::test]
    async fn replication_refuses_an_encrypted_segmented_source() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let manager = build_test_manager_at(tmp.path());
        let meta = encrypted_source_metadata(false);
        let enc = myfsio_crypto::encryption::EncryptionMetadata::from_metadata(&meta)
            .expect("encryption metadata");
        let error = manager
            .decrypt_source_for_replication("bucket", "key", &meta, &enc, true)
            .await;
        let error = match error {
            Ok(_) => {
                panic!("an encrypted segmented source must not be replicated as ciphertext")
            }
            Err(error) => error,
        };
        assert!(
            error.reason.contains("segments layout") && !error.retryable,
            "unexpected refusal: {}",
            error.reason
        );
    }

    #[test]
    fn corrupt_rules_file_is_quarantined_instead_of_silently_emptied() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("replication_rules.json");
        std::fs::write(&path, b"{ this is not json").expect("write damaged rules");
        let rules = load_rules(&path);
        assert!(rules.is_empty());
        assert!(
            !path.exists(),
            "the damaged rules file must be moved aside, not left to be overwritten"
        );
        let preserved: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("read dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains("corrupt"))
            .collect();
        assert_eq!(
            preserved.len(),
            1,
            "the damaged rules file must be preserved for recovery, found {:?}",
            preserved
        );
    }

    #[test]
    fn missing_rules_file_loads_empty_without_quarantine() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("replication_rules.json");
        assert!(load_rules(&path).is_empty());
        let entries: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("read dir")
            .filter_map(|e| e.ok())
            .collect();
        assert!(entries.is_empty(), "first run must not create artifacts");
    }

    #[test]
    fn rule_covers_honours_prefix_and_sync_deletions() {
        let mut rule = ReplicationRule {
            bucket_name: "bucket".to_string(),
            target_connection_id: "connection".to_string(),
            target_bucket: "mirror".to_string(),
            enabled: true,
            mode: MODE_NEW_ONLY.to_string(),
            created_at: None,
            stats: ReplicationStats::default(),
            sync_deletions: false,
            last_pull_at: None,
            filter_prefix: Some("public/".to_string()),
        };
        assert!(rule_covers(&rule, "public/a.txt", ReplicationOpKind::Put));
        assert!(!rule_covers(
            &rule,
            "private/secret.txt",
            ReplicationOpKind::Put
        ));
        assert!(!rule_covers(
            &rule,
            "public/a.txt",
            ReplicationOpKind::Delete
        ));
        assert!(!rule_covers(
            &rule,
            "public/a.txt",
            ReplicationOpKind::DeleteMarker
        ));
        rule.sync_deletions = true;
        rule.filter_prefix = None;
        assert!(rule_covers(&rule, "any/key", ReplicationOpKind::Delete));
        assert!(rule_covers(
            &rule,
            "any/key",
            ReplicationOpKind::DeleteMarker
        ));
    }

    fn ledger_entry_count(manager: &ReplicationManager, bucket: &str) -> usize {
        match manager.ledger.load(bucket, None).unwrap() {
            LoadResult::Loaded(entries) => entries.len(),
            LoadResult::Missing => 0,
        }
    }

    #[tokio::test]
    async fn trigger_skips_excluded_prefixes_and_deletions_without_side_effects() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = Arc::new(build_test_manager_at(tmp.path()));
        manager.storage.create_bucket("bucket").await.unwrap();
        let mut rule = test_rule("bucket");
        rule.sync_deletions = false;
        rule.filter_prefix = Some("public/".to_string());
        manager.set_rule(rule).unwrap();

        for (key, action) in [
            ("private/secret.txt", "write"),
            ("public/a.txt", "delete"),
            ("public/a.txt", "delete-marker"),
        ] {
            let outcome = manager
                .clone()
                .trigger(
                    "bucket".to_string(),
                    key.to_string(),
                    action.to_string(),
                    Some("generation-1".to_string()),
                )
                .await;
            assert!(
                matches!(outcome, ReplicationTriggerOutcome::NotApplicable),
                "{key} {action} must not replicate"
            );
        }
        assert_eq!(manager.queue_depth(), 0);
        assert_eq!(manager.get_failure_count("bucket"), 0);
        assert_eq!(ledger_entry_count(&manager, "bucket"), 0);

        let outcome = manager
            .clone()
            .trigger(
                "bucket".to_string(),
                "public/a.txt".to_string(),
                "write".to_string(),
                Some("generation-1".to_string()),
            )
            .await;
        assert!(matches!(outcome, ReplicationTriggerOutcome::Enqueued));
        assert_eq!(manager.queue_depth(), 1);
        assert_eq!(manager.get_failure_count("bucket"), 0);

        let mut rule = test_rule("bucket");
        rule.filter_prefix = Some("public/".to_string());
        manager.set_rule(rule).unwrap();
        let outcome = manager
            .clone()
            .trigger(
                "bucket".to_string(),
                "public/a.txt".to_string(),
                "delete".to_string(),
                Some("generation-2".to_string()),
            )
            .await;
        assert!(matches!(outcome, ReplicationTriggerOutcome::Enqueued));
        assert_eq!(manager.queue_depth(), 2);
        assert_eq!(manager.get_failure_count("bucket"), 1);
    }

    #[test]
    fn saved_rules_round_trip_and_leave_no_temp_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let manager = build_test_manager_at(tmp.path());
        manager
            .set_rule(ReplicationRule {
                bucket_name: "bucket".to_string(),
                target_connection_id: "connection".to_string(),
                target_bucket: "mirror".to_string(),
                enabled: true,
                mode: MODE_NEW_ONLY.to_string(),
                created_at: None,
                stats: ReplicationStats::default(),
                sync_deletions: true,
                last_pull_at: None,
                filter_prefix: None,
            })
            .expect("rule persists");

        let config_dir = tmp.path().join(".myfsio.sys").join("config");
        let leftovers: Vec<_> = std::fs::read_dir(&config_dir)
            .expect("read config dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {:?}",
            leftovers
        );

        let reloaded = load_rules(&config_dir.join("replication_rules.json"));
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded["bucket"].target_bucket, "mirror");
    }

    fn build_test_manager() -> ReplicationManager {
        let tmp = tempfile::tempdir().expect("tempdir");
        let manager = build_test_manager_at(tmp.path());
        std::mem::forget(tmp);
        manager
    }

    #[tokio::test]
    async fn healer_does_not_re_enqueue_outstanding_ledger_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        let rule = test_rule("bucket");
        put_pending_object(&manager, "bucket", "key").await;
        manager.set_rule(rule.clone()).unwrap();
        let entry = manager
            .prepare_ledger_entry("bucket", "key", &rule, ReplicationOpKind::Put, None)
            .await
            .unwrap();
        let depth_before = manager.queue_depth.load(Ordering::Relaxed);
        manager
            .enqueue_ledger_entries(&rule, vec![entry.clone()])
            .await;
        manager
            .enqueue_ledger_entries(&rule, vec![entry.clone()])
            .await;
        manager.process_pending_ledger().await;
        assert_eq!(
            manager.queue_depth.load(Ordering::Relaxed),
            depth_before.max(1)
        );
        assert!(manager.ledger_work_outstanding("bucket", &entry.identity));
        manager.release_outstanding("bucket", &entry.identity);
        assert!(!manager.ledger_work_outstanding("bucket", &entry.identity));
    }

    #[tokio::test]
    async fn missing_source_object_acks_its_ledger_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        let rule = test_rule("bucket");
        put_pending_object(&manager, "bucket", "key").await;
        manager.set_rule(rule.clone()).unwrap();
        let entry = manager
            .prepare_ledger_entry("bucket", "key", &rule, ReplicationOpKind::Put, None)
            .await
            .unwrap();
        manager
            .storage
            .delete_object("bucket", "key")
            .await
            .unwrap();
        let connection = manager.connections.get("connection").unwrap();
        assert_eq!(
            manager
                .replicate_task(
                    "bucket",
                    "key",
                    &rule,
                    &connection,
                    "write",
                    &entry.identity
                )
                .await,
            ReplicateOutcome::Skipped
        );
        let LoadResult::Loaded(entries) = manager
            .ledger
            .load("bucket", Some(&replication_rule_id(&rule)))
            .unwrap()
        else {
            panic!("ledger missing");
        };
        assert!(entries.is_empty());
    }

    fn test_failure(bucket: &str, key: &str, action: &str) -> ReplicationFailure {
        ReplicationFailure {
            object_key: key.to_string(),
            error_message: "boom".to_string(),
            timestamp: 0.0,
            failure_count: 1,
            bucket_name: bucket.to_string(),
            action: action.to_string(),
            last_error_code: None,
            pending_upload_id: None,
            pending_source_size: None,
            pending_source_etag: None,
            pending_part_size: None,
            permanent: false,
        }
    }

    fn pending_ledger_len(manager: &ReplicationManager, rule: &ReplicationRule) -> usize {
        match manager
            .ledger
            .load(&rule.bucket_name, Some(&replication_rule_id(rule)))
            .unwrap()
        {
            LoadResult::Loaded(entries) => entries.len(),
            _ => 0,
        }
    }

    #[tokio::test]
    async fn dropping_outstanding_guard_releases_reservation() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = Arc::new(build_test_manager_at(tmp.path()));
        let identity = LedgerKey {
            rule_id: "rule".to_string(),
            key: "key".to_string(),
            generation: "g".to_string(),
            kind: ReplicationOpKind::Put,
        };
        assert!(manager.reserve_outstanding("bucket", &identity, true));
        assert!(!manager.reserve_outstanding("bucket", &identity, true));
        let guard = OutstandingLedgerGuard {
            manager: manager.clone(),
            bucket: "bucket".to_string(),
            identity: identity.clone(),
        };
        drop(guard);
        assert!(!manager.ledger_work_outstanding("bucket", &identity));
    }

    #[tokio::test]
    async fn poisoned_source_acks_its_ledger_entry_and_clears_write_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        let rule = test_rule("bucket");
        put_pending_object(&manager, "bucket", "key").await;
        manager.set_rule(rule.clone()).unwrap();
        let entry = manager
            .prepare_ledger_entry("bucket", "key", &rule, ReplicationOpKind::Put, None)
            .await
            .unwrap();
        manager
            .failures
            .add("bucket", test_failure("bucket", "key", "write"));
        let mut metadata = manager
            .storage
            .get_object_metadata("bucket", "key")
            .await
            .unwrap();
        metadata.insert(
            myfsio_storage::fs_backend::META_KEY_CORRUPTED.to_string(),
            "true".to_string(),
        );
        manager
            .storage
            .put_object_metadata("bucket", "key", &metadata)
            .await
            .unwrap();
        let connection = manager.connections.get("connection").unwrap();
        assert_eq!(
            manager
                .replicate_task(
                    "bucket",
                    "key",
                    &rule,
                    &connection,
                    "write",
                    &entry.identity
                )
                .await,
            ReplicateOutcome::Skipped
        );
        assert_eq!(pending_ledger_len(&manager, &rule), 0);
        assert!(manager.failures.get("bucket", "key").is_none());
    }

    #[tokio::test]
    async fn healer_clears_failed_write_whose_source_was_deleted() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        let mut rule = test_rule("bucket");
        rule.sync_deletions = false;
        put_pending_object(&manager, "bucket", "key").await;
        manager.set_rule(rule.clone()).unwrap();
        manager
            .failures
            .add("bucket", test_failure("bucket", "key", "write"));
        manager
            .storage
            .delete_object("bucket", "key")
            .await
            .unwrap();
        let entry = manager
            .prepare_ledger_entry("bucket", "key", &rule, ReplicationOpKind::Put, None)
            .await
            .unwrap();
        let connection = manager.connections.get("connection").unwrap();
        assert_eq!(
            manager
                .replicate_task(
                    "bucket",
                    "key",
                    &rule,
                    &connection,
                    "write",
                    &entry.identity
                )
                .await,
            ReplicateOutcome::Skipped
        );
        assert!(manager.failures.get("bucket", "key").is_none());
        manager.heal_once(10).await;
        assert_eq!(pending_ledger_len(&manager, &rule), 0);
    }

    #[tokio::test]
    async fn stale_skipped_write_preserves_queued_delete_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        let rule = test_rule("bucket");
        put_pending_object(&manager, "bucket", "key").await;
        manager.set_rule(rule.clone()).unwrap();
        let entry = manager
            .prepare_ledger_entry("bucket", "key", &rule, ReplicationOpKind::Put, None)
            .await
            .unwrap();
        manager
            .storage
            .delete_object("bucket", "key")
            .await
            .unwrap();
        manager.failures.record_queued_delete("bucket", "key");
        let connection = manager.connections.get("connection").unwrap();
        assert_eq!(
            manager
                .replicate_task(
                    "bucket",
                    "key",
                    &rule,
                    &connection,
                    "write",
                    &entry.identity
                )
                .await,
            ReplicateOutcome::Skipped
        );
        let failure = manager.failures.get("bucket", "key").expect("delete kept");
        assert_eq!(failure.action, "delete");
    }

    #[test]
    fn concurrent_rule_updates_are_all_persisted() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = Arc::new(build_test_manager_at(tmp.path()));
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let manager = manager.clone();
                std::thread::spawn(move || {
                    manager
                        .set_rule(test_rule(&format!("bucket-{i:02}")))
                        .unwrap()
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(load_rules(manager.rules.path()).len(), 16);
    }

    fn build_test_manager_at(root: &Path) -> ReplicationManager {
        let storage = Arc::new(FsStorageBackend::new(root.to_path_buf()));
        let connections = Arc::new(ConnectionStore::new(root));
        if connections.get("connection").is_none() {
            connections
                .add(RemoteConnection {
                    id: "connection".to_string(),
                    name: "connection".to_string(),
                    endpoint_url: "http://127.0.0.1:9".to_string(),
                    access_key: "access".to_string(),
                    secret_key: "secret".to_string(),
                    region: "us-east-1".to_string(),
                    tuning: None,
                })
                .unwrap();
        }
        ReplicationManager::new(
            storage,
            connections,
            None,
            root,
            Duration::from_secs(5),
            Duration::from_secs(60),
            2,
            10 * 1024 * 1024,
            5000,
            true,
            Duration::from_secs(300),
            4,
            10_000,
            None,
            None,
        )
    }

    fn test_rule(bucket: &str) -> ReplicationRule {
        ReplicationRule {
            bucket_name: bucket.to_string(),
            target_connection_id: "connection".to_string(),
            target_bucket: "target".to_string(),
            enabled: true,
            mode: MODE_NEW_ONLY.to_string(),
            created_at: None,
            stats: ReplicationStats::default(),
            sync_deletions: true,
            last_pull_at: None,
            filter_prefix: None,
        }
    }

    async fn put_pending_object(manager: &ReplicationManager, bucket: &str, key: &str) {
        manager.storage.create_bucket(bucket).await.unwrap();
        manager
            .storage
            .put_object(
                bucket,
                key,
                Box::pin(std::io::Cursor::new(b"body".to_vec())),
                None,
            )
            .await
            .unwrap();
        let mut metadata = manager
            .storage
            .get_object_metadata(bucket, key)
            .await
            .unwrap();
        metadata.insert(
            REPLICATION_STATUS_KEY.to_string(),
            REPLICATION_STATUS_PENDING.to_string(),
        );
        manager
            .storage
            .put_object_metadata(bucket, key, &metadata)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn pending_entry_restart_reenqueues_without_sidecar_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        let rule = test_rule("bucket");
        manager.set_rule(rule.clone()).unwrap();
        manager
            .ledger
            .append(
                "bucket",
                LedgerKey {
                    rule_id: replication_rule_id(&rule),
                    key: "key".to_string(),
                    generation: "version-1".to_string(),
                    kind: ReplicationOpKind::Put,
                },
            )
            .unwrap();
        drop(manager);

        let manager = build_test_manager_at(tmp.path());
        manager.initialize_pending_ledgers().await;
        assert_eq!(manager.recovery_scan_ops.load(Ordering::Relaxed), 0);
        assert_eq!(manager.queue_depth(), 1);
    }

    #[tokio::test]
    async fn crash_after_remote_success_before_ack_restart_replays_idempotently() {
        use axum::body::Body;
        use axum::extract::State;
        use axum::http::{Method, Request, StatusCode};
        use axum::response::Response;
        use axum::Router;

        async fn remote(State(puts): State<Arc<AtomicUsize>>, request: Request<Body>) -> Response {
            let status = match *request.method() {
                Method::HEAD => StatusCode::NOT_FOUND,
                Method::PUT => {
                    puts.fetch_add(1, Ordering::Relaxed);
                    StatusCode::OK
                }
                Method::DELETE => StatusCode::NO_CONTENT,
                _ => StatusCode::OK,
            };
            Response::builder()
                .status(status)
                .body(Body::empty())
                .unwrap()
        }

        let puts = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().fallback(remote).with_state(puts.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        manager.connections.delete("connection").unwrap();
        manager
            .connections
            .add(RemoteConnection {
                id: "connection".to_string(),
                name: "connection".to_string(),
                endpoint_url: format!("http://{}", address),
                access_key: "access".to_string(),
                secret_key: "secret".to_string(),
                region: "us-east-1".to_string(),
                tuning: None,
            })
            .unwrap();
        let rule = test_rule("bucket");
        put_pending_object(&manager, "bucket", "key").await;
        manager.set_rule(rule.clone()).unwrap();
        let entry = manager
            .prepare_ledger_entry("bucket", "key", &rule, ReplicationOpKind::Put, None)
            .await
            .unwrap();
        manager.skip_next_ledger_ack.store(true, Ordering::Release);
        let connection = manager.connections.get("connection").unwrap();
        assert_eq!(
            manager
                .replicate_task(
                    "bucket",
                    "key",
                    &rule,
                    &connection,
                    "write",
                    &entry.identity,
                )
                .await,
            ReplicateOutcome::Succeeded
        );
        assert_eq!(puts.load(Ordering::Relaxed), 1);
        let LoadResult::Loaded(entries) = manager
            .ledger
            .load("bucket", Some(&replication_rule_id(&rule)))
            .unwrap()
        else {
            panic!("ledger missing");
        };
        assert_eq!(entries.len(), 1);
        drop(manager);

        let manager = build_test_manager_at(tmp.path());
        let LoadResult::Loaded(entries) = manager
            .ledger
            .load("bucket", Some(&replication_rule_id(&rule)))
            .unwrap()
        else {
            panic!("ledger missing");
        };
        let replay = &entries[0];
        let connection = manager.connections.get("connection").unwrap();
        assert_eq!(
            manager
                .replicate_task(
                    "bucket",
                    "key",
                    &rule,
                    &connection,
                    "write",
                    &replay.identity,
                )
                .await,
            ReplicateOutcome::Succeeded
        );
        assert_eq!(puts.load(Ordering::Relaxed), 2);
        let LoadResult::Loaded(entries) = manager
            .ledger
            .load("bucket", Some(&replication_rule_id(&rule)))
            .unwrap()
        else {
            panic!("ledger missing");
        };
        assert!(entries.is_empty());
        server.abort();
    }

    async fn failure_for_target_response(
        status: u16,
        body: &'static str,
        action: &str,
    ) -> ReplicationFailure {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback(move || async move {
            (axum::http::StatusCode::from_u16(status).unwrap(), body)
        });
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let failure = failure_for_endpoint(format!("http://{}", address), action).await;
        server.abort();
        failure
    }

    async fn failure_for_endpoint(endpoint_url: String, action: &str) -> ReplicationFailure {
        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        let connection = RemoteConnection {
            id: "connection".to_string(),
            name: "connection".to_string(),
            endpoint_url,
            access_key: "access".to_string(),
            secret_key: "secret".to_string(),
            region: "us-east-1".to_string(),
            tuning: None,
        };
        let rule = test_rule("bucket");
        put_pending_object(&manager, "bucket", "key").await;
        manager.set_rule(rule.clone()).unwrap();
        let entry = manager
            .prepare_ledger_entry("bucket", "key", &rule, op_kind_for_action(action), None)
            .await
            .unwrap();
        assert_eq!(
            manager
                .replicate_task("bucket", "key", &rule, &connection, action, &entry.identity)
                .await,
            ReplicateOutcome::Failed
        );
        manager.failures.get("bucket", "key").unwrap()
    }

    const ACCESS_DENIED_BODY: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <Error><Code>AccessDenied</Code><Message>writes rejected</Message></Error>";

    #[tokio::test]
    async fn rejected_write_and_delete_record_the_error_code_and_message() {
        for action in ["write", "delete"] {
            let failure = failure_for_target_response(403, ACCESS_DENIED_BODY, action).await;
            assert_eq!(failure.error_message, "AccessDenied: writes rejected");
            assert_eq!(failure.last_error_code.as_deref(), Some("AccessDenied"));
        }
    }

    #[tokio::test]
    async fn rejected_write_without_an_error_body_records_the_http_status() {
        let failure = failure_for_target_response(403, "", "write").await;
        assert_eq!(failure.error_message, "HTTP 403");
        assert_eq!(failure.last_error_code, None);
    }

    #[tokio::test]
    async fn unreachable_target_records_a_readable_cause() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let failure = failure_for_endpoint(format!("http://{}", address), "delete").await;
        let message = failure.error_message;
        assert!(message.contains("Connection refused"), "{message}");
        assert!(!message.contains("DispatchFailure"), "{message}");
        assert!(!message.contains('{'), "{message}");
    }

    #[test]
    fn missing_upload_is_recognized_from_the_error_detail() {
        let mut err = upload_err(None, "HTTP 404");
        assert!(!err.is_no_such_upload());
        err.detail = Some("ServiceError(NoSuchUpload(..))".to_string());
        assert!(err.is_no_such_upload());
    }

    #[tokio::test]
    async fn versioned_delete_and_delete_marker_restart_replay_actions() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        let rule = test_rule("bucket");
        manager.set_rule(rule.clone()).unwrap();
        for (generation, kind) in [
            ("version-1", ReplicationOpKind::Delete),
            ("marker-version-2", ReplicationOpKind::DeleteMarker),
        ] {
            manager
                .ledger
                .append(
                    "bucket",
                    LedgerKey {
                        rule_id: replication_rule_id(&rule),
                        key: format!("key-{}", generation),
                        generation: generation.to_string(),
                        kind,
                    },
                )
                .unwrap();
        }
        drop(manager);

        let manager = build_test_manager_at(tmp.path());
        manager.initialize_pending_ledgers().await;
        assert_eq!(manager.recovery_scan_ops.load(Ordering::Relaxed), 0);
        let mut receiver = manager.work_receiver.lock().take().unwrap();
        let first = receiver.try_recv().unwrap();
        let second = receiver.try_recv().unwrap();
        assert_eq!(first.action, "delete");
        assert_eq!(first.ledger_identity.kind, ReplicationOpKind::Delete);
        assert_eq!(second.action, "delete");
        assert_eq!(second.ledger_identity.kind, ReplicationOpKind::DeleteMarker);
    }

    #[tokio::test]
    async fn corrupt_ledger_journal_recovery_scan_rediscovers_pending_sidecar() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        let rule = test_rule("bucket");
        put_pending_object(&manager, "bucket", "key").await;
        manager.set_rule(rule.clone()).unwrap();
        manager.ledger.replace("bucket", Vec::new()).unwrap();
        std::fs::write(manager.ledger.journal_path("bucket"), b"{bad-json}\n").unwrap();
        drop(manager);

        let manager = build_test_manager_at(tmp.path());
        manager.initialize_pending_ledgers().await;
        assert!(manager.recovery_scan_ops.load(Ordering::Relaxed) > 0);
        let LoadResult::Loaded(entries) = manager
            .ledger
            .load("bucket", Some(&replication_rule_id(&rule)))
            .unwrap()
        else {
            panic!("ledger missing");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].identity.key, "key");
    }

    #[tokio::test]
    async fn pre_ledger_migration_scans_once_then_restart_scans_zero() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = build_test_manager_at(tmp.path());
        let rule = test_rule("bucket");
        put_pending_object(&manager, "bucket", "key").await;
        manager.set_rule(rule.clone()).unwrap();
        manager.initialize_pending_ledgers().await;
        assert!(manager.recovery_scan_ops.load(Ordering::Relaxed) > 0);
        drop(manager);

        let manager = build_test_manager_at(tmp.path());
        manager.initialize_pending_ledgers().await;
        assert_eq!(manager.recovery_scan_ops.load(Ordering::Relaxed), 0);
        assert_eq!(manager.queue_depth(), 1);
    }

    fn empty_failure(key: &str) -> ReplicationFailure {
        ReplicationFailure {
            object_key: key.into(),
            error_message: "x".into(),
            timestamp: 0.0,
            failure_count: 1,
            bucket_name: "b".into(),
            action: "write".into(),
            last_error_code: None,
            pending_upload_id: None,
            pending_source_size: None,
            pending_source_etag: None,
            pending_part_size: None,
            permanent: false,
        }
    }

    #[test]
    fn failure_store_tracks_permanent_flag_across_updates() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = ReplicationFailureStore::new(tmp.path().to_path_buf(), 50);
        let mut refusal = empty_failure("k");
        refusal.permanent = true;
        store.add("b", refusal);
        assert!(store.get("b", "k").expect("present").permanent);

        store.add("b", empty_failure("k"));
        assert!(!store.get("b", "k").expect("present").permanent);

        let mut refusal = empty_failure("k");
        refusal.permanent = true;
        store.add("b", refusal);
        store.record_queued_delete("b", "k");
        assert!(!store.get("b", "k").expect("present").permanent);
    }

    #[test]
    fn healer_skips_permanent_refusals_regardless_of_attempts() {
        let mut failure = empty_failure("k");
        failure.failure_count = 1;
        assert!(!healer_should_skip(&failure, 12));

        failure.permanent = true;
        assert!(healer_should_skip(&failure, 12));

        failure.permanent = false;
        failure.failure_count = 12;
        assert!(healer_should_skip(&failure, 12));
    }

    fn upload_err(code: Option<&str>, transient_msg: &str) -> ReplicationUploadError {
        ReplicationUploadError {
            code: code.map(|s| s.to_string()),
            message: transient_msg.to_string(),
            detail: None,
            is_no_such_bucket: false,
            pending_mpu: None,
            clears_pending: false,
        }
    }

    #[test]
    fn is_transient_classifies_transport_errors_as_retryable() {
        assert!(is_transient_upload_error(&upload_err(
            None,
            "connection reset"
        )));
    }

    #[test]
    fn is_transient_classifies_known_5xx_as_retryable() {
        for code in [
            "RequestTimeout",
            "SlowDown",
            "InternalError",
            "ServiceUnavailable",
            "BadDigest",
            "BodyStalled",
            "PartialUpload",
        ] {
            assert!(
                is_transient_upload_error(&upload_err(Some(code), code)),
                "expected {} transient",
                code
            );
        }
    }

    #[test]
    fn is_transient_classifies_permanent_errors_as_non_retryable() {
        for code in [
            "AccessDenied",
            "EntityTooLarge",
            "InvalidArgument",
            "NoSuchKey",
            "InvalidPart",
            "EntityTooSmall",
            "InvalidPartOrder",
            "MalformedXML",
            "PartTaskPanic",
        ] {
            assert!(
                !is_transient_upload_error(&upload_err(Some(code), code)),
                "expected {} non-transient",
                code
            );
        }
    }

    #[test]
    fn is_transient_no_such_bucket_is_never_retryable() {
        let err = ReplicationUploadError {
            code: None,
            message: "no such bucket".to_string(),
            detail: None,
            is_no_such_bucket: true,
            pending_mpu: None,
            clears_pending: false,
        };
        assert!(!is_transient_upload_error(&err));
    }

    fn failure_with_pending(
        key: &str,
        upload_id: &str,
        size: u64,
        etag: &str,
        part_size: u64,
    ) -> ReplicationFailure {
        let mut f = empty_failure(key);
        f.pending_upload_id = Some(upload_id.into());
        f.pending_source_size = Some(size);
        f.pending_source_etag = Some(etag.into());
        f.pending_part_size = Some(part_size);
        f
    }

    #[test]
    fn failure_store_preserves_pending_upload_id_when_new_failure_has_none() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = ReplicationFailureStore::new(tmp.path().to_path_buf(), 50);
        store.add(
            "b",
            failure_with_pending("k", "upload-1", 2048, "etag-1", 256),
        );
        store.add("b", empty_failure("k"));
        let got = store.get("b", "k").expect("present");
        assert_eq!(got.pending_upload_id.as_deref(), Some("upload-1"));
        assert_eq!(got.pending_source_size, Some(2048));
        assert_eq!(got.pending_source_etag.as_deref(), Some("etag-1"));
        assert_eq!(got.pending_part_size, Some(256));
        assert_eq!(got.failure_count, 2);
    }

    #[test]
    fn failure_store_overwrites_pending_upload_id_and_identity_when_new_failure_has_one() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = ReplicationFailureStore::new(tmp.path().to_path_buf(), 50);
        store.add(
            "b",
            failure_with_pending("k", "upload-1", 2048, "etag-1", 256),
        );
        store.add(
            "b",
            failure_with_pending("k", "upload-2", 4096, "etag-2", 512),
        );
        let got = store.get("b", "k").expect("present");
        assert_eq!(got.pending_upload_id.as_deref(), Some("upload-2"));
        assert_eq!(got.pending_source_size, Some(4096));
        assert_eq!(got.pending_source_etag.as_deref(), Some("etag-2"));
        assert_eq!(got.pending_part_size, Some(512));
    }

    #[test]
    fn failure_store_updates_action_and_clears_write_resume_for_delete() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = ReplicationFailureStore::new(tmp.path().to_path_buf(), 50);
        store.add(
            "b",
            failure_with_pending("k", "upload-1", 2048, "etag-1", 256),
        );
        let mut delete = empty_failure("k");
        delete.action = "delete".to_string();
        store.add("b", delete);
        let got = store.get("b", "k").expect("present");
        assert_eq!(got.action, "delete");
        assert!(got.pending_upload_id.is_none());
        assert!(got.pending_source_size.is_none());
        assert!(got.pending_source_etag.is_none());
        assert!(got.pending_part_size.is_none());
    }

    #[test]
    fn pending_mpu_if_complete_requires_all_four_fields() {
        let mut f = empty_failure("k");
        assert!(f.pending_mpu_if_complete().is_none());
        f.pending_upload_id = Some("u".into());
        assert!(f.pending_mpu_if_complete().is_none());
        f.pending_source_size = Some(1);
        assert!(f.pending_mpu_if_complete().is_none());
        f.pending_source_etag = Some("e".into());
        assert!(f.pending_mpu_if_complete().is_none());
        f.pending_part_size = Some(8 * 1024 * 1024);
        let pending = f.pending_mpu_if_complete().expect("complete");
        assert_eq!(pending.upload_id, "u");
        assert_eq!(pending.source_size, 1);
        assert_eq!(pending.source_etag, "e");
        assert_eq!(pending.part_size, 8 * 1024 * 1024);
    }

    #[test]
    fn pending_mpu_ref_matches_source_only_when_size_and_etag_match() {
        let pending = PendingMpuRef {
            upload_id: "u".into(),
            source_size: 100,
            source_etag: "abc".into(),
            part_size: 8 * 1024 * 1024,
        };
        assert!(pending.matches_source(100, Some("abc")));
        assert!(!pending.matches_source(101, Some("abc")));
        assert!(!pending.matches_source(100, Some("xyz")));
        assert!(!pending.matches_source(100, None));
    }

    #[test]
    fn clear_pending_mpu_only_touches_identity_fields() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = ReplicationFailureStore::new(tmp.path().to_path_buf(), 50);
        let mut f = failure_with_pending("k", "u", 1, "e", 256);
        f.failure_count = 7;
        store.add("b", f);
        assert!(store.clear_pending_mpu("b", "k"));
        let got = store.get("b", "k").expect("still present");
        assert!(got.pending_upload_id.is_none());
        assert!(got.pending_source_size.is_none());
        assert!(got.pending_source_etag.is_none());
        assert!(got.pending_part_size.is_none());
        assert_eq!(got.failure_count, 7);
        assert!(!store.clear_pending_mpu("b", "k"));
    }

    #[test]
    fn upload_error_default_does_not_clear_pending() {
        let err = upload_err(Some("RequestTimeout"), "RequestTimeout");
        assert!(!err.clears_pending);
    }

    #[tokio::test]
    async fn watchdog_fires_when_no_bytes_ever_read() {
        let progress = ProgressTracker::new();
        let result = tokio::time::timeout(
            Duration::from_millis(1500),
            body_stall_watchdog(progress, Duration::from_millis(300)),
        )
        .await;
        assert!(
            result.is_ok(),
            "watchdog must fire when zero bytes ever flow"
        );
    }

    #[tokio::test]
    async fn watchdog_does_not_fire_while_progress_continues() {
        let progress = ProgressTracker::new();
        let driver = {
            let progress = progress.clone();
            tokio::spawn(async move {
                for _ in 0..6 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    progress.record(1024);
                }
            })
        };
        let result = tokio::time::timeout(
            Duration::from_millis(900),
            body_stall_watchdog(progress, Duration::from_millis(500)),
        )
        .await;
        let _ = driver.await;
        assert!(
            result.is_err(),
            "watchdog must not fire while bytes are still flowing"
        );
    }

    #[tokio::test]
    async fn watchdog_fires_after_progress_then_stalls() {
        let progress = ProgressTracker::new();
        progress.record(1024);
        let result = tokio::time::timeout(
            Duration::from_millis(1500),
            body_stall_watchdog(progress, Duration::from_millis(300)),
        )
        .await;
        assert!(
            result.is_ok(),
            "watchdog must fire once progress stops for the timeout window"
        );
    }

    #[tokio::test]
    async fn progress_tracker_records_byte_reads() {
        use tokio::io::AsyncReadExt;
        let progress = ProgressTracker::new();
        let data: &[u8] = b"hello world";
        let mut reader = ProgressReader::new(data, progress.clone());
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello world");
        assert_eq!(progress.bytes_read(), 11);
    }

    #[tokio::test]
    async fn replication_segment_source_reopens_ranges_without_materializing() {
        use tokio::io::AsyncReadExt;
        let tmp = tempfile::tempdir().unwrap();
        let original = tmp.path().join("original");
        let holding = tmp.path().join("holding");
        std::fs::create_dir_all(&original).unwrap();
        std::fs::create_dir_all(&holding).unwrap();
        let parts = [b"abcdef".as_slice(), b"ghijkl".as_slice()];
        let mut linked = Vec::new();
        for (ordinal, part) in parts.iter().enumerate() {
            let source_path = original.join(format!("part-{ordinal}"));
            let linked_path = holding.join(format!("part-{ordinal}"));
            std::fs::write(&source_path, part).unwrap();
            std::fs::hard_link(&source_path, &linked_path).unwrap();
            linked.push((linked_path, part.len() as u64));
        }
        let source = ReplicationSource::Segments {
            paths: myfsio_storage::segments::SegmentPaths::with_cleanup(linked, holding.clone()),
            total: 12,
        };
        std::fs::remove_dir_all(&original).unwrap();

        let mut first = source.open_range(0, 6).await.unwrap();
        let mut first_bytes = Vec::new();
        first.read_to_end(&mut first_bytes).await.unwrap();
        assert_eq!(first_bytes, b"abcdef");
        let mut crossing = source.open_range(4, 4).await.unwrap();
        let mut crossing_bytes = Vec::new();
        crossing.read_to_end(&mut crossing_bytes).await.unwrap();
        assert_eq!(crossing_bytes, b"efgh");
        drop(first);
        drop(crossing);
        assert!(holding.exists());
        drop(source);
        assert!(!holding.exists());
    }

    #[test]
    fn compute_part_size_uses_tuning_when_under_max_parts() {
        let tuning = ResolvedTuning {
            part_size_bytes: 32 * 1024 * 1024,
            multipart_concurrency: 12,
            part_buffer_bytes: 2 * 1024 * 1024,
            mpu_in_place_retries: 5,
        };
        let one_gb: u64 = 1024 * 1024 * 1024;
        assert_eq!(compute_part_size(one_gb, &tuning), 32 * 1024 * 1024);
    }

    #[test]
    fn compute_part_size_grows_to_keep_total_parts_under_cap() {
        let tuning = ResolvedTuning {
            part_size_bytes: 5 * 1024 * 1024,
            multipart_concurrency: 4,
            part_buffer_bytes: 1024 * 1024,
            mpu_in_place_retries: 3,
        };
        let huge: u64 = 200 * 1024 * 1024 * 1024;
        let part_size = compute_part_size(huge, &tuning);
        let parts = huge.div_ceil(part_size);
        assert!(
            parts <= MULTIPART_MAX_PARTS,
            "{} > {}",
            parts,
            MULTIPART_MAX_PARTS
        );
        assert!(part_size > 5 * 1024 * 1024);
    }

    fn debug_internal(s: &InternalStartRun) -> &'static str {
        match s {
            InternalStartRun::Started(_) => "Started",
            InternalStartRun::AlreadyRunning(_) => "AlreadyRunning",
            InternalStartRun::Conflict { .. } => "Conflict",
        }
    }
}
