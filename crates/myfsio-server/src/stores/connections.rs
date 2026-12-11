use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

const ENCRYPTED_PREFIX: &str = "enc:";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteConnection {
    pub id: String,
    pub name: String,
    pub endpoint_url: String,
    pub access_key: String,
    pub secret_key: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default)]
    pub tuning: Option<TransferTuning>,
}

impl RemoteConnection {
    pub fn resolved_tuning(&self) -> ResolvedTuning {
        self.tuning
            .as_ref()
            .map(|t| t.resolve())
            .unwrap_or_else(ResolvedTuning::legacy_default)
    }
}

fn default_region() -> String {
    "us-east-1".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransferTuning {
    #[serde(default)]
    pub profile: Option<TuningProfile>,
    #[serde(default)]
    pub part_size_bytes: Option<u64>,
    #[serde(default)]
    pub multipart_concurrency: Option<usize>,
    #[serde(default)]
    pub part_buffer_bytes: Option<usize>,
    #[serde(default)]
    pub mpu_in_place_retries: Option<u32>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TuningProfile {
    SsdLan,
    SsdWan,
    HddLan,
    HddWan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedTuning {
    pub part_size_bytes: u64,
    pub multipart_concurrency: usize,
    pub part_buffer_bytes: usize,
    pub mpu_in_place_retries: u32,
}

const S3_MIN_PART_BYTES: u64 = 5 * 1024 * 1024;
const TUNING_MAX_PART_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const TUNING_MAX_CONCURRENCY: usize = 64;
const TUNING_MAX_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const TUNING_MAX_IN_PLACE_RETRIES: u32 = 10;

impl ResolvedTuning {
    pub const fn legacy_default() -> Self {
        Self {
            part_size_bytes: 8 * 1024 * 1024,
            multipart_concurrency: 4,
            part_buffer_bytes: 1024 * 1024,
            mpu_in_place_retries: 3,
        }
    }

    fn clamp(self) -> Self {
        Self {
            part_size_bytes: self
                .part_size_bytes
                .clamp(S3_MIN_PART_BYTES, TUNING_MAX_PART_BYTES),
            multipart_concurrency: self.multipart_concurrency.clamp(1, TUNING_MAX_CONCURRENCY),
            part_buffer_bytes: self
                .part_buffer_bytes
                .clamp(64 * 1024, TUNING_MAX_BUFFER_BYTES),
            mpu_in_place_retries: self.mpu_in_place_retries.min(TUNING_MAX_IN_PLACE_RETRIES),
        }
    }
}

impl TuningProfile {
    pub fn defaults(self) -> ResolvedTuning {
        match self {
            Self::SsdLan => ResolvedTuning {
                part_size_bytes: 8 * 1024 * 1024,
                multipart_concurrency: 4,
                part_buffer_bytes: 1024 * 1024,
                mpu_in_place_retries: 3,
            },
            Self::SsdWan => ResolvedTuning {
                part_size_bytes: 32 * 1024 * 1024,
                multipart_concurrency: 12,
                part_buffer_bytes: 2 * 1024 * 1024,
                mpu_in_place_retries: 5,
            },
            Self::HddLan => ResolvedTuning {
                part_size_bytes: 32 * 1024 * 1024,
                multipart_concurrency: 2,
                part_buffer_bytes: 4 * 1024 * 1024,
                mpu_in_place_retries: 3,
            },
            Self::HddWan => ResolvedTuning {
                part_size_bytes: 64 * 1024 * 1024,
                multipart_concurrency: 2,
                part_buffer_bytes: 4 * 1024 * 1024,
                mpu_in_place_retries: 5,
            },
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SsdLan => "ssd_lan",
            Self::SsdWan => "ssd_wan",
            Self::HddLan => "hdd_lan",
            Self::HddWan => "hdd_wan",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "ssd_lan" => Some(Self::SsdLan),
            "ssd_wan" => Some(Self::SsdWan),
            "hdd_lan" => Some(Self::HddLan),
            "hdd_wan" => Some(Self::HddWan),
            _ => None,
        }
    }
}

impl TransferTuning {
    pub fn resolve(&self) -> ResolvedTuning {
        let base = self
            .profile
            .map(|p| p.defaults())
            .unwrap_or_else(ResolvedTuning::legacy_default);
        ResolvedTuning {
            part_size_bytes: self.part_size_bytes.unwrap_or(base.part_size_bytes),
            multipart_concurrency: self
                .multipart_concurrency
                .unwrap_or(base.multipart_concurrency),
            part_buffer_bytes: self.part_buffer_bytes.unwrap_or(base.part_buffer_bytes),
            mpu_in_place_retries: self
                .mpu_in_place_retries
                .unwrap_or(base.mpu_in_place_retries),
        }
        .clamp()
    }

    pub fn is_empty(&self) -> bool {
        self.profile.is_none()
            && self.part_size_bytes.is_none()
            && self.multipart_concurrency.is_none()
            && self.part_buffer_bytes.is_none()
            && self.mpu_in_place_retries.is_none()
    }
}

pub struct ConnectionStore {
    path: PathBuf,
    encryption_key: String,
    inner: Arc<RwLock<Vec<RemoteConnection>>>,
}

impl ConnectionStore {
    pub fn new(storage_root: &Path) -> Self {
        let path = storage_root
            .join(".myfsio.sys")
            .join("config")
            .join("connections.json");
        let encryption_key = load_or_create_key(storage_root);
        let connections = match load_from_disk(&path, &encryption_key) {
            Ok(connections) => connections,
            Err(err) => {
                preserve_unreadable_connections(&path, &err.to_string());
                Vec::new()
            }
        };
        Self {
            path,
            encryption_key,
            inner: Arc::new(RwLock::new(connections)),
        }
    }

    pub fn reload(&self) {
        match load_from_disk(&self.path, &self.encryption_key) {
            Ok(loaded) => *self.inner.write() = loaded,
            Err(err) => tracing::error!(
                path = %self.path.display(),
                error = %err,
                "Remote connection store is unreadable; kept the connections already in memory instead of dropping every replication target"
            ),
        }
    }

    pub fn list(&self) -> Vec<RemoteConnection> {
        self.inner.read().clone()
    }

    pub fn get(&self, id: &str) -> Option<RemoteConnection> {
        self.inner.read().iter().find(|c| c.id == id).cloned()
    }

    pub fn add(&self, connection: RemoteConnection) -> std::io::Result<()> {
        let mut guard = self.inner.write();
        let mut updated = guard.clone();
        if let Some(existing) = updated.iter_mut().find(|c| c.id == connection.id) {
            *existing = connection;
        } else {
            updated.push(connection);
        }
        self.save(&updated)?;
        *guard = updated;
        Ok(())
    }

    pub fn delete(&self, id: &str) -> std::io::Result<bool> {
        let mut guard = self.inner.write();
        let mut updated = guard.clone();
        updated.retain(|c| c.id != id);
        if updated.len() == guard.len() {
            return Ok(false);
        }
        self.save(&updated)?;
        *guard = updated;
        Ok(true)
    }

    fn save(&self, connections: &[RemoteConnection]) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut snapshot = connections.to_vec();
        for conn in &mut snapshot {
            let token =
                myfsio_auth::fernet::encrypt(&self.encryption_key, conn.secret_key.as_bytes())
                    .map_err(|err| {
                        std::io::Error::other(format!(
                            "failed to encrypt secret for connection {}: {}",
                            conn.id, err
                        ))
                    })?;
            conn.secret_key = format!("{}{}", ENCRYPTED_PREFIX, token);
        }
        let bytes = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        myfsio_common::fs_util::atomic_write_secret_file(&self.path, &bytes)
    }
}

fn ephemeral_connection_key() -> String {
    let mut key = [0u8; 32];
    rand::fill(&mut key);
    tracing::error!(
        "Using an in-memory connection encryption key; connection secrets saved now cannot be decrypted after a restart"
    );
    URL_SAFE.encode(key)
}

fn load_or_create_key(storage_root: &Path) -> String {
    let key_path = storage_root
        .join(".myfsio.sys")
        .join("config")
        .join(".connections_key");
    let existing = match std::fs::read_to_string(&key_path) {
        Ok(text) => Some(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            tracing::error!(
                path = %key_path.display(),
                "Connection encryption key could not be read ({}); refusing to replace it. Fix the file's permissions and restart, or move it aside to start over with new connections.",
                err
            );
            return ephemeral_connection_key();
        }
    };
    if let Some(text) = existing {
        let trimmed = text.trim();
        let valid = URL_SAFE
            .decode(trimmed)
            .map(|decoded| decoded.len() == 32)
            .unwrap_or(false);
        if valid {
            if let Err(err) = myfsio_common::fs_util::restrict_secret_permissions(&key_path) {
                tracing::debug!(
                    "Failed to restrict permissions on {}: {}",
                    key_path.display(),
                    err
                );
            }
            return trimmed.to_string();
        }
        let preserved = key_path.with_file_name(format!(
            ".connections_key.corrupt-{}",
            chrono::Utc::now().timestamp()
        ));
        match std::fs::rename(&key_path, &preserved) {
            Ok(()) => tracing::error!(
                path = %key_path.display(),
                preserved_path = %preserved.display(),
                "Connection encryption key is not valid 32-byte material; preserved it and generated a new key. Existing encrypted connection secrets can no longer be decrypted; restore the preserved file to recover them."
            ),
            Err(rename_error) => {
                tracing::error!(
                    path = %key_path.display(),
                    rename_error = %rename_error,
                    "Connection encryption key is not valid 32-byte material and could not be preserved; refusing to overwrite it"
                );
                return ephemeral_connection_key();
            }
        }
    }
    let mut key = [0u8; 32];
    rand::fill(&mut key);
    let encoded = URL_SAFE.encode(key);
    if let Some(parent) = key_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(err) =
        myfsio_common::fs_util::atomic_write_secret_file(&key_path, encoded.as_bytes())
    {
        tracing::error!(
            path = %key_path.display(),
            "Failed to persist the connection encryption key ({}); connection secrets will not survive a restart",
            err
        );
    }
    encoded
}

fn preserve_unreadable_connections(path: &Path, reason: &str) {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("connections.json");
    let preserved =
        path.with_file_name(format!("{name}.corrupt-{}", chrono::Utc::now().timestamp()));
    match std::fs::rename(path, &preserved) {
        Ok(()) => tracing::error!(
            path = %path.display(),
            preserved_path = %preserved.display(),
            reason,
            "Remote connection store is unreadable; preserved it and started with no connections. Every replication target and its credentials must be re-created."
        ),
        Err(rename_error) => tracing::error!(
            path = %path.display(),
            reason,
            rename_error = %rename_error,
            "Remote connection store is unreadable and could not be preserved; started with no connections"
        ),
    }
}

fn load_from_disk(path: &Path, encryption_key: &str) -> std::io::Result<Vec<RemoteConnection>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let raw: Vec<RemoteConnection> = serde_json::from_str(&text).map_err(std::io::Error::other)?;
    let mut connections = Vec::with_capacity(raw.len());
    for mut conn in raw {
        if let Some(token) = conn.secret_key.strip_prefix(ENCRYPTED_PREFIX) {
            match myfsio_auth::fernet::decrypt(encryption_key, token) {
                Ok(plaintext) => match String::from_utf8(plaintext) {
                    Ok(s) => conn.secret_key = s,
                    Err(_) => {
                        tracing::error!(
                            "Connection '{}' (id={}) decrypted to non-UTF-8 secret; skipping. Recreate the connection to restore replication.",
                            conn.name,
                            conn.id
                        );
                        continue;
                    }
                },
                Err(err) => {
                    tracing::error!(
                        "Connection '{}' (id={}) has an undecryptable secret_key ({}). Skipping. Common cause: .myfsio.sys/config/.connections_key was rotated/lost. Recreate the connection.",
                        conn.name,
                        conn.id,
                        err
                    );
                    continue;
                }
            }
        }
        connections.push(conn);
    }
    Ok(connections)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_connection(id: &str, secret: &str) -> RemoteConnection {
        RemoteConnection {
            id: id.to_string(),
            name: format!("conn-{}", id),
            endpoint_url: "http://example.invalid".to_string(),
            access_key: "AKTEST".to_string(),
            secret_key: secret.to_string(),
            region: default_region(),
            tuning: None,
        }
    }

    #[test]
    fn connection_secret_round_trips_across_reload() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConnectionStore::new(dir.path());
        store.add(sample_connection("c1", "super-secret")).unwrap();

        let stored = std::fs::read_to_string(
            dir.path()
                .join(".myfsio.sys")
                .join("config")
                .join("connections.json"),
        )
        .unwrap();
        assert!(!stored.contains("super-secret"));

        let reopened = ConnectionStore::new(dir.path());
        assert_eq!(reopened.get("c1").unwrap().secret_key, "super-secret");
    }

    #[test]
    fn secret_with_encrypted_prefix_is_still_encrypted_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConnectionStore::new(dir.path());
        store
            .add(sample_connection("c1", "enc:plain-looking"))
            .unwrap();

        let stored = std::fs::read_to_string(
            dir.path()
                .join(".myfsio.sys")
                .join("config")
                .join("connections.json"),
        )
        .unwrap();
        assert!(!stored.contains("plain-looking"));

        let reopened = ConnectionStore::new(dir.path());
        assert_eq!(reopened.get("c1").unwrap().secret_key, "enc:plain-looking");
    }

    #[test]
    fn encryption_failure_fails_closed_without_writing_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ConnectionStore::new(dir.path());
        store.encryption_key = "not-a-valid-key".to_string();

        assert!(store.add(sample_connection("c1", "super-secret")).is_err());
        assert!(store.get("c1").is_none());
        let path = dir
            .path()
            .join(".myfsio.sys")
            .join("config")
            .join("connections.json");
        assert!(
            !path.exists()
                || !std::fs::read_to_string(&path)
                    .unwrap()
                    .contains("super-secret")
        );
    }

    #[test]
    fn concurrent_adds_are_all_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ConnectionStore::new(dir.path()));
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let store = store.clone();
                std::thread::spawn(move || {
                    store
                        .add(sample_connection(&format!("c{i}"), "secret"))
                        .unwrap()
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let reopened = ConnectionStore::new(dir.path());
        assert_eq!(reopened.list().len(), 16);
    }

    #[test]
    fn absent_connection_file_loads_empty_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConnectionStore::new(dir.path());
        assert!(store.list().is_empty());

        let path = dir
            .path()
            .join(".myfsio.sys")
            .join("config")
            .join("connections.json");
        assert!(!path.exists());
        assert!(load_from_disk(&path, "unused").unwrap().is_empty());
    }

    #[test]
    fn damaged_connection_file_is_preserved_instead_of_silently_emptied() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConnectionStore::new(dir.path());
        store.add(sample_connection("c1", "super-secret")).unwrap();

        let config_dir = dir.path().join(".myfsio.sys").join("config");
        let path = config_dir.join("connections.json");
        std::fs::write(&path, "[{not json").unwrap();

        assert!(load_from_disk(&path, &store.encryption_key).is_err());

        store.reload();
        assert_eq!(
            store.get("c1").unwrap().secret_key,
            "super-secret",
            "a damaged file must not wipe the in-memory targets"
        );

        let reopened = ConnectionStore::new(dir.path());
        assert!(reopened.list().is_empty());
        assert!(!path.exists());
        let names: Vec<String> = std::fs::read_dir(&config_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        assert!(names
            .iter()
            .any(|name| name.starts_with("connections.json.corrupt-")));
    }

    #[test]
    fn damaged_connection_key_is_preserved_instead_of_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConnectionStore::new(dir.path());
        store.add(sample_connection("c1", "super-secret")).unwrap();

        let config_dir = dir.path().join(".myfsio.sys").join("config");
        let key_path = config_dir.join(".connections_key");
        let original = std::fs::read_to_string(&key_path).unwrap();
        std::fs::write(&key_path, "not-valid-key-material").unwrap();

        let reopened = ConnectionStore::new(dir.path());
        assert!(
            reopened.get("c1").is_none(),
            "entries encrypted with the lost key cannot be decrypted"
        );

        let preserved: Vec<String> = std::fs::read_dir(&config_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with(".connections_key.corrupt-"))
            .collect();
        assert_eq!(preserved.len(), 1, "the damaged key file must be preserved");
        assert_eq!(
            std::fs::read_to_string(config_dir.join(&preserved[0])).unwrap(),
            "not-valid-key-material"
        );
        assert_ne!(std::fs::read_to_string(&key_path).unwrap(), original);
    }

    #[test]
    fn connection_saves_leave_no_temp_residue() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConnectionStore::new(dir.path());
        store.add(sample_connection("c1", "one")).unwrap();
        store.add(sample_connection("c2", "two")).unwrap();
        store.delete("c1").unwrap();

        let mut names: Vec<String> =
            std::fs::read_dir(dir.path().join(".myfsio.sys").join("config"))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
                .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                ".connections_key".to_string(),
                "connections.json".to_string()
            ]
        );

        let reopened = ConnectionStore::new(dir.path());
        assert!(reopened.get("c1").is_none());
        assert_eq!(reopened.get("c2").unwrap().secret_key, "two");
    }

    #[cfg(unix)]
    #[test]
    fn connection_secret_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = ConnectionStore::new(dir.path());
        store.add(sample_connection("c1", "super-secret")).unwrap();

        let config_dir = dir.path().join(".myfsio.sys").join("config");
        for name in [".connections_key", "connections.json"] {
            let mode = std::fs::metadata(config_dir.join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{}", name);
        }
    }

    #[test]
    fn legacy_default_uses_documented_values() {
        let r = ResolvedTuning::legacy_default();
        assert_eq!(r.part_size_bytes, 8 * 1024 * 1024);
        assert_eq!(r.multipart_concurrency, 4);
        assert_eq!(r.part_buffer_bytes, 1024 * 1024);
        assert_eq!(r.mpu_in_place_retries, 3);
    }

    #[test]
    fn empty_tuning_resolves_to_legacy_default() {
        let t = TransferTuning::default();
        assert_eq!(t.resolve(), ResolvedTuning::legacy_default());
    }

    #[test]
    fn ssd_wan_profile_defaults() {
        let r = TuningProfile::SsdWan.defaults();
        assert_eq!(r.part_size_bytes, 32 * 1024 * 1024);
        assert_eq!(r.multipart_concurrency, 12);
        assert_eq!(r.part_buffer_bytes, 2 * 1024 * 1024);
        assert_eq!(r.mpu_in_place_retries, 5);
    }

    #[test]
    fn hdd_wan_profile_defaults() {
        let r = TuningProfile::HddWan.defaults();
        assert_eq!(r.part_size_bytes, 64 * 1024 * 1024);
        assert_eq!(r.multipart_concurrency, 2);
        assert_eq!(r.part_buffer_bytes, 4 * 1024 * 1024);
        assert_eq!(r.mpu_in_place_retries, 5);
    }

    #[test]
    fn explicit_overrides_beat_profile() {
        let t = TransferTuning {
            profile: Some(TuningProfile::SsdWan),
            multipart_concurrency: Some(20),
            part_size_bytes: None,
            part_buffer_bytes: None,
            mpu_in_place_retries: None,
        };
        let r = t.resolve();
        assert_eq!(r.multipart_concurrency, 20);
        assert_eq!(r.part_size_bytes, 32 * 1024 * 1024);
    }

    #[test]
    fn override_alone_falls_back_to_legacy_for_unset() {
        let t = TransferTuning {
            profile: None,
            multipart_concurrency: Some(8),
            part_size_bytes: None,
            part_buffer_bytes: None,
            mpu_in_place_retries: None,
        };
        let r = t.resolve();
        assert_eq!(r.multipart_concurrency, 8);
        assert_eq!(r.part_size_bytes, 8 * 1024 * 1024);
        assert_eq!(r.mpu_in_place_retries, 3);
    }

    #[test]
    fn part_size_clamped_to_s3_minimum() {
        let t = TransferTuning {
            part_size_bytes: Some(1024),
            ..TransferTuning::default()
        };
        assert_eq!(t.resolve().part_size_bytes, S3_MIN_PART_BYTES);
    }

    #[test]
    fn concurrency_clamped_to_at_least_one() {
        let t = TransferTuning {
            multipart_concurrency: Some(0),
            ..TransferTuning::default()
        };
        assert_eq!(t.resolve().multipart_concurrency, 1);
    }

    #[test]
    fn concurrency_clamped_to_max() {
        let t = TransferTuning {
            multipart_concurrency: Some(99999),
            ..TransferTuning::default()
        };
        assert_eq!(t.resolve().multipart_concurrency, TUNING_MAX_CONCURRENCY);
    }

    #[test]
    fn buffer_clamped_to_max() {
        let t = TransferTuning {
            part_buffer_bytes: Some(usize::MAX),
            ..TransferTuning::default()
        };
        assert_eq!(t.resolve().part_buffer_bytes, TUNING_MAX_BUFFER_BYTES);
    }

    #[test]
    fn legacy_json_round_trips_with_no_tuning_field() {
        let json =
            r#"{"id":"x","name":"n","endpoint_url":"http://a","access_key":"k","secret_key":"s"}"#;
        let conn: RemoteConnection = serde_json::from_str(json).unwrap();
        assert!(conn.tuning.is_none());
        assert_eq!(conn.region, "us-east-1");
        assert_eq!(conn.resolved_tuning(), ResolvedTuning::legacy_default());
    }

    #[test]
    fn profile_serializes_snake_case() {
        let json = serde_json::to_string(&TuningProfile::SsdWan).unwrap();
        assert_eq!(json, "\"ssd_wan\"");
        let parsed: TuningProfile = serde_json::from_str("\"hdd_wan\"").unwrap();
        assert_eq!(parsed, TuningProfile::HddWan);
    }

    #[test]
    fn is_empty_detects_blank_tuning() {
        assert!(TransferTuning::default().is_empty());
        let t = TransferTuning {
            profile: Some(TuningProfile::SsdLan),
            ..TransferTuning::default()
        };
        assert!(!t.is_empty());
    }
}
