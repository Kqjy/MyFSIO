use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use parking_lot::Mutex;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub ts: String,
    pub correlation_id: String,
    pub origin_site_id: Option<String>,
    pub admin_user_id: Option<String>,
    pub action: String,
    pub method: String,
    pub path: String,
    pub target: AuditTarget,
    pub result: String,
    pub status_code: u16,
    pub peer_ip: Option<String>,
    pub idempotency_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditTarget {
    Local,
    Outbound,
}

pub const ATTRIBUTION_VERIFIED: &str = "verified";
pub const ATTRIBUTION_CLAIMED_BY_ORIGIN: &str = "claimed_by_origin";
pub const ATTRIBUTION_REJECTED: &str = "rejected_relay";

pub struct AuditLog {
    base_dir: PathBuf,
    enabled: bool,
    write_lock: Arc<Mutex<()>>,
}

impl AuditLog {
    pub fn new(storage_root: &std::path::Path, enabled: bool) -> Self {
        let base_dir = storage_root.join(".myfsio.sys").join("audit");
        Self {
            base_dir,
            enabled,
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub async fn record_async(self: &Arc<Self>, entry: AuditEntry) {
        if !self.enabled {
            return;
        }
        let this = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || this.record(entry)).await;
    }

    pub async fn read_recent_async(self: &Arc<Self>, limit: usize) -> Vec<serde_json::Value> {
        if !self.enabled {
            return Vec::new();
        }
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || this.read_recent(limit))
            .await
            .unwrap_or_default()
    }

    pub fn record(&self, entry: AuditEntry) {
        if !self.enabled {
            return;
        }
        let line = match serde_json::to_string(&entry) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("audit log serialize failed: {}", e);
                return;
            }
        };
        let mut content = line;
        content.push('\n');
        let date = Utc::now().format("%Y%m%d").to_string();
        let _guard = self.write_lock.lock();
        if let Err(e) = std::fs::create_dir_all(&self.base_dir) {
            tracing::error!("audit log mkdir failed: {}", e);
            return;
        }
        let (path, is_new) = self.writable_path(&date, content.len() as u64);
        if let Err(e) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, content.as_bytes()))
        {
            tracing::error!("audit log write failed: {}", e);
        }
        if is_new {
            self.prune_old_files();
        }
    }

    fn writable_path(&self, date: &str, incoming: u64) -> (PathBuf, bool) {
        let Some(max_seq) = self.max_seq_for_date(date) else {
            return (self.base_dir.join(audit_file_name(date, 0)), true);
        };
        let path = self.base_dir.join(audit_file_name(date, max_seq));
        match std::fs::metadata(&path) {
            Ok(meta)
                if meta.len() == 0 || meta.len().saturating_add(incoming) <= MAX_FILE_BYTES =>
            {
                (path, false)
            }
            Ok(_) if max_seq < u32::MAX => {
                (self.base_dir.join(audit_file_name(date, max_seq + 1)), true)
            }
            Ok(_) => (path, false),
            Err(_) => (path, true),
        }
    }

    fn max_seq_for_date(&self, date: &str) -> Option<u32> {
        std::fs::read_dir(&self.base_dir)
            .ok()?
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name();
                let (file_date, seq) = parse_audit_file_name(name.to_str()?)?;
                (file_date == date).then_some(seq)
            })
            .max()
    }

    fn sorted_files(&self) -> Vec<PathBuf> {
        let Ok(iter) = std::fs::read_dir(&self.base_dir) else {
            return Vec::new();
        };
        let mut files: Vec<(String, u32, PathBuf)> = iter
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter_map(|p| {
                let name = p.file_name()?.to_str()?;
                let (date, seq) = parse_audit_file_name(name)?;
                Some((date.to_string(), seq, p.clone()))
            })
            .collect();
        files.sort();
        files.into_iter().map(|(_, _, p)| p).collect()
    }

    fn prune_old_files(&self) {
        let files = self.sorted_files();
        if files.len() <= MAX_FILES {
            return;
        }
        let excess = files.len() - MAX_FILES;
        for path in files.into_iter().take(excess) {
            if let Err(e) = std::fs::remove_file(&path) {
                tracing::warn!("audit log prune failed for {}: {}", path.display(), e);
            }
        }
    }

    pub fn read_recent(&self, limit: usize) -> Vec<serde_json::Value> {
        let mut entries: Vec<serde_json::Value> = Vec::new();
        if !self.enabled || limit == 0 {
            return entries;
        }
        let window = (limit as u64)
            .saturating_mul(READ_BYTES_PER_ENTRY)
            .clamp(MIN_READ_WINDOW, MAX_READ_WINDOW);
        for path in self.sorted_files().iter().rev() {
            let Ok(content) = read_tail(path, window) else {
                continue;
            };
            for line in content.lines().rev() {
                if entries.len() >= limit {
                    return entries;
                }
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
                    entries.push(value);
                }
            }
        }
        entries
    }
}

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FILES: usize = 64;
const READ_BYTES_PER_ENTRY: u64 = 4096;
const MIN_READ_WINDOW: u64 = 64 * 1024;
const MAX_READ_WINDOW: u64 = 8 * 1024 * 1024;

fn audit_file_name(date: &str, seq: u32) -> String {
    if seq == 0 {
        format!("{}.jsonl", date)
    } else {
        format!("{}.{}.jsonl", date, seq)
    }
}

fn parse_audit_file_name(name: &str) -> Option<(&str, u32)> {
    let stem = name.strip_suffix(".jsonl")?;
    match stem.split_once('.') {
        None => Some((stem, 0)),
        Some((date, seq)) => Some((date, seq.parse().ok()?)),
    }
}

fn read_tail(path: &std::path::Path, window: u64) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(window).saturating_sub(1);
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.take(window + 1).read_to_end(&mut buf)?;
    let body = if start > 0 {
        match buf.iter().position(|b| *b == b'\n') {
            Some(i) => &buf[i + 1..],
            None => &[][..],
        }
    } else {
        &buf[..]
    };
    Ok(String::from_utf8_lossy(body).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(action: &str) -> AuditEntry {
        AuditEntry {
            ts: Utc::now().to_rfc3339(),
            correlation_id: "c".into(),
            origin_site_id: None,
            admin_user_id: None,
            action: action.into(),
            method: "GET".into(),
            path: "/".into(),
            target: AuditTarget::Local,
            result: "ok".into(),
            status_code: 200,
            peer_ip: None,
            idempotency_key: None,
            error: None,
            attribution: None,
        }
    }

    #[test]
    fn read_recent_returns_newest_first_from_tail() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path(), true);
        for i in 0..50 {
            log.record(entry(&format!("a{}", i)));
        }
        let recent = log.read_recent(3);
        let actions: Vec<_> = recent
            .iter()
            .map(|v| v["action"].as_str().unwrap())
            .collect();
        assert_eq!(actions, vec!["a49", "a48", "a47"]);
    }

    #[test]
    fn read_tail_drops_partial_first_line_and_bounds_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.jsonl");
        std::fs::write(&path, "aaaaaaaaaa\nbb\ncc\n").unwrap();
        assert_eq!(read_tail(&path, 5).unwrap(), "cc\n");
        assert_eq!(read_tail(&path, 6).unwrap(), "bb\ncc\n");
        assert_eq!(read_tail(&path, 7).unwrap(), "bb\ncc\n");
        assert_eq!(read_tail(&path, 100).unwrap(), "aaaaaaaaaa\nbb\ncc\n");
    }

    #[test]
    fn rolls_over_full_files_and_prunes_oldest() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path(), true);
        std::fs::create_dir_all(&log.base_dir).unwrap();
        for day in 0..MAX_FILES + 5 {
            std::fs::write(log.base_dir.join(format!("2000{:04}.jsonl", day)), "{}\n").unwrap();
        }
        let date = Utc::now().format("%Y%m%d").to_string();
        let full = log.base_dir.join(audit_file_name(&date, 0));
        std::fs::File::create(&full)
            .unwrap()
            .set_len(MAX_FILE_BYTES)
            .unwrap();
        log.record(entry("late"));
        assert_eq!(std::fs::metadata(&full).unwrap().len(), MAX_FILE_BYTES);
        assert!(log.base_dir.join(audit_file_name(&date, 1)).exists());
        assert_eq!(log.sorted_files().len(), MAX_FILES);
        assert!(!log.base_dir.join("20000000.jsonl").exists());
        assert_eq!(log.read_recent(1)[0]["action"], "late");
    }

    #[test]
    fn keeps_advancing_sequence_after_first_file_of_day_is_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path(), true);
        std::fs::create_dir_all(&log.base_dir).unwrap();
        let date = Utc::now().format("%Y%m%d").to_string();
        for seq in 1..=MAX_FILES as u32 {
            std::fs::File::create(log.base_dir.join(audit_file_name(&date, seq)))
                .unwrap()
                .set_len(MAX_FILE_BYTES)
                .unwrap();
        }
        log.record(entry("first"));
        let next = log
            .base_dir
            .join(audit_file_name(&date, MAX_FILES as u32 + 1));
        assert!(next.exists());
        assert!(!log.base_dir.join(audit_file_name(&date, 0)).exists());
        assert!(!log.base_dir.join(audit_file_name(&date, 1)).exists());
        assert_eq!(log.sorted_files().len(), MAX_FILES);
        log.record(entry("second"));
        assert!(next.exists());
        let recent = log.read_recent(2);
        assert_eq!(recent[0]["action"], "second");
        assert_eq!(recent[1]["action"], "first");
    }
}
