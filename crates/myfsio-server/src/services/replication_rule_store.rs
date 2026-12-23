use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;

use crate::services::replication::{load_rules, ReplicationRule};

type RuleMap = HashMap<String, ReplicationRule>;

struct LiveRules {
    rules: RuleMap,
    revision: u64,
}

pub(crate) struct ReplicationRuleStore {
    path: PathBuf,
    live: Mutex<LiveRules>,
    persisted_revision: Mutex<u64>,
    #[cfg(test)]
    write_gate: Mutex<()>,
    #[cfg(test)]
    writes_started: AtomicUsize,
}

impl ReplicationRuleStore {
    pub(crate) fn open(path: PathBuf) -> Self {
        let rules = load_rules(&path);
        Self {
            path,
            live: Mutex::new(LiveRules { rules, revision: 0 }),
            persisted_revision: Mutex::new(0),
            #[cfg(test)]
            write_gate: Mutex::new(()),
            #[cfg(test)]
            writes_started: AtomicUsize::new(0),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn get(&self, bucket: &str) -> Option<ReplicationRule> {
        self.live.lock().rules.get(bucket).cloned()
    }

    pub(crate) fn snapshot(&self) -> RuleMap {
        self.live.lock().rules.clone()
    }

    pub(crate) fn reload(&self) {
        let _writer = self.persisted_revision.lock();
        let rules = load_rules(&self.path);
        self.live.lock().rules = rules;
    }

    pub(crate) fn insert(&self, mut rule: ReplicationRule) -> Result<(), String> {
        let mut persisted_revision = self.persisted_revision.lock();
        let (mut updated, revision) = self.snapshot_with_revision();
        let previous = updated.insert(rule.bucket_name.clone(), rule.clone());
        self.write(&updated)?;
        *persisted_revision = revision;

        let mut live = self.live.lock();
        if let (Some(previous), Some(current)) = (previous, live.rules.get(&rule.bucket_name)) {
            keep_progress_recorded_during_write(&mut rule, &previous, current);
        }
        live.rules.insert(rule.bucket_name.clone(), rule);
        Ok(())
    }

    pub(crate) fn remove(&self, bucket: &str) -> Result<(), String> {
        let mut persisted_revision = self.persisted_revision.lock();
        let (mut updated, revision) = self.snapshot_with_revision();
        updated.remove(bucket);
        self.write(&updated)?;
        *persisted_revision = revision;
        self.live.lock().rules.remove(bucket);
        Ok(())
    }

    pub(crate) fn save(&self) -> Result<(), String> {
        let mut persisted_revision = self.persisted_revision.lock();
        let (rules, revision) = self.snapshot_with_revision();
        self.write(&rules)?;
        *persisted_revision = revision;
        Ok(())
    }

    pub(crate) async fn record_progress(
        self: &Arc<Self>,
        bucket: &str,
        apply: impl FnOnce(&mut ReplicationRule),
    ) -> Result<(), String> {
        let revision = {
            let mut live = self.live.lock();
            let Some(rule) = live.rules.get_mut(bucket) else {
                return Ok(());
            };
            apply(rule);
            live.revision += 1;
            live.revision
        };
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.persist_through(revision))
            .await
            .map_err(|e| format!("replication rules writer did not finish: {}", e))?
    }

    fn persist_through(&self, wanted_revision: u64) -> Result<(), String> {
        let mut persisted_revision = self.persisted_revision.lock();
        if *persisted_revision >= wanted_revision {
            return Ok(());
        }
        let (rules, revision) = self.snapshot_with_revision();
        self.write(&rules)?;
        *persisted_revision = revision;
        Ok(())
    }

    fn snapshot_with_revision(&self) -> (RuleMap, u64) {
        let live = self.live.lock();
        (live.rules.clone(), live.revision)
    }

    fn write(&self, rules: &RuleMap) -> Result<(), String> {
        #[cfg(test)]
        let _gate = {
            self.writes_started.fetch_add(1, Ordering::SeqCst);
            self.write_gate.lock()
        };
        let mut text = serde_json::to_vec_pretty(rules)
            .map_err(|e| format!("could not serialize replication rules: {}", e))?;
        text.push(b'\n');
        myfsio_common::fs_util::atomic_write_file(&self.path, &text).map_err(|e| {
            format!(
                "could not persist replication rules to {}: {}",
                self.path.display(),
                e
            )
        })
    }
}

fn keep_progress_recorded_during_write(
    rule: &mut ReplicationRule,
    before_write: &ReplicationRule,
    current: &ReplicationRule,
) {
    if current.stats.last_sync_at != before_write.stats.last_sync_at
        || current.stats.last_sync_key != before_write.stats.last_sync_key
    {
        rule.stats.last_sync_at = current.stats.last_sync_at;
        rule.stats.last_sync_key = current.stats.last_sync_key.clone();
    }
    if current.last_pull_at != before_write.last_pull_at {
        rule.last_pull_at = current.last_pull_at;
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::services::replication::{ReplicationStats, MODE_NEW_ONLY};

    fn rule(bucket: &str, target_bucket: &str) -> ReplicationRule {
        ReplicationRule {
            bucket_name: bucket.to_string(),
            target_connection_id: "connection".to_string(),
            target_bucket: target_bucket.to_string(),
            enabled: true,
            mode: MODE_NEW_ONLY.to_string(),
            created_at: None,
            stats: ReplicationStats::default(),
            sync_deletions: true,
            last_pull_at: None,
            filter_prefix: None,
        }
    }

    fn open_store(root: &Path) -> Arc<ReplicationRuleStore> {
        let store = Arc::new(ReplicationRuleStore::open(
            root.join("replication_rules.json"),
        ));
        store.insert(rule("busy", "target")).unwrap();
        store.insert(rule("other", "target")).unwrap();
        store.writes_started.store(0, Ordering::SeqCst);
        store
    }

    async fn record_sync(store: Arc<ReplicationRuleStore>, at: f64) {
        store
            .record_progress("busy", |rule| {
                rule.stats.last_sync_at = Some(at);
                rule.stats.last_sync_key = Some(format!("key-{at}"));
            })
            .await
            .unwrap();
    }

    fn wait_until(condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(Instant::now() < deadline, "condition was not reached");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn rules_stay_readable_and_runtime_stays_free_while_a_write_is_stuck() {
        let tmp = tempfile::tempdir().unwrap();
        let store = open_store(tmp.path());
        let runtime = runtime();

        let gate = store.write_gate.lock();
        let syncs: Vec<_> = (1..=8)
            .map(|at| runtime.spawn(record_sync(store.clone(), at as f64)))
            .collect();
        wait_until(|| store.live.try_lock().is_some_and(|live| live.revision == 8));
        wait_until(|| store.writes_started.load(Ordering::SeqCst) == 1);

        let (sender, receiver) = std::sync::mpsc::channel();
        let reader = store.clone();
        runtime.spawn(async move {
            sender.send(reader.get("other").is_some()).unwrap();
        });
        let read = receiver.recv_timeout(Duration::from_secs(10));
        drop(gate);
        assert_eq!(read, Ok(true));

        for sync in syncs {
            runtime.block_on(sync).unwrap();
        }
        assert!(
            store.writes_started.load(Ordering::SeqCst) <= 2,
            "updates that queued behind a write must share the next one"
        );
        let persisted = load_rules(store.path());
        assert!(persisted["busy"].stats.last_sync_at.is_some());
        assert_eq!(
            persisted["busy"].stats.last_sync_at,
            store.get("busy").unwrap().stats.last_sync_at
        );
    }

    #[test]
    fn progress_recorded_while_a_rule_is_being_replaced_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let store = open_store(tmp.path());
        let runtime = runtime();

        let gate = store.write_gate.lock();
        let editor = store.clone();
        let edit = std::thread::spawn(move || editor.insert(rule("busy", "new-target")));
        wait_until(|| store.writes_started.load(Ordering::SeqCst) == 1);
        let sync = runtime.spawn(record_sync(store.clone(), 7.0));
        wait_until(|| store.get("busy").unwrap().stats.last_sync_at == Some(7.0));
        drop(gate);
        edit.join().unwrap().unwrap();
        runtime.block_on(sync).unwrap();

        for rules in [store.snapshot(), load_rules(store.path())] {
            assert_eq!(rules["busy"].target_bucket, "new-target");
            assert_eq!(rules["busy"].stats.last_sync_at, Some(7.0));
        }
    }

    #[test]
    fn failed_write_leaves_live_rules_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let store = open_store(tmp.path());
        std::fs::remove_file(store.path()).unwrap();
        std::fs::create_dir(store.path()).unwrap();

        assert!(store.insert(rule("busy", "new-target")).is_err());
        assert!(store.remove("other").is_err());
        assert_eq!(store.get("busy").unwrap().target_bucket, "target");
        assert!(store.get("other").is_some());
    }
}
