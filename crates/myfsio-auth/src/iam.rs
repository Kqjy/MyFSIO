use crate::policy::{evaluate_condition_checked, validate_condition, RequestContext};
use chrono::{DateTime, Utc};
use myfsio_common::types::{Principal, PrincipalKind};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerMigrationOutcome {
    Migrated,
    AlreadyPeer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IamConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub users: Vec<IamUser>,
}

fn default_version() -> u32 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IamUser {
    pub user_id: String,
    pub display_name: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub access_keys: Vec<AccessKey>,
    #[serde(default)]
    pub policies: Vec<IamPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_site_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawIamConfig {
    #[serde(default)]
    pub users: Vec<RawIamUser>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawIamUser {
    pub user_id: Option<String>,
    pub display_name: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<String>,
    pub access_key: Option<String>,
    pub secret_key: Option<String>,
    #[serde(default)]
    pub access_keys: Vec<AccessKey>,
    #[serde(default)]
    pub policies: Vec<IamPolicy>,
    #[serde(default)]
    pub peer_site_id: Option<String>,
}

impl RawIamUser {
    fn normalize(self) -> IamUser {
        let mut access_keys = self.access_keys;
        if access_keys.is_empty() {
            if let (Some(ak), Some(sk)) = (self.access_key, self.secret_key) {
                access_keys.push(AccessKey {
                    access_key: ak,
                    secret_key: sk,
                    status: "active".to_string(),
                    created_at: None,
                });
            }
        }
        let display_name = self.display_name.unwrap_or_else(|| {
            access_keys
                .first()
                .map(|k| k.access_key.clone())
                .unwrap_or_else(|| "unknown".to_string())
        });
        let user_id = self.user_id.unwrap_or_else(|| {
            format!("u-{}", display_name.to_ascii_lowercase().replace(' ', "-"))
        });
        let policies = self
            .policies
            .into_iter()
            .map(normalize_legacy_full_access)
            .collect();
        IamUser {
            user_id,
            display_name,
            enabled: self.enabled,
            expires_at: self.expires_at,
            access_keys,
            policies,
            peer_site_id: self.peer_site_id,
        }
    }
}

pub const LEGACY_FULL_ACCESS_ACTIONS: &[&str] = &[
    "list",
    "read",
    "write",
    "delete",
    "share",
    "policy",
    "create_bucket",
    "delete_bucket",
    "replication",
    "lifecycle",
    "cors",
    "versioning",
    "tagging",
    "encryption",
    "quota",
    "object_lock",
    "notification",
    "logging",
    "website",
];

fn normalize_legacy_full_access(policy: IamPolicy) -> IamPolicy {
    if policy.bucket != "*"
        || policy.prefix != "*"
        || policy.is_deny()
        || policy.condition.is_some()
        || policy.actions.iter().any(|a| a == "*")
    {
        return policy;
    }
    if !policy.actions.iter().any(|a| a == "iam:*") {
        return policy;
    }
    for required in LEGACY_FULL_ACCESS_ACTIONS {
        if !policy.actions.iter().any(|a| a == *required) {
            return policy;
        }
    }
    IamPolicy {
        bucket: policy.bucket,
        prefix: policy.prefix,
        actions: vec!["*".to_string()],
        effect: policy.effect,
        condition: policy.condition,
    }
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessKey {
    pub access_key: String,
    pub secret_key: String,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default)]
    pub created_at: Option<String>,
}

fn default_status() -> String {
    "active".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IamPolicy {
    pub bucket: String,
    pub actions: Vec<String>,
    #[serde(default = "default_prefix")]
    pub prefix: String,
    #[serde(default = "default_effect", skip_serializing_if = "is_default_effect")]
    pub effect: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<serde_json::Value>,
}

fn default_prefix() -> String {
    "*".to_string()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IamDecision {
    Allow,
    ExplicitDeny,
    ImplicitDeny,
}

fn is_prefix_scopable_bucket_action(action: &str) -> bool {
    matches!(action, "list" | "read")
}

fn default_effect() -> String {
    "Allow".to_string()
}

fn is_default_effect(effect: &str) -> bool {
    effect.trim().eq_ignore_ascii_case("allow")
}

impl IamPolicy {
    pub fn allow(bucket: &str, actions: &[&str]) -> Self {
        Self {
            bucket: bucket.to_string(),
            actions: actions.iter().map(|a| a.to_string()).collect(),
            prefix: default_prefix(),
            effect: default_effect(),
            condition: None,
        }
    }

    pub fn is_deny(&self) -> bool {
        !self.effect.trim().eq_ignore_ascii_case("allow")
    }

    fn has_scoped_prefix(&self) -> bool {
        let prefix = self.prefix.trim();
        !prefix.is_empty() && prefix != "*"
    }

    pub fn is_unconditional_full_grant(&self) -> bool {
        !self.is_deny()
            && self.condition.as_ref().is_none_or(|c| c.is_null())
            && self.bucket.trim() == "*"
            && self.actions.iter().any(|a| a == "*")
            && (self.prefix.trim() == "*" || self.prefix.trim().is_empty())
    }

    pub fn validate(&self) -> Result<(), String> {
        let effect = self.effect.trim();
        if !effect.eq_ignore_ascii_case("allow") && !effect.eq_ignore_ascii_case("deny") {
            return Err(format!(
                "Policy effect must be Allow or Deny, got {:?}",
                self.effect
            ));
        }
        if self.bucket.trim().is_empty() {
            return Err("Policy bucket must not be empty".to_string());
        }
        if self.actions.is_empty() {
            return Err("Policy must list at least one action".to_string());
        }
        if self.actions.iter().any(|a| a.trim().is_empty()) {
            return Err("Policy actions must not be empty strings".to_string());
        }
        if let Some(condition) = self.condition.as_ref().filter(|c| !c.is_null()) {
            validate_condition(condition)?;
        }
        Ok(())
    }
}

pub fn validate_policies(policies: &[IamPolicy]) -> Result<(), String> {
    for (index, policy) in policies.iter().enumerate() {
        policy
            .validate()
            .map_err(|err| format!("Policy statement {}: {}", index + 1, err))?;
    }
    Ok(())
}

const TRANSIENT_RELOAD_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

pub const MANAGE_USER_DENIED: &str = "Not permitted to manage this user";
pub const VIEW_USER_DENIED: &str = "Not permitted to view this user";

pub fn grants_root_admin(policies: &[IamPolicy]) -> bool {
    policies.iter().any(IamPolicy::is_unconditional_full_grant)
        && !policies.iter().any(IamPolicy::is_deny)
}

struct IamState {
    key_secrets: HashMap<String, String>,
    key_index: HashMap<String, String>,
    key_status: HashMap<String, String>,
    user_records: HashMap<String, IamUser>,
    file_mtime: Option<SystemTime>,
    last_check: Instant,
    load_failed_since: Option<Instant>,
}

pub struct IamService {
    config_path: PathBuf,
    state: Arc<RwLock<IamState>>,
    check_interval: std::time::Duration,
    fernet_key: Option<String>,
    case_insensitive_fs: bool,
    mutation_lock: Mutex<()>,
}

impl IamService {
    pub fn new(config_path: PathBuf) -> Self {
        Self::new_with_secret(config_path, None)
    }

    pub fn new_with_secret(config_path: PathBuf, secret_key: Option<String>) -> Self {
        Self::new_with_filesystem(config_path, secret_key, false)
    }

    pub fn new_with_filesystem(
        config_path: PathBuf,
        secret_key: Option<String>,
        case_insensitive_fs: bool,
    ) -> Self {
        let fernet_key = secret_key.map(|s| crate::fernet::derive_fernet_key(&s));
        let service = Self {
            config_path,
            state: Arc::new(RwLock::new(IamState {
                key_secrets: HashMap::new(),
                key_index: HashMap::new(),
                key_status: HashMap::new(),
                user_records: HashMap::new(),
                file_mtime: None,
                last_check: Instant::now(),
                load_failed_since: None,
            })),
            check_interval: std::time::Duration::from_secs(2),
            fernet_key,
            case_insensitive_fs,
            mutation_lock: Mutex::new(()),
        };
        service.reload();
        service.migrate_plaintext_config();
        service
    }

    fn migrate_plaintext_config(&self) {
        if self.fernet_key.is_none() {
            return;
        }
        let _guard = self.mutation_lock.lock();
        let _file_guard = match self.acquire_file_lock() {
            Ok(guard) => guard,
            Err(e) => {
                tracing::error!(
                    "Failed to lock IAM config {} for plaintext migration: {}",
                    self.config_path.display(),
                    e
                );
                return;
            }
        };
        let content = match std::fs::read_to_string(&self.config_path) {
            Ok(c) => c,
            Err(_) => return,
        };
        if content.starts_with("MYFSIO_IAM_ENC:") {
            return;
        }
        let raw: RawIamConfig = match serde_json::from_str(&content) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(
                    "IAM config {} is neither encrypted nor valid JSON ({}); leaving it untouched",
                    self.config_path.display(),
                    e
                );
                return;
            }
        };
        let config = IamConfig {
            version: 2,
            users: raw.users.into_iter().map(|u| u.normalize()).collect(),
        };
        match self.save_config(&config) {
            Ok(()) => tracing::info!(
                "Migrated plaintext IAM config {} to encrypted at-rest storage",
                self.config_path.display()
            ),
            Err(e) => tracing::error!(
                "Failed to migrate plaintext IAM config {} to encrypted storage: {}",
                self.config_path.display(),
                e
            ),
        }
    }

    fn reload_if_needed(&self) {
        {
            let state = self.state.read();
            if state.last_check.elapsed() < self.check_interval {
                return;
            }
        }

        let current_mtime = std::fs::metadata(&self.config_path)
            .and_then(|m| m.modified())
            .ok();

        let needs_reload = {
            let state = self.state.read();
            match (&state.file_mtime, &current_mtime) {
                (None, Some(_)) => true,
                (Some(old), Some(new)) => old != new,
                (Some(_), None) => true,
                (None, None) => false,
            }
        };

        if needs_reload {
            self.reload();
        }

        self.state.write().last_check = Instant::now();
    }

    fn invalidate_credentials(&self, reason: &str) {
        let mut state = self.state.write();
        let had_credentials = !state.key_secrets.is_empty() || !state.user_records.is_empty();
        state.key_secrets.clear();
        state.key_index.clear();
        state.key_status.clear();
        state.user_records.clear();
        state.file_mtime = None;
        state.load_failed_since = Some(Instant::now());
        drop(state);
        if had_credentials {
            tracing::error!(
                "IAM configuration is unusable ({}); cleared all cached credentials. Every request                  will be rejected until a valid configuration is readable again.",
                reason
            );
        }
    }

    fn note_transient_failure(&self, reason: &str) {
        let expired = {
            let mut state = self.state.write();
            match state.load_failed_since {
                Some(since) => since.elapsed() >= TRANSIENT_RELOAD_GRACE,
                None => {
                    state.load_failed_since = Some(Instant::now());
                    false
                }
            }
        };
        if expired {
            self.invalidate_credentials(reason);
        } else {
            tracing::warn!(
                "Failed to read IAM config {}: {}; keeping cached credentials for up to {}s",
                self.config_path.display(),
                reason,
                TRANSIENT_RELOAD_GRACE.as_secs()
            );
        }
    }

    fn reload(&self) {
        let content = match std::fs::read_to_string(&self.config_path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::debug!(
                    "IAM config {} does not exist yet",
                    self.config_path.display()
                );
                self.invalidate_credentials("configuration file does not exist");
                return;
            }
            Err(e) => {
                self.note_transient_failure(&e.to_string());
                return;
            }
        };

        let raw = if let Some(encrypted_token) = content.strip_prefix("MYFSIO_IAM_ENC:") {
            match &self.fernet_key {
                Some(key) => match crate::fernet::decrypt(key, encrypted_token.trim()) {
                    Ok(plaintext) => match String::from_utf8(plaintext) {
                        Ok(s) => s,
                        Err(e) => {
                            self.invalidate_credentials(&format!(
                                "decrypted configuration is not valid UTF-8: {}",
                                e
                            ));
                            return;
                        }
                    },
                    Err(e) => {
                        self.invalidate_credentials(&format!(
                            "configuration could not be decrypted ({}); SECRET_KEY may have changed",
                            e
                        ));
                        return;
                    }
                },
                None => {
                    self.invalidate_credentials(
                        "configuration is encrypted but no SECRET_KEY is configured",
                    );
                    return;
                }
            }
        } else {
            content
        };

        let raw_config: RawIamConfig = match serde_json::from_str(&raw) {
            Ok(c) => c,
            Err(e) => {
                self.invalidate_credentials(&format!("configuration could not be parsed: {}", e));
                return;
            }
        };

        let users: Vec<IamUser> = raw_config
            .users
            .into_iter()
            .map(|u| u.normalize())
            .collect();

        let mut key_secrets = HashMap::new();
        let mut key_index = HashMap::new();
        let mut key_status = HashMap::new();
        let mut user_records = HashMap::new();

        for user in &users {
            user_records.insert(user.user_id.clone(), user.clone());
            for ak in &user.access_keys {
                key_secrets.insert(ak.access_key.clone(), ak.secret_key.clone());
                key_index.insert(ak.access_key.clone(), user.user_id.clone());
                key_status.insert(ak.access_key.clone(), ak.status.clone());
            }
        }

        let file_mtime = std::fs::metadata(&self.config_path)
            .and_then(|m| m.modified())
            .ok();

        let mut state = self.state.write();
        state.key_secrets = key_secrets;
        state.key_index = key_index;
        state.key_status = key_status;
        state.user_records = user_records;
        state.file_mtime = file_mtime;
        state.last_check = Instant::now();
        state.load_failed_since = None;

        tracing::info!(
            "IAM config reloaded: {} users, {} keys",
            users.len(),
            state.key_secrets.len()
        );
    }

    pub fn get_secret_key(&self, access_key: &str) -> Option<String> {
        self.reload_if_needed();
        let state = self.state.read();

        let status = state.key_status.get(access_key)?;
        if status != "active" {
            return None;
        }

        let user_id = state.key_index.get(access_key)?;
        let user = state.user_records.get(user_id)?;
        if !user.enabled {
            return None;
        }

        if let Some(ref expires_at) = user.expires_at {
            match expires_at.parse::<DateTime<Utc>>() {
                Ok(exp) => {
                    if Utc::now() > exp {
                        return None;
                    }
                }
                Err(_) => return None,
            }
        }

        state.key_secrets.get(access_key).cloned()
    }

    pub fn get_principal(&self, access_key: &str) -> Option<Principal> {
        self.reload_if_needed();
        let state = self.state.read();

        let status = state.key_status.get(access_key)?;
        if status != "active" {
            return None;
        }

        let user_id = state.key_index.get(access_key)?;
        let user = state.user_records.get(user_id)?;
        if !user.enabled {
            return None;
        }

        if let Some(ref expires_at) = user.expires_at {
            match expires_at.parse::<DateTime<Utc>>() {
                Ok(exp) => {
                    if Utc::now() > exp {
                        return None;
                    }
                }
                Err(_) => return None,
            }
        }

        if let Some(site_id) = user.peer_site_id.as_deref() {
            return Some(Principal::peer(
                access_key.to_string(),
                user.user_id.clone(),
                user.display_name.clone(),
                site_id.to_string(),
            ));
        }

        let is_admin = grants_root_admin(&user.policies);

        Some(Principal {
            access_key: access_key.to_string(),
            user_id: user.user_id.clone(),
            display_name: user.display_name.clone(),
            is_admin,
            kind: PrincipalKind::User,
        })
    }

    pub fn is_peer_credential(&self, access_key: &str) -> bool {
        self.reload_if_needed();
        let state = self.state.read();
        state
            .key_index
            .get(access_key)
            .and_then(|uid| state.user_records.get(uid))
            .and_then(|user| user.peer_site_id.as_deref())
            .is_some()
    }

    pub fn create_peer_credential(
        &self,
        site_id: &str,
        display_name: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let new_ak = format!("PEERAK{}", uuid::Uuid::new_v4().simple());
        let new_sk = format!("PEERSK{}", uuid::Uuid::new_v4().simple());
        let user_id = format!("peer-{}", uuid::Uuid::new_v4().simple());
        let display = display_name
            .map(str::to_string)
            .unwrap_or_else(|| format!("peer:{}", site_id));

        self.mutate_config(|config| {
            let user = IamUser {
                user_id: user_id.clone(),
                display_name: display,
                enabled: true,
                expires_at: None,
                access_keys: vec![AccessKey {
                    access_key: new_ak.clone(),
                    secret_key: new_sk.clone(),
                    status: "active".to_string(),
                    created_at: Some(chrono::Utc::now().to_rfc3339()),
                }],
                policies: Vec::new(),
                peer_site_id: Some(site_id.to_string()),
            };
            config.users.push(user);
            Ok(())
        })?;
        Ok(serde_json::json!({
            "user_id": user_id,
            "access_key": new_ak,
            "secret_key": new_sk,
            "site_id": site_id,
        }))
    }

    pub fn list_peer_credentials(&self) -> Vec<serde_json::Value> {
        self.reload_if_needed();
        let state = self.state.read();
        state
            .user_records
            .values()
            .filter(|u| u.peer_site_id.is_some())
            .map(|u| {
                serde_json::json!({
                    "user_id": u.user_id,
                    "site_id": u.peer_site_id.clone(),
                    "display_name": u.display_name,
                    "enabled": u.enabled,
                    "access_keys": u.access_keys.iter().map(|k| serde_json::json!({
                        "access_key": k.access_key,
                        "status": k.status,
                        "created_at": k.created_at,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect()
    }

    pub fn mark_access_key_as_peer(
        &self,
        access_key: &str,
        site_id: &str,
    ) -> Result<PeerMigrationOutcome, String> {
        self.mutate_config(|config| {
            for user in &mut config.users {
                if user.access_keys.iter().any(|k| k.access_key == access_key) {
                    if let Some(existing_site) = user.peer_site_id.as_deref() {
                        if existing_site == site_id {
                            return Ok(PeerMigrationOutcome::AlreadyPeer);
                        }
                        return Err(format!(
                            "Access key '{}' is already a peer credential for site '{}'; refusing to retag for '{}'",
                            access_key, existing_site, site_id
                        ));
                    }
                    if user.access_keys.len() > 1 {
                        let others: Vec<String> = user
                            .access_keys
                            .iter()
                            .map(|k| k.access_key.clone())
                            .filter(|k| k != access_key)
                            .collect();
                        return Err(format!(
                            "Access key '{}' shares user '{}' with {} other access key(s) ({}). \
                             Migrating would clear that user's policies and convert all of its keys to peer credentials. \
                             Move this access key to a dedicated user (or delete the other keys) before running --migrate-peer-creds.",
                            access_key,
                            user.user_id,
                            others.len(),
                            others.join(", ")
                        ));
                    }
                    user.peer_site_id = Some(site_id.to_string());
                    user.policies.clear();
                    return Ok(PeerMigrationOutcome::Migrated);
                }
            }
            Err(format!(
                "Access key '{}' not found in IAM config",
                access_key
            ))
        })
    }

    pub fn authenticate(&self, access_key: &str, secret_key: &str) -> Option<Principal> {
        let stored_secret = self.get_secret_key(access_key)?;
        if !crate::sigv4::constant_time_compare(&stored_secret, secret_key) {
            return None;
        }
        self.get_principal(access_key)
    }

    pub fn authorize(
        &self,
        principal: &Principal,
        bucket_name: Option<&str>,
        action: &str,
        requested_s3_action: Option<&str>,
        object_key: Option<&str>,
    ) -> bool {
        let ctx = RequestContext::for_principal(Some(principal));
        self.authorize_with_context(
            principal,
            bucket_name,
            action,
            requested_s3_action,
            object_key,
            &ctx,
        )
    }

    pub fn authorize_with_context(
        &self,
        principal: &Principal,
        bucket_name: Option<&str>,
        action: &str,
        requested_s3_action: Option<&str>,
        object_key: Option<&str>,
        ctx: &RequestContext,
    ) -> bool {
        self.decide_with_context(
            principal,
            bucket_name,
            action,
            requested_s3_action,
            object_key,
            ctx,
        ) == IamDecision::Allow
    }

    pub fn decide_with_context(
        &self,
        principal: &Principal,
        bucket_name: Option<&str>,
        action: &str,
        requested_s3_action: Option<&str>,
        object_key: Option<&str>,
        ctx: &RequestContext,
    ) -> IamDecision {
        self.reload_if_needed();

        if principal.is_admin {
            return IamDecision::Allow;
        }

        let normalized_bucket = bucket_name.unwrap_or("*").trim().to_ascii_lowercase();
        let normalized_action = action.trim().to_ascii_lowercase();

        let state = self.state.read();
        let user = match state.user_records.get(&principal.user_id) {
            Some(u) => u,
            None => return IamDecision::ImplicitDeny,
        };

        if !user.enabled {
            return IamDecision::ImplicitDeny;
        }

        if let Some(ref expires_at) = user.expires_at {
            match expires_at.parse::<DateTime<Utc>>() {
                Ok(exp) => {
                    if Utc::now() > exp {
                        return IamDecision::ImplicitDeny;
                    }
                }
                Err(_) => return IamDecision::ImplicitDeny,
            }
        }

        let mut allowed = false;
        for policy in &user.policies {
            if !bucket_matches(&policy.bucket, &normalized_bucket) {
                continue;
            }
            if !action_matches(&policy.actions, &normalized_action, requested_s3_action) {
                continue;
            }
            if let Some(key) = object_key {
                match prefix_match(&policy.prefix, key, self.case_insensitive_fs) {
                    PrefixMatch::Exact => {}
                    PrefixMatch::CaseAlias => return IamDecision::ExplicitDeny,
                    PrefixMatch::Miss => continue,
                }
            } else if !policy.is_deny()
                && policy.has_scoped_prefix()
                && !is_prefix_scopable_bucket_action(&normalized_action)
            {
                continue;
            }
            if !statement_condition_applies(policy, ctx) {
                continue;
            }
            if policy.is_deny() {
                return IamDecision::ExplicitDeny;
            }
            allowed = true;
        }

        if allowed {
            IamDecision::Allow
        } else {
            IamDecision::ImplicitDeny
        }
    }

    pub fn authorize_any_bucket(
        &self,
        principal: &Principal,
        action: &str,
        requested_s3_action: Option<&str>,
    ) -> bool {
        let ctx = RequestContext::for_principal(Some(principal));
        self.authorize_any_bucket_with_context(principal, action, requested_s3_action, &ctx)
    }

    pub fn authorize_any_bucket_with_context(
        &self,
        principal: &Principal,
        action: &str,
        requested_s3_action: Option<&str>,
        ctx: &RequestContext,
    ) -> bool {
        self.reload_if_needed();

        if principal.is_admin {
            return true;
        }

        let normalized_action = action.trim().to_ascii_lowercase();

        let state = self.state.read();
        let user = match state.user_records.get(&principal.user_id) {
            Some(u) => u,
            None => return false,
        };

        if !user.enabled {
            return false;
        }

        if let Some(ref expires_at) = user.expires_at {
            match expires_at.parse::<DateTime<Utc>>() {
                Ok(exp) => {
                    if Utc::now() > exp {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }

        let mut allowed = false;
        for policy in &user.policies {
            if !action_matches(&policy.actions, &normalized_action, requested_s3_action) {
                continue;
            }
            if !policy.is_deny()
                && policy.has_scoped_prefix()
                && !is_prefix_scopable_bucket_action(&normalized_action)
            {
                continue;
            }
            if !statement_condition_applies(policy, ctx) {
                continue;
            }
            if policy.is_deny() {
                return false;
            }
            allowed = true;
        }
        allowed
    }

    pub fn user_conditions_reference(&self, principal: &Principal, key_prefix: &str) -> bool {
        self.reload_if_needed();
        let state = self.state.read();
        let Some(user) = state.user_records.get(&principal.user_id) else {
            return false;
        };
        user.policies.iter().any(|policy| {
            policy.condition.as_ref().is_some_and(|condition| {
                crate::policy::condition_references_key_prefix(condition, key_prefix)
            })
        })
    }

    pub fn export_config(&self, mask_secrets: bool) -> serde_json::Value {
        self.reload_if_needed();
        let state = self.state.read();
        let users: Vec<serde_json::Value> = state
            .user_records
            .values()
            .map(|u| {
                let access_keys: Vec<serde_json::Value> = u
                    .access_keys
                    .iter()
                    .map(|k| {
                        let secret = if mask_secrets {
                            "***".to_string()
                        } else {
                            k.secret_key.clone()
                        };
                        serde_json::json!({
                            "access_key": k.access_key,
                            "secret_key": secret,
                            "status": k.status,
                            "created_at": k.created_at,
                        })
                    })
                    .collect();
                serde_json::json!({
                    "user_id": u.user_id,
                    "display_name": u.display_name,
                    "enabled": u.enabled,
                    "expires_at": u.expires_at,
                    "access_keys": access_keys,
                    "policies": u.policies,
                })
            })
            .collect();
        serde_json::json!({
            "version": 2,
            "users": users,
        })
    }

    pub async fn list_users_visible_to(&self, caller: &Principal) -> Vec<serde_json::Value> {
        let users = self.list_users().await;
        if caller.is_admin {
            return users;
        }
        users
            .into_iter()
            .filter(|user| {
                user.get("user_id").and_then(|value| value.as_str())
                    == Some(caller.user_id.as_str())
            })
            .collect()
    }

    pub async fn list_users(&self) -> Vec<serde_json::Value> {
        self.reload_if_needed();
        let state = self.state.read();
        state
            .user_records
            .values()
            .filter(|u| u.peer_site_id.is_none())
            .map(|u| {
                serde_json::json!({
                    "user_id": u.user_id,
                    "display_name": u.display_name,
                    "enabled": u.enabled,
                    "access_keys": u.access_keys.iter().map(|k| {
                        serde_json::json!({
                            "access_key": k.access_key,
                            "status": k.status,
                            "created_at": k.created_at,
                        })
                    }).collect::<Vec<_>>(),
                    "policy_count": u.policies.len(),
                })
            })
            .collect()
    }

    pub async fn get_user(&self, identifier: &str) -> Option<serde_json::Value> {
        self.reload_if_needed();
        let state = self.state.read();

        let user = state.user_records.get(identifier).or_else(|| {
            state
                .key_index
                .get(identifier)
                .and_then(|uid| state.user_records.get(uid))
        })?;
        if user.peer_site_id.is_some() {
            return None;
        }

        Some(serde_json::json!({
            "user_id": user.user_id,
            "display_name": user.display_name,
            "enabled": user.enabled,
            "expires_at": user.expires_at,
            "access_keys": user.access_keys.iter().map(|k| {
                serde_json::json!({
                    "access_key": k.access_key,
                    "status": k.status,
                    "created_at": k.created_at,
                })
            }).collect::<Vec<_>>(),
            "policies": user.policies,
        }))
    }

    pub fn can_view_user(&self, caller: &Principal, identifier: &str) -> bool {
        if caller.is_admin {
            return true;
        }
        self.reload_if_needed();
        let state = self.state.read();
        let Some(target) = state.user_records.get(identifier).or_else(|| {
            state
                .key_index
                .get(identifier)
                .and_then(|uid| state.user_records.get(uid))
        }) else {
            return false;
        };
        target.peer_site_id.is_none() && target.user_id == caller.user_id
    }

    pub fn can_manage_user(&self, caller: &Principal, identifier: &str) -> bool {
        if caller.is_admin {
            return true;
        }
        self.reload_if_needed();
        let state = self.state.read();
        let Some(target) = state.user_records.get(identifier).or_else(|| {
            state
                .key_index
                .get(identifier)
                .and_then(|uid| state.user_records.get(uid))
        }) else {
            return false;
        };
        target.user_id == caller.user_id && !grants_root_admin(&target.policies)
    }

    pub async fn set_user_enabled(
        &self,
        caller: &Principal,
        identifier: &str,
        enabled: bool,
    ) -> Result<(), String> {
        if !self.can_manage_user(caller, identifier) {
            return Err(MANAGE_USER_DENIED.to_string());
        }
        self.mutate_config(|config| {
            let user = config
                .users
                .iter_mut()
                .find(|u| {
                    u.user_id == identifier
                        || u.access_keys.iter().any(|k| k.access_key == identifier)
                })
                .ok_or_else(|| "User not found".to_string())?;
            if user.peer_site_id.is_some() {
                return Err("Peer credentials cannot be modified via user-management".to_string());
            }

            user.enabled = enabled;
            Ok(())
        })
    }

    pub fn get_display_name(&self, identifier: &str) -> Option<String> {
        self.reload_if_needed();
        let state = self.state.read();
        let user = state.user_records.get(identifier).or_else(|| {
            state
                .key_index
                .get(identifier)
                .and_then(|uid| state.user_records.get(uid))
        })?;
        Some(user.display_name.clone())
    }

    pub fn get_user_policies(&self, identifier: &str) -> Option<Vec<serde_json::Value>> {
        self.reload_if_needed();
        let state = self.state.read();
        let user = state.user_records.get(identifier).or_else(|| {
            state
                .key_index
                .get(identifier)
                .and_then(|uid| state.user_records.get(uid))
        })?;
        Some(
            user.policies
                .iter()
                .map(|p| serde_json::to_value(p).unwrap_or_default())
                .collect(),
        )
    }

    pub fn create_access_key(
        &self,
        caller: &Principal,
        identifier: &str,
    ) -> Result<serde_json::Value, String> {
        if !self.can_manage_user(caller, identifier) {
            return Err(MANAGE_USER_DENIED.to_string());
        }
        let new_ak = format!("AK{}", uuid::Uuid::new_v4().simple());
        let new_sk = format!("SK{}", uuid::Uuid::new_v4().simple());

        self.mutate_config(|config| {
            let user = config
                .users
                .iter_mut()
                .find(|u| {
                    u.user_id == identifier
                        || u.access_keys.iter().any(|k| k.access_key == identifier)
                })
                .ok_or_else(|| format!("User '{}' not found", identifier))?;
            if user.peer_site_id.is_some() {
                return Err("Peer credentials cannot be modified via user-management".to_string());
            }

            let key = AccessKey {
                access_key: new_ak.clone(),
                secret_key: new_sk.clone(),
                status: "active".to_string(),
                created_at: Some(chrono::Utc::now().to_rfc3339()),
            };
            user.access_keys.push(key);
            Ok(())
        })?;
        Ok(serde_json::json!({
            "access_key": new_ak,
            "secret_key": new_sk,
        }))
    }

    pub fn delete_access_key(&self, caller: &Principal, access_key: &str) -> Result<(), String> {
        if !self.can_manage_user(caller, access_key) {
            return Err(MANAGE_USER_DENIED.to_string());
        }
        self.mutate_config(|config| {
            let mut found = false;
            for user in &mut config.users {
                if user.access_keys.iter().any(|k| k.access_key == access_key) {
                    if user.peer_site_id.is_some() {
                        return Err(
                            "Peer credentials cannot be modified via user-management".to_string()
                        );
                    }
                    if user.access_keys.len() <= 1 {
                        return Err("Cannot delete the last access key".to_string());
                    }
                    user.access_keys.retain(|k| k.access_key != access_key);
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(format!("Access key '{}' not found", access_key));
            }
            Ok(())
        })
    }

    fn load_config(&self) -> Result<IamConfig, String> {
        let content = std::fs::read_to_string(&self.config_path)
            .map_err(|e| format!("Failed to read IAM config: {}", e))?;
        let raw_text = if let Some(encrypted_token) = content.strip_prefix("MYFSIO_IAM_ENC:") {
            let key = self.fernet_key.as_ref().ok_or_else(|| {
                "IAM config is encrypted but no SECRET_KEY configured".to_string()
            })?;
            let plaintext = crate::fernet::decrypt(key, encrypted_token.trim())
                .map_err(|e| format!("Failed to decrypt IAM config: {}", e))?;
            String::from_utf8(plaintext)
                .map_err(|e| format!("Decrypted IAM config not UTF-8: {}", e))?
        } else {
            content
        };
        let raw: RawIamConfig = serde_json::from_str(&raw_text)
            .map_err(|e| format!("Failed to parse IAM config: {}", e))?;
        Ok(IamConfig {
            version: 2,
            users: raw.users.into_iter().map(|u| u.normalize()).collect(),
        })
    }

    fn save_config(&self, config: &IamConfig) -> Result<(), String> {
        let json = serde_json::to_string_pretty(config)
            .map_err(|e| format!("Failed to serialize IAM config: {}", e))?;
        let payload = if let Some(key) = &self.fernet_key {
            let token = crate::fernet::encrypt(key, json.as_bytes())
                .map_err(|e| format!("Failed to encrypt IAM config: {}", e))?;
            format!("MYFSIO_IAM_ENC:{}", token)
        } else {
            json
        };
        myfsio_common::fs_util::atomic_write_secret_file(&self.config_path, payload.as_bytes())
            .map_err(|e| format!("Failed to write IAM config: {}", e))?;
        self.reload();
        Ok(())
    }

    fn lock_path(config_path: &Path) -> PathBuf {
        let name = config_path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "iam.json".to_string());
        config_path.with_file_name(format!("{}.lock", name))
    }

    fn acquire_file_lock(&self) -> Result<File, String> {
        if let Some(parent) = self
            .config_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create IAM config directory {}: {}",
                    parent.display(),
                    e
                )
            })?;
        }
        let lock_path = Self::lock_path(&self.config_path);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("Failed to open IAM lock {}: {}", lock_path.display(), e))?;
        file.lock()
            .map_err(|e| format!("Failed to lock IAM config {}: {}", lock_path.display(), e))?;
        Ok(file)
    }

    fn mutate_config<R>(
        &self,
        f: impl FnOnce(&mut IamConfig) -> Result<R, String>,
    ) -> Result<R, String> {
        let _guard = self.mutation_lock.lock();
        let _file_guard = self.acquire_file_lock()?;
        let mut config = self.load_config()?;
        let result = f(&mut config)?;
        self.save_config(&config)?;
        Ok(result)
    }

    pub fn bootstrap_admin(&self, access_key: &str, secret_key: &str) -> Result<(), String> {
        let _guard = self.mutation_lock.lock();
        let _file_guard = self.acquire_file_lock()?;
        let config = IamConfig {
            version: 2,
            users: vec![IamUser {
                user_id: format!("u-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]),
                display_name: "Local Admin".to_string(),
                enabled: true,
                expires_at: None,
                access_keys: vec![AccessKey {
                    access_key: access_key.to_string(),
                    secret_key: secret_key.to_string(),
                    status: "active".to_string(),
                    created_at: Some(chrono::Utc::now().to_rfc3339()),
                }],
                policies: vec![IamPolicy::allow("*", &["*"])],
                peer_site_id: None,
            }],
        };
        self.save_config(&config)
    }

    pub fn reset_admin(
        &self,
        access_key: &str,
        secret_key: &str,
    ) -> Result<Option<PathBuf>, String> {
        let _guard = self.mutation_lock.lock();
        let _file_guard = self.acquire_file_lock()?;
        let backup = if self.config_path.exists() {
            let backup = self
                .config_path
                .with_extension(format!("bak-{}", chrono::Utc::now().timestamp()));
            std::fs::rename(&self.config_path, &backup).map_err(|e| {
                format!(
                    "Failed to back up existing IAM config {}: {}",
                    self.config_path.display(),
                    e
                )
            })?;
            if let Err(e) = myfsio_common::fs_util::restrict_secret_permissions(&backup) {
                tracing::debug!(
                    "Failed to restrict permissions on IAM backup {}: {}",
                    backup.display(),
                    e
                );
            }
            Some(backup)
        } else {
            None
        };
        let config = IamConfig {
            version: 2,
            users: vec![IamUser {
                user_id: format!("u-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]),
                display_name: "Local Admin".to_string(),
                enabled: true,
                expires_at: None,
                access_keys: vec![AccessKey {
                    access_key: access_key.to_string(),
                    secret_key: secret_key.to_string(),
                    status: "active".to_string(),
                    created_at: Some(chrono::Utc::now().to_rfc3339()),
                }],
                policies: vec![IamPolicy::allow("*", &["*"])],
                peer_site_id: None,
            }],
        };
        self.save_config(&config)?;
        Ok(backup)
    }

    pub fn create_user(
        &self,
        display_name: &str,
        policies: Option<Vec<IamPolicy>>,
        access_key: Option<String>,
        secret_key: Option<String>,
        expires_at: Option<String>,
    ) -> Result<serde_json::Value, String> {
        let new_ak = access_key
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("AK{}", uuid::Uuid::new_v4().simple()));
        let new_sk = secret_key
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("SK{}", uuid::Uuid::new_v4().simple()));

        let user_id = format!("u-{}", uuid::Uuid::new_v4().simple());
        let resolved_policies = policies.unwrap_or_default();
        validate_policies(&resolved_policies)?;

        self.mutate_config(|config| {
            if config
                .users
                .iter()
                .any(|u| u.access_keys.iter().any(|k| k.access_key == new_ak))
            {
                return Err(format!("Access key '{}' already exists", new_ak));
            }

            let user = IamUser {
                user_id: user_id.clone(),
                display_name: display_name.to_string(),
                enabled: true,
                expires_at,
                access_keys: vec![AccessKey {
                    access_key: new_ak.clone(),
                    secret_key: new_sk.clone(),
                    status: "active".to_string(),
                    created_at: Some(chrono::Utc::now().to_rfc3339()),
                }],
                policies: resolved_policies,
                peer_site_id: None,
            };
            config.users.push(user);
            Ok(())
        })?;
        Ok(serde_json::json!({
            "user_id": user_id,
            "access_key": new_ak,
            "secret_key": new_sk,
            "display_name": display_name,
        }))
    }

    pub fn delete_user(&self, identifier: &str) -> Result<(), String> {
        self.mutate_config(|config| {
            if config.users.iter().any(|u| {
                (u.user_id == identifier
                    || u.access_keys.iter().any(|k| k.access_key == identifier))
                    && u.peer_site_id.is_some()
            }) {
                return Err("Peer credentials cannot be modified via user-management".to_string());
            }
            let before = config.users.len();
            config.users.retain(|u| {
                u.user_id != identifier && !u.access_keys.iter().any(|k| k.access_key == identifier)
            });
            if config.users.len() == before {
                return Err(format!("User '{}' not found", identifier));
            }
            Ok(())
        })
    }

    pub fn delete_peer_credential(&self, access_key: &str) -> Result<(), String> {
        self.mutate_config(|config| {
            let before = config.users.len();
            config.users.retain(|u| {
                !(u.peer_site_id.is_some()
                    && u.access_keys.iter().any(|k| k.access_key == access_key))
            });
            if config.users.len() == before {
                return Err(format!("Peer credential '{}' not found", access_key));
            }
            Ok(())
        })
    }

    pub fn update_user(
        &self,
        identifier: &str,
        display_name: Option<String>,
        expires_at: Option<Option<String>>,
    ) -> Result<(), String> {
        self.mutate_config(|config| {
            let user = config
                .users
                .iter_mut()
                .find(|u| {
                    u.user_id == identifier
                        || u.access_keys.iter().any(|k| k.access_key == identifier)
                })
                .ok_or_else(|| format!("User '{}' not found", identifier))?;
            if user.peer_site_id.is_some() {
                return Err("Peer credentials cannot be modified via user-management".to_string());
            }
            if let Some(name) = display_name {
                user.display_name = name;
            }
            if let Some(exp) = expires_at {
                user.expires_at = exp;
            }
            Ok(())
        })
    }

    pub fn update_user_policies(
        &self,
        identifier: &str,
        policies: Vec<IamPolicy>,
    ) -> Result<(), String> {
        validate_policies(&policies)?;
        self.mutate_config(|config| {
            let user = config
                .users
                .iter_mut()
                .find(|u| {
                    u.user_id == identifier
                        || u.access_keys.iter().any(|k| k.access_key == identifier)
                })
                .ok_or_else(|| format!("User '{}' not found", identifier))?;
            if user.peer_site_id.is_some() {
                return Err("Peer credentials cannot be modified via user-management".to_string());
            }
            user.policies = policies;
            Ok(())
        })
    }

    pub fn rotate_secret(&self, identifier: &str) -> Result<serde_json::Value, String> {
        let new_sk = format!("SK{}", uuid::Uuid::new_v4().simple());
        let ak = self.mutate_config(|config| {
            let user = config
                .users
                .iter_mut()
                .find(|u| {
                    u.user_id == identifier
                        || u.access_keys.iter().any(|k| k.access_key == identifier)
                })
                .ok_or_else(|| format!("User '{}' not found", identifier))?;
            if user.peer_site_id.is_some() {
                return Err("Peer credentials cannot be modified via user-management".to_string());
            }
            let index = user
                .access_keys
                .iter()
                .position(|k| k.access_key == identifier)
                .unwrap_or(0);
            let key = user
                .access_keys
                .get_mut(index)
                .ok_or_else(|| "User has no access keys".to_string())?;
            key.secret_key = new_sk.clone();
            Ok(key.access_key.clone())
        })?;
        Ok(serde_json::json!({
            "access_key": ak,
            "secret_key": new_sk,
        }))
    }
}

fn statement_condition_applies(policy: &IamPolicy, ctx: &RequestContext) -> bool {
    let Some(condition) = policy.condition.as_ref().filter(|c| !c.is_null()) else {
        return true;
    };
    match evaluate_condition_checked(condition, ctx) {
        Ok(matched) => matched,
        Err(_) => policy.is_deny(),
    }
}

fn bucket_matches(policy_bucket: &str, bucket: &str) -> bool {
    let pb = policy_bucket.trim().to_ascii_lowercase();
    if pb == "*" || pb == bucket {
        return true;
    }
    (pb.contains('*') || pb.contains('?')) && crate::s3_action::wildcard_match(bucket, &pb)
}

fn action_matches(
    policy_actions: &[String],
    action: &str,
    requested_s3_action: Option<&str>,
) -> bool {
    policy_actions.iter().any(|policy_action| {
        let normalized = policy_action.trim().to_ascii_lowercase();
        if requested_s3_action.is_none() {
            if let Some(namespace) = normalized.strip_suffix(":*") {
                if !namespace.is_empty()
                    && action.len() > namespace.len() + 1
                    && action.starts_with(namespace)
                    && action.as_bytes()[namespace.len()] == b':'
                {
                    return true;
                }
            }
        }
        crate::s3_action::action_matches(policy_action, action, requested_s3_action)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixMatch {
    Exact,
    CaseAlias,
    Miss,
}

fn prefix_match(policy_prefix: &str, object_key: &str, case_insensitive_fs: bool) -> PrefixMatch {
    let p = policy_prefix.trim();
    if p.is_empty() || p == "*" {
        return PrefixMatch::Exact;
    }
    let base = p.trim_end_matches('*');
    if base.contains('*') || base.contains('?') {
        if crate::s3_action::wildcard_match_case_sensitive(object_key, p) {
            return PrefixMatch::Exact;
        }
        if case_insensitive_fs && crate::s3_action::wildcard_match(object_key, p) {
            return PrefixMatch::CaseAlias;
        }
        return PrefixMatch::Miss;
    }
    if object_key.starts_with(base) {
        return PrefixMatch::Exact;
    }
    if case_insensitive_fs && object_key.to_lowercase().starts_with(&base.to_lowercase()) {
        return PrefixMatch::CaseAlias;
    }
    PrefixMatch::Miss
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn service_with_config(dir: &std::path::Path, contents: &str) -> IamService {
        let path = dir.join("iam.json");
        std::fs::write(&path, contents).unwrap();
        IamService::new(path)
    }

    fn valid_config() -> String {
        serde_json::json!({
            "version": 2,
            "users": [{
                "user_id": "u-1",
                "display_name": "admin",
                "enabled": true,
                "access_keys": [{
                    "access_key": "AKIATEST000000000000",
                    "secret_key": "secret",
                    "status": "active"
                }],
                "policies": [{"bucket": "*", "actions": ["*"], "prefix": "*"}]
            }]
        })
        .to_string()
    }

    #[test]
    fn deleted_config_revokes_cached_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service_with_config(tmp.path(), &valid_config());
        assert!(service.get_secret_key("AKIATEST000000000000").is_some());

        std::fs::remove_file(tmp.path().join("iam.json")).unwrap();
        service.reload();

        assert!(
            service.get_secret_key("AKIATEST000000000000").is_none(),
            "credentials must not survive a configuration that no longer exists"
        );
        assert!(service.get_principal("AKIATEST000000000000").is_none());
    }

    #[test]
    fn malformed_config_revokes_cached_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service_with_config(tmp.path(), &valid_config());
        assert!(service.get_secret_key("AKIATEST000000000000").is_some());

        std::fs::write(tmp.path().join("iam.json"), "{ not json").unwrap();
        service.reload();

        assert!(service.get_secret_key("AKIATEST000000000000").is_none());
    }

    #[test]
    fn undecryptable_config_revokes_cached_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("iam.json");
        std::fs::write(&path, valid_config()).unwrap();
        let service = IamService::new_with_secret(path.clone(), Some("a-test-secret".to_string()));
        assert!(service.get_secret_key("AKIATEST000000000000").is_some());

        std::fs::write(&path, "MYFSIO_IAM_ENC:not-a-valid-token").unwrap();
        service.reload();

        assert!(service.get_secret_key("AKIATEST000000000000").is_none());
    }

    #[test]
    fn a_valid_reload_restores_credentials_after_a_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service_with_config(tmp.path(), &valid_config());
        std::fs::write(tmp.path().join("iam.json"), "{ not json").unwrap();
        service.reload();
        assert!(service.get_secret_key("AKIATEST000000000000").is_none());

        std::fs::write(tmp.path().join("iam.json"), valid_config()).unwrap();
        service.reload();
        assert!(service.get_secret_key("AKIATEST000000000000").is_some());
    }

    #[test]
    fn rotate_secret_rotates_the_named_access_key() {
        let tmp = tempfile::tempdir().unwrap();
        let config = serde_json::json!({
            "version": 2,
            "users": [{
                "user_id": "u-1",
                "display_name": "admin",
                "enabled": true,
                "access_keys": [
                    {"access_key": "AKIAFIRST00000000000", "secret_key": "first", "status": "active"},
                    {"access_key": "AKIASECOND0000000000", "secret_key": "second", "status": "active"}
                ],
                "policies": [{"bucket": "*", "actions": ["*"], "prefix": "*"}]
            }]
        })
        .to_string();
        let service = service_with_config(tmp.path(), &config);

        let rotated = service.rotate_secret("AKIASECOND0000000000").unwrap();
        assert_eq!(rotated["access_key"], "AKIASECOND0000000000");
        assert_eq!(
            service.get_secret_key("AKIAFIRST00000000000").as_deref(),
            Some("first")
        );
        assert_eq!(
            service.get_secret_key("AKIASECOND0000000000").as_deref(),
            rotated["secret_key"].as_str()
        );
    }

    fn actions(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn action_matches_namespace_wildcard() {
        assert!(action_matches(
            &actions(&["iam:*"]),
            "iam:create_user",
            None
        ));
        assert!(action_matches(
            &actions(&["system:*"]),
            "system:gc_run",
            None
        ));
        assert!(action_matches(&actions(&["*"]), "system:gc_run", None));
        assert!(action_matches(
            &actions(&["system:gc_run"]),
            "system:gc_run",
            None
        ));

        assert!(!action_matches(&actions(&["sys:*"]), "system:gc_run", None));
        assert!(!action_matches(&actions(&["system:*"]), "system", None));
        assert!(!action_matches(
            &actions(&["system:*"]),
            "systemgc_run",
            None
        ));
        assert!(!action_matches(&actions(&[":*"]), "system:gc_run", None));
        assert!(!action_matches(&actions(&["s3:*"]), "system:gc_run", None));
        assert!(!action_matches(&actions(&["iam:*"]), "system:gc_run", None));
        assert!(!action_matches(&actions(&["system:*"]), "system:", None));

        assert!(action_matches(
            &actions(&["SYSTEM:*"]),
            "system:gc_run",
            None
        ));
        assert!(action_matches(
            &actions(&[" system:* "]),
            "system:gc_run",
            None
        ));
        assert!(!action_matches(
            &actions(&["system:gc_run"]),
            "system:gc_read",
            None
        ));
    }

    fn test_iam_json() -> String {
        serde_json::json!({
            "version": 2,
            "users": [{
                "user_id": "u-test1234",
                "display_name": "admin",
                "enabled": true,
                "access_keys": [{
                    "access_key": "AKIAIOSFODNN7EXAMPLE",
                    "secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                    "status": "active",
                    "created_at": "2024-01-01T00:00:00Z"
                }],
                "policies": [{
                    "bucket": "*",
                    "actions": ["*"],
                    "prefix": "*"
                }]
            }]
        })
        .to_string()
    }

    fn write_iam_file(dir: &std::path::Path, contents: &str) -> PathBuf {
        let path = dir.join("iam.json");
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn concurrent_mutations_from_separate_services_all_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_iam_file(dir.path(), &test_iam_json());
        let services: Vec<_> = (0..8)
            .map(|_| Arc::new(IamService::new(path.clone())))
            .collect();
        let barrier = Arc::new(std::sync::Barrier::new(8));

        let mut handles = Vec::new();
        for (i, svc) in services.into_iter().enumerate() {
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                svc.create_user(&format!("concurrent-{}", i), None, None, None, None)
                    .unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        let reopened = IamService::new(path);
        let exported = reopened.export_config(true);
        let users = exported["users"].as_array().unwrap();
        assert_eq!(users.len(), 9);
        for i in 0..8 {
            let expected = format!("concurrent-{}", i);
            assert!(
                users.iter().any(|u| u["display_name"] == expected),
                "missing {}",
                expected
            );
        }
    }

    #[test]
    fn save_leaves_no_temp_files_and_stays_parseable() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_iam_file(dir.path(), &test_iam_json());
        let svc = IamService::new(path.clone());
        svc.create_user("temp-check", None, None, None, None)
            .unwrap();

        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["iam.json".to_string(), "iam.json.lock".to_string()]
        );

        let content = std::fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed["users"].as_array().unwrap().len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn saved_iam_config_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = write_iam_file(dir.path(), &test_iam_json());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let svc = IamService::new(path.clone());
        svc.create_user("perm-check", None, None, None, None)
            .unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn plaintext_config_migrates_to_encrypted_at_construction() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_iam_file(dir.path(), &test_iam_json());

        let svc = IamService::new_with_secret(path.clone(), Some("unit-test-secret".to_string()));
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("MYFSIO_IAM_ENC:"));
        assert_eq!(
            svc.get_secret_key("AKIAIOSFODNN7EXAMPLE").unwrap(),
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        );

        let reopened = IamService::new_with_secret(path, Some("unit-test-secret".to_string()));
        assert!(reopened.get_principal("AKIAIOSFODNN7EXAMPLE").is_some());
    }

    #[test]
    fn unreadable_config_is_not_clobbered_by_migration() {
        let dir = tempfile::tempdir().unwrap();

        let encrypted = dir.path().join("encrypted.json");
        std::fs::write(&encrypted, "MYFSIO_IAM_ENC:not-a-real-token").unwrap();
        let _svc = IamService::new_with_secret(encrypted.clone(), Some("other-secret".to_string()));
        assert_eq!(
            std::fs::read_to_string(&encrypted).unwrap(),
            "MYFSIO_IAM_ENC:not-a-real-token"
        );

        let corrupt = dir.path().join("corrupt.json");
        std::fs::write(&corrupt, "{ not json").unwrap();
        let _svc = IamService::new_with_secret(corrupt.clone(), Some("other-secret".to_string()));
        assert_eq!(std::fs::read_to_string(&corrupt).unwrap(), "{ not json");
    }

    #[test]
    fn bootstrap_admin_writes_encrypted_admin_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("iam.json");

        let svc = IamService::new_with_secret(path.clone(), Some("unit-test-secret".to_string()));
        svc.bootstrap_admin("AKBOOTSTRAP", "SKBOOTSTRAP").unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("MYFSIO_IAM_ENC:"));
        assert!(!content.contains("SKBOOTSTRAP"));

        let reopened = IamService::new_with_secret(path, Some("unit-test-secret".to_string()));
        let principal = reopened.get_principal("AKBOOTSTRAP").unwrap();
        assert_eq!(principal.display_name, "Local Admin");
        assert!(principal.is_admin);
        assert_eq!(
            reopened.get_secret_key("AKBOOTSTRAP").unwrap(),
            "SKBOOTSTRAP"
        );
    }

    #[test]
    fn test_load_and_lookup() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(test_iam_json().as_bytes()).unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        let secret = svc.get_secret_key("AKIAIOSFODNN7EXAMPLE");
        assert_eq!(secret.unwrap(), "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
    }

    #[test]
    fn test_get_principal() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(test_iam_json().as_bytes()).unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        let principal = svc.get_principal("AKIAIOSFODNN7EXAMPLE").unwrap();
        assert_eq!(principal.display_name, "admin");
        assert_eq!(principal.user_id, "u-test1234");
        assert!(principal.is_admin);
    }

    #[test]
    fn test_authenticate_success() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(test_iam_json().as_bytes()).unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        let principal = svc
            .authenticate(
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            )
            .unwrap();
        assert_eq!(principal.display_name, "admin");
    }

    #[test]
    fn test_authenticate_wrong_secret() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(test_iam_json().as_bytes()).unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        assert!(svc
            .authenticate("AKIAIOSFODNN7EXAMPLE", "wrongsecret")
            .is_none());
    }

    #[test]
    fn test_unknown_key_returns_none() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(test_iam_json().as_bytes()).unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        assert!(svc.get_secret_key("NONEXISTENTKEY").is_none());
        assert!(svc.get_principal("NONEXISTENTKEY").is_none());
    }

    #[test]
    fn test_disabled_user() {
        let json = serde_json::json!({
            "version": 2,
            "users": [{
                "user_id": "u-disabled",
                "display_name": "disabled-user",
                "enabled": false,
                "access_keys": [{
                    "access_key": "DISABLED_KEY",
                    "secret_key": "secret123",
                    "status": "active"
                }],
                "policies": []
            }]
        })
        .to_string();

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(json.as_bytes()).unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        assert!(svc.get_secret_key("DISABLED_KEY").is_none());
    }

    #[test]
    fn test_inactive_key() {
        let json = serde_json::json!({
            "version": 2,
            "users": [{
                "user_id": "u-test",
                "display_name": "test",
                "enabled": true,
                "access_keys": [{
                    "access_key": "INACTIVE_KEY",
                    "secret_key": "secret123",
                    "status": "inactive"
                }],
                "policies": []
            }]
        })
        .to_string();

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(json.as_bytes()).unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        assert!(svc.get_secret_key("INACTIVE_KEY").is_none());
    }

    #[test]
    fn test_v1_flat_format() {
        let json = serde_json::json!({
            "users": [{
                "access_key": "test",
                "secret_key": "secret",
                "display_name": "Test User",
                "policies": [{"bucket": "*", "actions": ["*"], "prefix": "*"}]
            }]
        })
        .to_string();

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(json.as_bytes()).unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        let secret = svc.get_secret_key("test");
        assert_eq!(secret.unwrap(), "secret");

        let principal = svc.get_principal("test").unwrap();
        assert_eq!(principal.display_name, "Test User");
        assert!(principal.is_admin);
    }

    #[test]
    fn test_authorize_allows_matching_policy() {
        let json = serde_json::json!({
            "version": 2,
            "users": [{
                "user_id": "u-reader",
                "display_name": "reader",
                "enabled": true,
                "access_keys": [{
                    "access_key": "READER_KEY",
                    "secret_key": "reader-secret",
                    "status": "active"
                }],
                "policies": [{
                    "bucket": "docs",
                    "actions": ["read"],
                    "prefix": "reports/"
                }]
            }]
        })
        .to_string();

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(json.as_bytes()).unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        let principal = svc.get_principal("READER_KEY").unwrap();

        assert!(svc.authorize(
            &principal,
            Some("docs"),
            "read",
            None,
            Some("reports/2026.csv"),
        ));
        assert!(!svc.authorize(
            &principal,
            Some("docs"),
            "write",
            None,
            Some("reports/2026.csv"),
        ));
        assert!(!svc.authorize(
            &principal,
            Some("docs"),
            "read",
            None,
            Some("private/2026.csv"),
        ));
        assert!(!svc.authorize(
            &principal,
            Some("other"),
            "read",
            None,
            Some("reports/2026.csv"),
        ));
    }

    fn action_policy_json(actions: &[&str], policies: Option<serde_json::Value>) -> String {
        let policies = policies.unwrap_or_else(|| {
            serde_json::json!([{
                "bucket": "docs",
                "actions": actions,
                "prefix": "*"
            }])
        });
        serde_json::json!({
            "version": 2,
            "users": [{
                "user_id": "u-action",
                "display_name": "action-user",
                "enabled": true,
                "access_keys": [{
                    "access_key": "ACTION_KEY",
                    "secret_key": "action-secret",
                    "status": "active"
                }],
                "policies": policies
            }]
        })
        .to_string()
    }

    #[test]
    fn exact_s3_actions_do_not_expand_to_their_coarse_class() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(action_policy_json(&["s3:GetObjectTagging"], None).as_bytes())
            .unwrap();
        tmp.flush().unwrap();
        let svc = IamService::new(tmp.path().to_path_buf());
        let principal = svc.get_principal("ACTION_KEY").unwrap();

        assert!(svc.authorize(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObjectTagging"),
            Some("item")
        ));
        assert!(!svc.authorize(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObject"),
            Some("item")
        ));
    }

    #[test]
    fn coarse_wildcard_and_alias_actions_keep_expected_scope() {
        for actions in [vec!["read"], vec!["s3:Get*"]] {
            let mut tmp = tempfile::NamedTempFile::new().unwrap();
            tmp.write_all(action_policy_json(&actions, None).as_bytes())
                .unwrap();
            tmp.flush().unwrap();
            let svc = IamService::new(tmp.path().to_path_buf());
            let principal = svc.get_principal("ACTION_KEY").unwrap();
            assert!(svc.authorize(
                &principal,
                Some("docs"),
                "read",
                Some("s3:GetObject"),
                Some("item")
            ));
            assert!(svc.authorize(
                &principal,
                Some("docs"),
                "read",
                Some("s3:GetObjectTagging"),
                Some("item")
            ));
        }

        for alias in [
            "s3:HeadObject",
            "s3:CopyObject",
            "s3:UploadPart",
            "s3:CompleteMultipartUpload",
        ] {
            let mut tmp = tempfile::NamedTempFile::new().unwrap();
            tmp.write_all(action_policy_json(&[alias], None).as_bytes())
                .unwrap();
            tmp.flush().unwrap();
            let svc = IamService::new(tmp.path().to_path_buf());
            let principal = svc.get_principal("ACTION_KEY").unwrap();
            let (action, requested) = if alias.contains("Object") && !alias.contains("Copy") {
                ("read", "s3:GetObject")
            } else {
                ("write", "s3:PutObject")
            };
            assert!(svc.authorize(
                &principal,
                Some("docs"),
                action,
                Some(requested),
                Some("item")
            ));
        }
    }

    #[test]
    fn case_aliased_prefix_is_a_hard_deny_only_on_insensitive_filesystems() {
        let policies = serde_json::json!([
            {"bucket": "docs", "actions": ["read"], "prefix": "docs/"},
            {"bucket": "docs", "actions": ["read"], "prefix": "*"}
        ]);
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(action_policy_json(&[], Some(policies)).as_bytes())
            .unwrap();
        tmp.flush().unwrap();

        let insensitive = IamService::new_with_filesystem(tmp.path().to_path_buf(), None, true);
        let principal = insensitive.get_principal("ACTION_KEY").unwrap();
        assert!(insensitive.authorize(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObject"),
            Some("docs/item")
        ));
        assert!(!insensitive.authorize(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObject"),
            Some("Docs/item")
        ));

        let sensitive = IamService::new_with_filesystem(tmp.path().to_path_buf(), None, false);
        let principal = sensitive.get_principal("ACTION_KEY").unwrap();
        assert!(sensitive.authorize(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObject"),
            Some("Docs/item")
        ));
    }

    fn wildcard_prefix_user_json(prefix: &str) -> String {
        serde_json::json!({
            "version": 2,
            "users": [{
                "user_id": "u-scoped",
                "display_name": "scoped",
                "enabled": true,
                "access_keys": [{
                    "access_key": "SCOPED_KEY",
                    "secret_key": "scoped-secret",
                    "status": "active"
                }],
                "policies": [{
                    "bucket": "*",
                    "actions": ["*"],
                    "prefix": prefix
                }]
            }]
        })
        .to_string()
    }

    #[test]
    fn prefix_scoped_wildcard_policy_is_not_admin() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(wildcard_prefix_user_json("data/").as_bytes())
            .unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        let principal = svc.get_principal("SCOPED_KEY").unwrap();
        assert!(!principal.is_admin);

        assert!(svc.authorize(
            &principal,
            Some("docs"),
            "delete",
            None,
            Some("data/report.csv")
        ));
        assert!(svc.authorize(
            &principal,
            Some("other"),
            "write",
            None,
            Some("data/nested/x.bin")
        ));
        assert!(!svc.authorize(
            &principal,
            Some("docs"),
            "read",
            None,
            Some("private/report.csv")
        ));
        assert!(!svc.authorize(
            &principal,
            Some("docs"),
            "delete",
            None,
            Some("home/report.csv")
        ));
    }

    #[test]
    fn unrestricted_wildcard_policy_is_still_admin() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(wildcard_prefix_user_json("*").as_bytes())
            .unwrap();
        tmp.flush().unwrap();

        let svc = IamService::new(tmp.path().to_path_buf());
        let principal = svc.get_principal("SCOPED_KEY").unwrap();
        assert!(principal.is_admin);
        assert!(svc.authorize(
            &principal,
            Some("docs"),
            "read",
            None,
            Some("private/report.csv")
        ));

        let mut empty = tempfile::NamedTempFile::new().unwrap();
        empty
            .write_all(wildcard_prefix_user_json("").as_bytes())
            .unwrap();
        empty.flush().unwrap();
        let svc = IamService::new(empty.path().to_path_buf());
        assert!(svc.get_principal("SCOPED_KEY").unwrap().is_admin);
    }

    fn policies_user_json(policies: serde_json::Value) -> String {
        serde_json::json!({
            "version": 2,
            "users": [{
                "user_id": "u-cond",
                "display_name": "cond-user",
                "enabled": true,
                "access_keys": [{
                    "access_key": "COND_KEY",
                    "secret_key": "cond-secret",
                    "status": "active"
                }],
                "policies": policies
            }]
        })
        .to_string()
    }

    fn service_with(policies: serde_json::Value) -> (IamService, tempfile::NamedTempFile) {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(policies_user_json(policies).as_bytes())
            .unwrap();
        tmp.flush().unwrap();
        let svc = IamService::new(tmp.path().to_path_buf());
        (svc, tmp)
    }

    #[test]
    fn explicit_deny_overrides_allow_and_clears_admin() {
        let (svc, _tmp) = service_with(serde_json::json!([
            {"bucket": "*", "actions": ["*"], "prefix": "*"},
            {"bucket": "secrets", "actions": ["read", "write", "delete"], "effect": "Deny"}
        ]));
        let principal = svc.get_principal("COND_KEY").unwrap();
        assert!(!principal.is_admin);
        assert!(svc.authorize(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObject"),
            Some("a")
        ));
        assert!(svc.authorize(
            &principal,
            Some("secrets"),
            "list",
            Some("s3:ListBucket"),
            None
        ));
        assert!(!svc.authorize(
            &principal,
            Some("secrets"),
            "read",
            Some("s3:GetObject"),
            Some("a")
        ));
        assert!(!svc.authorize(
            &principal,
            Some("secrets"),
            "delete",
            Some("s3:DeleteObject"),
            Some("a")
        ));
    }

    #[test]
    fn deny_with_prefix_only_blocks_that_prefix() {
        let (svc, _tmp) = service_with(serde_json::json!([
            {"bucket": "docs", "actions": ["read", "write"]},
            {"bucket": "docs", "actions": ["write"], "prefix": "locked/", "effect": "deny"}
        ]));
        let principal = svc.get_principal("COND_KEY").unwrap();
        assert!(svc.authorize(
            &principal,
            Some("docs"),
            "write",
            Some("s3:PutObject"),
            Some("open/x")
        ));
        assert!(!svc.authorize(
            &principal,
            Some("docs"),
            "write",
            Some("s3:PutObject"),
            Some("locked/x")
        ));
        assert!(svc.authorize(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObject"),
            Some("locked/x")
        ));
    }

    #[test]
    fn bucket_and_prefix_globs() {
        let (svc, _tmp) = service_with(serde_json::json!([
            {"bucket": "logs-*", "actions": ["read"], "prefix": "*/public/*"}
        ]));
        let principal = svc.get_principal("COND_KEY").unwrap();
        assert!(svc.authorize(
            &principal,
            Some("logs-2026"),
            "read",
            Some("s3:GetObject"),
            Some("app/public/a.txt")
        ));
        assert!(!svc.authorize(
            &principal,
            Some("logs-2026"),
            "read",
            Some("s3:GetObject"),
            Some("app/private/a.txt")
        ));
        assert!(!svc.authorize(
            &principal,
            Some("archive"),
            "read",
            Some("s3:GetObject"),
            Some("app/public/a.txt")
        ));
        assert!(svc.authorize(
            &principal,
            Some("logs-2026"),
            "read",
            Some("s3:GetObject"),
            None
        ));
    }

    #[test]
    fn conditions_gate_iam_statements() {
        let (svc, _tmp) = service_with(serde_json::json!([
            {
                "bucket": "docs",
                "actions": ["read"],
                "condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
            },
            {
                "bucket": "docs",
                "actions": ["write"],
                "effect": "Deny",
                "condition": {"Bool": {"aws:SecureTransport": "false"}}
            },
            {"bucket": "docs", "actions": ["write"]}
        ]));
        let principal = svc.get_principal("COND_KEY").unwrap();

        let mut inside = RequestContext::for_principal(Some(&principal));
        inside.set("aws:SourceIp", "10.1.2.3");
        inside.set("aws:SecureTransport", "true");
        assert!(svc.authorize_with_context(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObject"),
            Some("k"),
            &inside
        ));
        assert!(svc.authorize_with_context(
            &principal,
            Some("docs"),
            "write",
            Some("s3:PutObject"),
            Some("k"),
            &inside
        ));

        let mut outside = RequestContext::for_principal(Some(&principal));
        outside.set("aws:SourceIp", "203.0.113.9");
        outside.set("aws:SecureTransport", "false");
        assert!(!svc.authorize_with_context(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObject"),
            Some("k"),
            &outside
        ));
        assert!(!svc.authorize_with_context(
            &principal,
            Some("docs"),
            "write",
            Some("s3:PutObject"),
            Some("k"),
            &outside
        ));

        let bare = RequestContext::for_principal(Some(&principal));
        assert!(!svc.authorize_with_context(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObject"),
            Some("k"),
            &bare
        ));
        assert!(svc.authorize_with_context(
            &principal,
            Some("docs"),
            "write",
            Some("s3:PutObject"),
            Some("k"),
            &bare
        ));
        assert!(svc.user_conditions_reference(&principal, "aws:sourceip"));
        assert!(!svc.user_conditions_reference(&principal, "s3:existingobjecttag/"));
    }

    #[test]
    fn invalid_stored_condition_denies_on_deny_and_skips_on_allow() {
        let (svc, _tmp) = service_with(serde_json::json!([
            {"bucket": "docs", "actions": ["read", "write"]},
            {"bucket": "docs", "actions": ["write"], "effect": "Deny", "condition": {"Bogus": {"k": "v"}}},
            {"bucket": "docs", "actions": ["delete"], "condition": {"Bogus": {"k": "v"}}}
        ]));
        let principal = svc.get_principal("COND_KEY").unwrap();
        assert!(svc.authorize(
            &principal,
            Some("docs"),
            "read",
            Some("s3:GetObject"),
            Some("k")
        ));
        assert!(!svc.authorize(
            &principal,
            Some("docs"),
            "write",
            Some("s3:PutObject"),
            Some("k")
        ));
        assert!(!svc.authorize(
            &principal,
            Some("docs"),
            "delete",
            Some("s3:DeleteObject"),
            Some("k")
        ));
    }

    #[test]
    fn conditional_full_grant_is_not_admin() {
        let (svc, _tmp) = service_with(serde_json::json!([
            {"bucket": "*", "actions": ["*"], "condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}}
        ]));
        let principal = svc.get_principal("COND_KEY").unwrap();
        assert!(!principal.is_admin);
        let mut inside = RequestContext::for_principal(Some(&principal));
        inside.set("aws:SourceIp", "10.9.9.9");
        assert!(svc.authorize_with_context(
            &principal,
            Some("any"),
            "delete",
            Some("s3:DeleteBucket"),
            None,
            &inside
        ));
        assert!(!svc.authorize(
            &principal,
            Some("any"),
            "delete",
            Some("s3:DeleteBucket"),
            None
        ));
    }

    #[test]
    fn policy_validation_rejects_bad_effect_and_condition() {
        let bad_effect: IamPolicy = serde_json::from_value(serde_json::json!({
            "bucket": "docs", "actions": ["read"], "effect": "Maybe"
        }))
        .unwrap();
        assert!(bad_effect.validate().is_err());
        let bad_condition: IamPolicy = serde_json::from_value(serde_json::json!({
            "bucket": "docs", "actions": ["read"], "condition": {"Nope": {"aws:SourceIp": "1.2.3.4"}}
        }))
        .unwrap();
        assert!(bad_condition.validate().is_err());
        let ok: IamPolicy = serde_json::from_value(serde_json::json!({
            "bucket": "docs", "actions": ["read"], "effect": "deny",
            "condition": {"StringLike": {"s3:prefix": "x/*"}}
        }))
        .unwrap();
        assert!(ok.validate().is_ok());
        assert!(ok.is_deny());
        let serialized = serde_json::to_value(IamPolicy::allow("docs", &["read"])).unwrap();
        assert!(serialized.get("effect").is_none());
        assert!(serialized.get("condition").is_none());
    }

    fn decide(
        svc: &IamService,
        principal: &Principal,
        bucket: Option<&str>,
        action: &str,
        s3_action: Option<&str>,
        key: Option<&str>,
    ) -> IamDecision {
        let ctx = RequestContext::for_principal(Some(principal));
        svc.decide_with_context(principal, bucket, action, s3_action, key, &ctx)
    }

    #[test]
    fn decision_distinguishes_explicit_and_implicit_deny() {
        let (svc, _tmp) = service_with(serde_json::json!([
            {"bucket": "docs", "actions": ["read"]},
            {"bucket": "secrets", "actions": ["read"], "effect": "Deny"}
        ]));
        let principal = svc.get_principal("COND_KEY").unwrap();
        let get = Some("s3:GetObject");
        assert_eq!(
            decide(&svc, &principal, Some("docs"), "read", get, Some("a")),
            IamDecision::Allow
        );
        assert_eq!(
            decide(&svc, &principal, Some("secrets"), "read", get, Some("a")),
            IamDecision::ExplicitDeny
        );
        assert_eq!(
            decide(&svc, &principal, Some("other"), "read", get, Some("a")),
            IamDecision::ImplicitDeny
        );
    }

    #[test]
    fn unknown_effect_fails_closed() {
        let (svc, _tmp) = service_with(serde_json::json!([
            {"bucket": "docs", "actions": ["read"], "effect": "Allw"}
        ]));
        let principal = svc.get_principal("COND_KEY").unwrap();
        assert_ne!(
            decide(
                &svc,
                &principal,
                Some("docs"),
                "read",
                Some("s3:GetObject"),
                Some("a")
            ),
            IamDecision::Allow
        );
    }

    #[test]
    fn prefix_scoped_allow_does_not_grant_bucket_or_system_actions() {
        let (svc, _tmp) = service_with(serde_json::json!([
            {"bucket": "docs", "actions": ["*"], "prefix": "public/"},
            {"bucket": "*", "actions": ["system:*"], "prefix": "logs/"}
        ]));
        let principal = svc.get_principal("COND_KEY").unwrap();
        assert_eq!(
            decide(
                &svc,
                &principal,
                Some("docs"),
                "write",
                Some("s3:PutObject"),
                Some("public/a")
            ),
            IamDecision::Allow
        );
        assert_eq!(
            decide(
                &svc,
                &principal,
                Some("docs"),
                "list",
                Some("s3:ListBucket"),
                None
            ),
            IamDecision::Allow
        );
        for (action, s3_action) in [
            ("policy", "s3:PutBucketPolicy"),
            ("delete", "s3:DeleteBucket"),
            ("share", "s3:PutBucketAcl"),
        ] {
            assert_eq!(
                decide(
                    &svc,
                    &principal,
                    Some("docs"),
                    action,
                    Some(s3_action),
                    None
                ),
                IamDecision::ImplicitDeny
            );
        }
        assert_eq!(
            decide(&svc, &principal, None, "system:gc_run", None, None),
            IamDecision::ImplicitDeny
        );
        assert!(!svc.authorize_any_bucket(&principal, "create_bucket", Some("s3:CreateBucket")));
    }
}
