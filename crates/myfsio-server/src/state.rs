use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lru::LruCache;
use parking_lot::Mutex;
use serde_json::Value;

use crate::config::ServerConfig;
use crate::services::access_logging::AccessLoggingService;
use crate::services::audit_log::AuditLog;
use crate::services::gc::GcService;
use crate::services::integrity::IntegrityService;
use crate::services::metrics::MetricsService;
use crate::services::peer_admin::PeerAdminClient;
use crate::services::peer_fetch::PeerFetcher;
use crate::services::peer_nonce::PeerNonceStore;
use crate::services::replication::ReplicationManager;
use crate::services::s3_client::ClientOptions;
use crate::services::site_registry::SiteRegistry;
use crate::services::site_sync::SiteSyncWorker;
use crate::services::system_metrics::SystemMetricsService;
use crate::services::website_domains::WebsiteDomainStore;
use crate::session::SessionStore;
use crate::stores::connections::ConnectionStore;
use crate::templates::TemplateEngine;
use myfsio_auth::iam::IamService;
use myfsio_crypto::encryption::{EncryptionConfig, EncryptionService};
use myfsio_crypto::kms::KmsService;
use myfsio_storage::fs_backend::{FsStorageBackend, FsStorageBackendConfig};

#[derive(Clone)]
pub struct AppState {
    pub config: ServerConfig,
    pub storage: Arc<FsStorageBackend>,
    pub iam: Arc<IamService>,
    pub encryption: Option<Arc<EncryptionService>>,
    pub kms: Option<Arc<KmsService>>,
    pub gc: Option<Arc<GcService>>,
    pub integrity: Option<Arc<IntegrityService>>,
    pub read_integrity: Option<Arc<IntegrityService>>,
    pub metrics: Option<Arc<MetricsService>>,
    pub system_metrics: Option<Arc<SystemMetricsService>>,
    pub site_registry: Option<Arc<SiteRegistry>>,
    pub peer_admin: Arc<PeerAdminClient>,
    pub website_domains: Option<Arc<WebsiteDomainStore>>,
    pub connections: Arc<ConnectionStore>,
    pub replication: Arc<ReplicationManager>,
    pub site_sync: Option<Arc<SiteSyncWorker>>,
    pub templates: Option<Arc<TemplateEngine>>,
    pub sessions: Arc<SessionStore>,
    pub access_logging: Arc<AccessLoggingService>,
    pub disk_limiter: Arc<crate::services::disk_limiter::DiskLimiter>,
    pub cluster_overview_cache: Arc<Mutex<Option<(Instant, Value)>>>,
    pub cluster_aggregate_cache: Arc<Mutex<Option<(Instant, Value)>>>,
    pub peer_request_nonces: Arc<Mutex<LruCache<String, Instant>>>,
    pub peer_nonce_store: Arc<PeerNonceStore>,
    pub boot_time_utc: chrono::DateTime<chrono::Utc>,
    pub relay_idempotency_cache: Arc<Mutex<LruCache<String, RelayIdempotencyEntry>>>,
    pub relay_idempotency_inflight:
        Arc<Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    pub audit_log: Arc<AuditLog>,
}

#[derive(Clone)]
pub struct RelayIdempotencyEntry {
    pub stored_at: Instant,
    pub status: u16,
    pub body: Vec<u8>,
    pub request_fingerprint: String,
}

pub fn build_storage_backend(config: &ServerConfig) -> Arc<FsStorageBackend> {
    Arc::new(FsStorageBackend::new_with_config(
        config.storage_root.clone(),
        FsStorageBackendConfig {
            object_key_max_length_bytes: config.object_key_max_length_bytes,
            object_cache_max_size: config.object_cache_max_size,
            bucket_config_cache_ttl: Duration::from_secs_f64(
                config.bucket_config_cache_ttl_seconds,
            ),
            stream_chunk_size: config.stream_chunk_size,
            upload_preallocate: config.upload_preallocate,
            multipart_layout: myfsio_storage::fs_backend::MultipartLayout::from_env_str(
                &config.multipart_object_layout,
            ),
            metadata_layout: myfsio_storage::fs_backend::MetadataLayout::from_env_str(
                &config.metadata_layout,
            ),
            listing_index_enabled: config.listing_index_enabled,
            ..FsStorageBackendConfig::default()
        },
    ))
}

impl AppState {
    pub fn new(config: ServerConfig) -> Self {
        Self::new_with_services(config, None, None)
    }

    pub fn new_with_services(
        config: ServerConfig,
        encryption: Option<Arc<EncryptionService>>,
        kms: Option<Arc<KmsService>>,
    ) -> Self {
        let storage = build_storage_backend(&config);
        let iam = Arc::new(IamService::new_with_filesystem(
            config.iam_config_path.clone(),
            config.secret_key.clone(),
            storage.case_insensitive_fs(),
        ));

        let gc = if config.gc_enabled {
            Some(Arc::new(GcService::new(
                config.storage_root.clone(),
                crate::services::gc::GcConfig {
                    interval_hours: config.gc_interval_hours,
                    temp_file_max_age_hours: config.gc_temp_file_max_age_hours,
                    multipart_max_age_days: config.gc_multipart_max_age_days,
                    lock_file_max_age_hours: config.gc_lock_file_max_age_hours,
                    quarantine_max_age_days: config.integrity_quarantine_retention_days,
                    segment_max_age_hours: config.gc_segment_max_age_hours,
                    dry_run: config.gc_dry_run,
                },
            )))
        } else {
            None
        };

        let metrics = if config.metrics_enabled {
            Some(Arc::new(MetricsService::new(
                &config.storage_root,
                crate::services::metrics::MetricsConfig {
                    interval_minutes: config.metrics_interval_minutes,
                    retention_hours: config.metrics_retention_hours,
                },
            )))
        } else {
            None
        };

        let system_metrics = if config.metrics_history_enabled {
            Some(Arc::new(SystemMetricsService::new(
                &config.storage_root,
                storage.clone(),
                crate::services::system_metrics::SystemMetricsConfig {
                    interval_minutes: config.metrics_history_interval_minutes,
                    retention_hours: config.metrics_history_retention_hours,
                    storage_refresh_minutes: config.metrics_storage_refresh_minutes,
                },
            )))
        } else {
            None
        };

        let site_registry = {
            let registry = SiteRegistry::new(&config.storage_root);
            let existing = registry.get_local_site();

            let env_endpoint = config.site_endpoint.clone();
            let site_id = config
                .site_id
                .clone()
                .or_else(|| existing.as_ref().map(|s| s.site_id.clone()));

            if let Some(site_id) = site_id {
                let endpoint = env_endpoint.clone().unwrap_or_else(|| {
                    crate::services::site_registry::derive_local_endpoint(&config.bind_addr)
                });

                let (display_name, created_at) = match existing.as_ref() {
                    Some(s) => {
                        let dn = if s.display_name.is_empty() {
                            site_id.clone()
                        } else {
                            s.display_name.clone()
                        };
                        (dn, s.created_at.clone())
                    }
                    None => (site_id.clone(), Some(chrono::Utc::now().to_rfc3339())),
                };

                let merged = crate::services::site_registry::SiteInfo {
                    site_id: site_id.clone(),
                    endpoint: endpoint.clone(),
                    region: config.site_region.clone(),
                    priority: config.site_priority,
                    display_name,
                    created_at,
                };

                let needs_write = match existing.as_ref() {
                    None => true,
                    Some(s) => {
                        s.site_id != merged.site_id
                            || s.endpoint != merged.endpoint
                            || s.region != merged.region
                            || s.priority != merged.priority
                    }
                };

                if needs_write {
                    if let Some(prev) = existing.as_ref() {
                        if prev.endpoint != merged.endpoint {
                            tracing::info!(
                                "Site registry: local endpoint updated from {} to {} (set SITE_ENDPOINT to pin)",
                                prev.endpoint,
                                merged.endpoint
                            );
                        }
                    }
                    registry.set_local_site(merged);
                }
            }

            if let Some(pinned) = env_endpoint.as_ref() {
                if let Some(p) = crate::services::site_registry::endpoint_port(pinned) {
                    if p != config.bind_addr.port() {
                        tracing::warn!(
                            "Site registry: pinned SITE_ENDPOINT port ({}) differs from runtime API port ({})",
                            p,
                            config.bind_addr.port()
                        );
                    }
                }
            }

            Some(Arc::new(registry))
        };

        let website_domains = if config.website_hosting_enabled {
            Some(Arc::new(WebsiteDomainStore::new(&config.storage_root)))
        } else {
            None
        };

        let connections = Arc::new(ConnectionStore::new(&config.storage_root));

        let replication = Arc::new(ReplicationManager::new(
            storage.clone(),
            connections.clone(),
            site_registry.clone(),
            &config.storage_root,
            Duration::from_secs(config.replication_connect_timeout_secs),
            Duration::from_secs(config.replication_read_timeout_secs),
            config.replication_max_retries,
            config.replication_streaming_threshold_bytes,
            config.replication_max_failures_per_bucket,
            config.allow_internal_endpoints,
            Duration::from_secs(config.replication_part_stall_timeout_secs),
            config.replication_concurrency,
            config.replication_queue_capacity,
            (config.replication_full_reconcile_interval_hours > 0).then(|| {
                Duration::from_secs(
                    config
                        .replication_full_reconcile_interval_hours
                        .saturating_mul(3600),
                )
            }),
            encryption.clone(),
        ));
        replication.clone().start_workers();
        if config.replication_healer_enabled {
            replication.clone().start_healer(
                Duration::from_secs(config.replication_healer_interval_secs.max(1)),
                config.replication_healer_max_attempts,
            );
        }

        let site_sync = if config.site_sync_enabled {
            Some(Arc::new(SiteSyncWorker::new(
                storage.clone(),
                connections.clone(),
                replication.clone(),
                config.storage_root.clone(),
                config.site_sync_interval_secs,
                config.site_sync_batch_size,
                Duration::from_secs(config.site_sync_connect_timeout_secs),
                Duration::from_secs(config.site_sync_read_timeout_secs),
                config.site_sync_max_retries,
                config.site_sync_clock_skew_tolerance,
                encryption.clone(),
            )))
        } else {
            None
        };

        let integrity_peer_fetcher: Option<Arc<PeerFetcher>> = if let Some(ref ss) = site_sync {
            Some(ss.peer_fetcher())
        } else {
            Some(Arc::new(PeerFetcher::new(
                storage.clone(),
                connections.clone(),
                replication.clone(),
                ClientOptions {
                    connect_timeout: Duration::from_secs(config.site_sync_connect_timeout_secs),
                    read_timeout: Duration::from_secs(config.site_sync_read_timeout_secs),
                    max_attempts: config.site_sync_max_retries,
                },
                encryption.clone(),
            )))
        };

        let integrity_service = if config.integrity_enabled
            || config.read_verify_mode == crate::config::ReadVerifyMode::Abort
        {
            Some(Arc::new(IntegrityService::new(
                storage.clone(),
                &config.storage_root,
                crate::services::integrity::IntegrityConfig {
                    interval_hours: config.integrity_interval_hours,
                    batch_size: config.integrity_batch_size,
                    auto_heal: config.integrity_auto_heal,
                    dry_run: config.integrity_dry_run,
                    heal_concurrency: config.integrity_heal_concurrency,
                    scan_pacing_ms: config.integrity_scan_pacing_ms,
                    quarantine_retention_days: config.integrity_quarantine_retention_days,
                    reverify_days: config.integrity_reverify_days,
                },
                integrity_peer_fetcher,
            )))
        } else {
            None
        };
        let integrity = config
            .integrity_enabled
            .then(|| integrity_service.clone())
            .flatten();
        let read_integrity = (config.read_verify_mode == crate::config::ReadVerifyMode::Abort)
            .then(|| integrity_service.clone())
            .flatten();

        let templates = init_templates(&config.templates_dir, &config.display_timezone);
        let access_logging = Arc::new(AccessLoggingService::new(&config.storage_root));
        let session_ttl = Duration::from_secs(config.session_lifetime_days.saturating_mul(86_400));
        let peer_admin = Arc::new(
            PeerAdminClient::new(
                Duration::from_secs(3),
                Duration::from_secs(5),
                config.allow_internal_endpoints,
            )
            .with_require_https(config.peer_require_https),
        );
        let nonce_cap = NonZeroUsize::new(config.peer_nonce_cache_size.max(1))
            .unwrap_or_else(|| NonZeroUsize::new(10_000).unwrap());
        let peer_nonce_store = Arc::new(PeerNonceStore::new(
            &config.storage_root,
            config.peer_sigv4_timestamp_tolerance_secs,
        ));
        let idemp_cap = NonZeroUsize::new(config.relay_idempotency_cache_size.max(1))
            .unwrap_or_else(|| NonZeroUsize::new(10_000).unwrap());
        let audit_log = Arc::new(AuditLog::new(
            &config.storage_root,
            config.audit_log_enabled,
        ));
        let disk_limiter = Arc::new(crate::services::disk_limiter::DiskLimiter::new(
            config.hdd_read_concurrency,
            config.hdd_write_concurrency,
            Duration::from_secs(config.disk_queue_timeout_secs),
        ));
        Self {
            config,
            storage,
            iam,
            encryption,
            kms,
            gc,
            integrity,
            read_integrity,
            metrics,
            system_metrics,
            site_registry,
            peer_admin,
            website_domains,
            connections,
            replication,
            site_sync,
            templates,
            sessions: Arc::new(SessionStore::new(session_ttl)),
            access_logging,
            disk_limiter,
            cluster_overview_cache: Arc::new(Mutex::new(None)),
            cluster_aggregate_cache: Arc::new(Mutex::new(None)),
            peer_request_nonces: Arc::new(Mutex::new(LruCache::new(nonce_cap))),
            peer_nonce_store,
            boot_time_utc: chrono::DateTime::from_timestamp(chrono::Utc::now().timestamp(), 0)
                .unwrap_or_else(chrono::Utc::now),
            relay_idempotency_cache: Arc::new(Mutex::new(LruCache::new(idemp_cap))),
            relay_idempotency_inflight: Arc::new(Mutex::new(std::collections::HashMap::new())),
            audit_log,
        }
    }

    pub async fn new_with_encryption(config: ServerConfig) -> Result<Self, String> {
        let keys_dir = config.storage_root.join(".myfsio.sys").join("keys");

        let kms = if config.kms_enabled {
            match KmsService::new(&keys_dir).await {
                Ok(k) => Some(Arc::new(k)),
                Err(e) => {
                    return Err(format!(
                        "KMS_ENABLED is set but KMS initialization failed: {}. Refusing to start, \
                         because continuing would silently serve requests with KMS unavailable.",
                        e
                    ));
                }
            }
        } else {
            None
        };

        let encryption = if config.encryption_enabled {
            match myfsio_crypto::kms::load_or_create_master_key(&keys_dir).await {
                Ok(master_key) => Some(Arc::new(EncryptionService::with_config(
                    master_key,
                    kms.clone(),
                    EncryptionConfig {
                        chunk_size: config.encryption_chunk_size_bytes,
                    },
                ))),
                Err(e) => {
                    return Err(format!(
                        "ENCRYPTION_ENABLED is set but encryption initialization failed: {}. \
                         Refusing to start, because continuing would silently store objects \
                         unencrypted.",
                        e
                    ));
                }
            }
        } else {
            None
        };

        Ok(Self::new_with_services(config, encryption, kms))
    }
}

fn init_templates(
    templates_dir: &std::path::Path,
    display_timezone: &str,
) -> Option<Arc<TemplateEngine>> {
    let use_disk = std::env::var("TEMPLATES_DIR").is_ok() && templates_dir.is_dir();
    let result = if use_disk {
        let glob = format!("{}/*.html", templates_dir.display()).replace('\\', "/");
        tracing::info!("Loading templates from disk: {}", templates_dir.display());
        TemplateEngine::new(&glob, display_timezone)
    } else {
        tracing::info!("Loading templates from embedded assets");
        TemplateEngine::from_embedded(display_timezone)
    };
    match result {
        Ok(engine) => {
            crate::handlers::ui_pages::register_ui_endpoints(&engine);
            Some(Arc::new(engine))
        }
        Err(e) => {
            tracing::error!("Template engine init failed: {}", e);
            None
        }
    }
}
