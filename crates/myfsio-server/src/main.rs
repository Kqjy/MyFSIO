use clap::{Parser, Subcommand};
use myfsio_server::config::ServerConfig;
use myfsio_server::state::AppState;

#[derive(Parser)]
#[command(
    name = "myfsio",
    version,
    about = "MyFSIO S3-compatible storage engine"
)]
struct Cli {
    #[arg(long, help = "Validate configuration and exit")]
    check_config: bool,
    #[arg(long, help = "Show configuration summary and exit")]
    show_config: bool,
    #[arg(long, help = "Reset admin credentials and exit")]
    reset_cred: bool,
    #[arg(
        long,
        help = "Mark peer_inbound_access_key entries as peer credentials (one-shot). \
                After migration these creds are restricted to /myfsio/admin/cluster/overview and \
                lose any S3 policies; reissue separate creds for site_sync if needed."
    )]
    migrate_peer_creds: bool,
    #[arg(
        long,
        help = "Convert aggregate _index.json metadata to per-object sidecar files (one-shot). \
                Run with the server stopped. After migration, older myfsio-server binaries \
                cannot read the migrated metadata."
    )]
    migrate_meta: bool,
    #[arg(
        long,
        help = "Rebuild the persistent per-bucket listing index from object metadata (one-shot). \
                Run with the server stopped. Safe to run anytime; the index is derived data."
    )]
    rebuild_listing: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    Serve,
    Version,
}

#[tokio::main]
async fn main() {
    load_env_files();
    init_tracing();

    let cli = Cli::parse();
    let config = ServerConfig::from_env();
    warn_unsupported_ratelimit_uri(&config);

    if cli.reset_cred {
        reset_admin_credentials(&config);
        return;
    }
    if cli.migrate_peer_creds {
        migrate_peer_credentials(&config);
        return;
    }
    if cli.migrate_meta {
        migrate_metadata_to_sidecars(&config);
        return;
    }
    if cli.rebuild_listing {
        rebuild_listing_indexes(&config);
        return;
    }
    if cli.check_config || cli.show_config {
        print_config_summary(&config);
        if cli.check_config {
            let issues = validate_config(&config);
            for issue in &issues {
                println!("{issue}");
            }
            if issues.iter().any(|issue| issue.starts_with("CRITICAL:")) {
                std::process::exit(1);
            }
        }
        return;
    }

    match cli.command.unwrap_or(Command::Serve) {
        Command::Version => {
            println!("myfsio {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Command::Serve => {}
    }

    let critical_issues: Vec<String> = validate_config(&config)
        .into_iter()
        .filter(|issue| issue.starts_with("CRITICAL:"))
        .collect();
    if !critical_issues.is_empty() {
        for issue in &critical_issues {
            tracing::error!("{}", issue);
        }
        tracing::error!("refusing to start with an invalid configuration");
        std::process::exit(1);
    }

    myfsio_server::handlers::ui_api::init_server_start_time();

    #[cfg(feature = "failpoints")]
    if let Ok(spec) = std::env::var("MYFSIO_FAILPOINTS") {
        tracing::warn!(
            "failpoints armed from MYFSIO_FAILPOINTS ({}); this build is for crash testing only",
            spec
        );
        myfsio_storage::failpoints::arm_from_spec(&spec);
    }

    let active_format = myfsio_server::format_marker::ActiveFormat {
        metadata_layout: myfsio_storage::fs_backend::MetadataLayout::from_env_str(
            &config.metadata_layout,
        ),
        multipart_layout: myfsio_storage::fs_backend::MultipartLayout::from_env_str(
            &config.multipart_object_layout,
        ),
        listing_index_enabled: config.listing_index_enabled,
    };
    if let Err(err) =
        myfsio_server::format_marker::enforce_format_marker(&config.storage_root, &active_format)
    {
        tracing::error!("{}", err);
        std::process::exit(1);
    }

    ensure_iam_bootstrap(&config);
    let (unclean_shutdown_marker, previous_shutdown_unclean) =
        match initialize_unclean_shutdown_marker(&config.storage_root) {
            Ok(marker) => marker,
            Err(err) => {
                tracing::error!("Failed to initialize unclean-shutdown marker: {}", err);
                std::process::exit(1);
            }
        };
    let bind_addr = config.bind_addr;
    let ui_bind_addr = config.ui_bind_addr;

    tracing::info!("MyFSIO Rust Engine starting — API on {}", bind_addr);
    if config.ui_enabled {
        tracing::info!("UI will bind on {}", ui_bind_addr);
    }
    tracing::info!("Storage root: {}", config.storage_root.display());
    tracing::info!("Region: {}", config.region);
    if myfsio_storage::fs_backend::MetadataLayout::from_env_str(&config.metadata_layout)
        == myfsio_storage::fs_backend::MetadataLayout::Sidecar
    {
        tracing::info!(
            "Metadata layout: sidecar (per-object). New and updated objects write \
             .__myfsio_meta__*.json sidecar files that older myfsio-server binaries cannot \
             read; do not downgrade after objects have been written. Set METADATA_LAYOUT=index \
             to keep writing the legacy aggregate _index.json layout."
        );
    } else {
        tracing::info!(
            "Metadata layout: index (legacy aggregate _index.json). Existing sidecar files \
             still take precedence when present."
        );
    }
    tracing::info!(
        "Encryption: {}, KMS: {}, GC: {}, Lifecycle: {}, Integrity: {}, Metrics History: {}, Operation Metrics: {}, UI: {}",
        config.encryption_enabled,
        config.kms_enabled,
        config.gc_enabled,
        config.lifecycle_enabled,
        config.integrity_enabled,
        config.metrics_history_enabled,
        config.metrics_enabled,
        config.ui_enabled
    );

    let recovery = {
        let recovery_backend = myfsio_server::state::build_storage_backend(&config);
        let recovery = match recovery_backend.recover_staged_commits_sync() {
            Ok(recovery) => {
                if !recovery.published.is_empty() || recovery.discarded > 0 || recovery.poisoned > 0
                {
                    tracing::warn!(
                        published = recovery.published.len(),
                        discarded = recovery.discarded,
                        poisoned = recovery.poisoned,
                        "Reconciled staged object commits before starting background workers"
                    );
                }
                recovery
            }
            Err(err) => {
                tracing::error!(
                    "Failed to reconcile staged object commits: {}. Refusing to serve: objects \
                     may expose data from an interrupted commit under stale metadata. Inspect \
                     or remove the offending file under .myfsio.sys/tmp and start the server \
                     again.",
                    err
                );
                std::process::exit(1);
            }
        };
        if previous_shutdown_unclean {
            match recovery_backend.invalidate_all_listing_indexes_sync() {
                Ok(count) => tracing::warn!(
                    "Previous shutdown was unclean; discarded listing indexes for {} buckets",
                    count
                ),
                Err(err) => {
                    tracing::error!(
                        "Failed to invalidate listing indexes after unclean shutdown: {}",
                        err
                    );
                    std::process::exit(1);
                }
            }
        }
        recovery
    };

    let state = if config.encryption_enabled || config.kms_enabled {
        match AppState::new_with_encryption(config.clone()).await {
            Ok(state) => state,
            Err(err) => {
                tracing::error!("{}", err);
                std::process::exit(1);
            }
        }
    } else {
        AppState::new(config.clone())
    };
    for commit in recovery.published {
        use myfsio_server::services::replication::ReplicationTriggerOutcome;
        let outcome = state
            .replication
            .clone()
            .trigger(
                commit.bucket.clone(),
                commit.key.clone(),
                "write".to_string(),
                None,
            )
            .await;
        match outcome {
            ReplicationTriggerOutcome::NotApplicable | ReplicationTriggerOutcome::Enqueued => {
                if let Err(err) = state
                    .storage
                    .finish_recovered_commit_sync(&commit.staged_path)
                {
                    tracing::warn!(
                        bucket = commit.bucket,
                        key = commit.key,
                        error = %err,
                        "could not remove a completed commit intent; the next startup will \
                         reprocess it harmlessly"
                    );
                }
            }
            ReplicationTriggerOutcome::Failed => {
                tracing::error!(
                    bucket = commit.bucket,
                    key = commit.key,
                    "the recovered commit could not be recorded in the replication ledger; \
                     its intent is retained so the next startup retries the enqueue"
                );
            }
        }
    }

    if !config.peer_require_https {
        if let Some(registry) = state.site_registry.as_ref() {
            let http_peers: Vec<String> = registry
                .list_peers()
                .into_iter()
                .filter(|p| p.endpoint.starts_with("http://"))
                .map(|p| p.site_id)
                .collect();
            if !http_peers.is_empty() {
                tracing::warn!(
                    "PEER_REQUIRE_HTTPS=false and the following peers use http:// endpoints: {}. \
                     Request bodies and admin payloads are visible to anyone on the network path. \
                     Set PEER_REQUIRE_HTTPS=true to reject http:// peer endpoints.",
                    http_peers.join(", ")
                );
            }
        }
    }

    #[cfg(not(unix))]
    tracing::warn!(
        "This platform does not support directory fsync or POSIX file modes. Rename-namespace \
         durability falls back to the filesystem's own journaling, and secret files such as \
         iam.json, .secret, .connections_key and the encryption keys inherit their directory's \
         ACL instead of being restricted to the owner. Restrict the ACL on the storage root \
         yourself, and prefer Linux for production deployments."
    );

    myfsio_server::services::background_io::configure(config.background_io_priority);
    tracing::info!(
        "Background I/O priority: {}",
        config.background_io_priority.as_str()
    );
    let mut bg_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    if let Some(ref gc) = state.gc {
        bg_handles.push(gc.clone().start_background());
        tracing::info!("GC background service started");
    }

    if let Some(ref integrity) = state.integrity {
        bg_handles.push(integrity.clone().start_background());
        tracing::info!("Integrity checker background service started");
    }

    if let Some(ref metrics) = state.metrics {
        bg_handles.push(metrics.clone().start_background());
        tracing::info!("Metrics collector background service started");
    }

    if let Some(ref system_metrics) = state.system_metrics {
        bg_handles.push(system_metrics.clone().start_background());
        tracing::info!("System metrics history collector started");
    }

    if config.lifecycle_enabled {
        let lifecycle = std::sync::Arc::new(
            myfsio_server::services::lifecycle::LifecycleService::new(
                state.storage.clone(),
                config.storage_root.clone(),
                myfsio_server::services::lifecycle::LifecycleConfig {
                    interval_seconds: 3600,
                    max_history_per_bucket: config.lifecycle_max_history_per_bucket,
                    ..Default::default()
                },
            )
            .with_replication(state.replication.clone()),
        );
        bg_handles.push(lifecycle.start_background());
        tracing::info!("Lifecycle manager background service started");
    }

    if let Some(ref site_sync) = state.site_sync {
        let worker = site_sync.clone();
        bg_handles.push(tokio::spawn(async move {
            worker.run().await;
        }));
        tracing::info!("Site sync worker started");
    }

    if config.ui_enabled {
        bg_handles.push(
            state
                .sessions
                .clone()
                .spawn_sweeper(std::time::Duration::from_secs(300)),
        );
        tracing::info!(
            "Session sweeper started (capacity={}, interval=300s)",
            state.sessions.capacity()
        );
    }

    let ui_enabled = config.ui_enabled;
    let api_app = myfsio_server::create_router(state.clone());
    let ui_app = if ui_enabled {
        Some(myfsio_server::create_ui_router(state.clone()))
    } else {
        None
    };

    let api_listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(listener) => listener,
        Err(err) => {
            if err.kind() == std::io::ErrorKind::AddrInUse {
                tracing::error!("API port already in use: {}", bind_addr);
            } else {
                tracing::error!("Failed to bind API {}: {}", bind_addr, err);
            }
            for handle in bg_handles {
                handle.abort();
            }
            std::process::exit(1);
        }
    };
    tracing::info!("API listening on {}", bind_addr);

    let ui_listener = if let Some(ref app) = ui_app {
        let _ = app;
        match tokio::net::TcpListener::bind(ui_bind_addr).await {
            Ok(listener) => {
                tracing::info!("UI listening on {}", ui_bind_addr);
                Some(listener)
            }
            Err(err) => {
                if err.kind() == std::io::ErrorKind::AddrInUse {
                    tracing::error!("UI port already in use: {}", ui_bind_addr);
                } else {
                    tracing::error!("Failed to bind UI {}: {}", ui_bind_addr, err);
                }
                for handle in bg_handles {
                    handle.abort();
                }
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let shutdown = shutdown_signal_shared();
    let api_shutdown = shutdown.clone();
    let api_listener = axum::serve::ListenerExt::tap_io(api_listener, |stream| {
        if let Err(err) = stream.set_nodelay(true) {
            tracing::trace!("failed to set TCP_NODELAY on api socket: {}", err);
        }
    });
    let mut api_task = tokio::spawn(async move {
        axum::serve(
            api_listener,
            api_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            api_shutdown.notified().await;
        })
        .await
    });

    let mut ui_task = if let (Some(listener), Some(app)) = (ui_listener, ui_app) {
        let ui_shutdown = shutdown.clone();
        let listener = axum::serve::ListenerExt::tap_io(listener, |stream| {
            if let Err(err) = stream.set_nodelay(true) {
                tracing::trace!("failed to set TCP_NODELAY on ui socket: {}", err);
            }
        });
        Some(tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                ui_shutdown.notified().await;
            })
            .await
        }))
    } else {
        None
    };

    let mut api_joined = false;
    let mut ui_joined = false;
    let mut server_died = false;
    tokio::select! {
        _ = wait_for_shutdown_signal() => {
            tracing::info!("Shutdown signal received");
        }
        result = &mut api_task => {
            api_joined = true;
            server_died = true;
            tracing::error!(
                "API server task ended before shutdown: {}",
                server_exit_reason(result)
            );
        }
        result = wait_for_optional_server(&mut ui_task) => {
            ui_joined = true;
            server_died = true;
            tracing::error!(
                "UI server task ended before shutdown: {}",
                server_exit_reason(result)
            );
        }
    }
    shutdown.notify_waiters();

    if !api_joined {
        if let Err(err) = api_task.await.unwrap_or(Ok(())) {
            tracing::error!("API server exited with error: {}", err);
        }
    }
    if !ui_joined {
        if let Some(task) = ui_task {
            if let Err(err) = task.await.unwrap_or(Ok(())) {
                tracing::error!("UI server exited with error: {}", err);
            }
        }
    }
    if let Some(metrics) = &state.metrics {
        metrics.flush();
    }

    if let Some(site_sync) = &state.site_sync {
        site_sync.shutdown();
    }
    for handle in &bg_handles {
        handle.abort();
    }
    for handle in bg_handles {
        let _ = handle.await;
    }
    state.storage.shutdown_listing_compactor();
    if let Err(err) = finish_clean_shutdown(&unclean_shutdown_marker) {
        tracing::error!("Failed to remove unclean-shutdown marker: {}", err);
    }
    if server_died {
        std::process::exit(1);
    }
}

type ServerJoinResult = Result<std::io::Result<()>, tokio::task::JoinError>;

async fn wait_for_optional_server(
    task: &mut Option<tokio::task::JoinHandle<std::io::Result<()>>>,
) -> ServerJoinResult {
    match task.as_mut() {
        Some(task) => task.await,
        None => std::future::pending().await,
    }
}

fn server_exit_reason(result: ServerJoinResult) -> String {
    match result {
        Ok(Ok(())) => "task returned without an error".to_string(),
        Ok(Err(err)) => format!("listener error: {}", err),
        Err(err) => format!("task failed to join: {}", err),
    }
}

fn print_config_summary(config: &ServerConfig) {
    println!("MyFSIO Rust Configuration");
    println!("Version: {}", env!("CARGO_PKG_VERSION"));
    println!("API bind: {}", config.bind_addr);
    println!("UI bind: {}", config.ui_bind_addr);
    println!("UI enabled: {}", config.ui_enabled);
    println!("Storage root: {}", config.storage_root.display());
    println!("IAM config: {}", config.iam_config_path.display());
    println!("Region: {}", config.region);
    println!("Encryption enabled: {}", config.encryption_enabled);
    println!(
        "Encryption chunk size: {} bytes",
        config.encryption_chunk_size_bytes
    );
    println!("KMS enabled: {}", config.kms_enabled);
    println!(
        "KMS data key bounds: {}-{} bytes",
        config.kms_generate_data_key_min_bytes, config.kms_generate_data_key_max_bytes
    );
    println!("GC enabled: {}", config.gc_enabled);
    println!(
        "GC interval: {} hours, dry run: {}",
        config.gc_interval_hours, config.gc_dry_run
    );
    println!("Integrity enabled: {}", config.integrity_enabled);
    println!("Read verify mode: {}", config.read_verify_mode.as_str());
    println!(
        "Background I/O priority: {}",
        config.background_io_priority.as_str()
    );
    println!("Upload preallocation: {}", config.upload_preallocate);
    println!("Read chunk size: {} bytes", config.read_chunk_size);
    println!("Lifecycle enabled: {}", config.lifecycle_enabled);
    println!(
        "Lifecycle history limit: {}",
        config.lifecycle_max_history_per_bucket
    );
    println!(
        "Website hosting enabled: {}",
        config.website_hosting_enabled
    );
    println!("Site sync enabled: {}", config.site_sync_enabled);
    println!("API base URL: {}", config.api_base_url);
    println!(
        "Object key max: {} bytes, tag limit: {}",
        config.object_key_max_length_bytes, config.object_tag_limit
    );
    println!(
        "Rate limits: default {} per {}s, admin {} per {}s",
        config.ratelimit_default.max_requests,
        config.ratelimit_default.window_seconds,
        config.ratelimit_admin.max_requests,
        config.ratelimit_admin.window_seconds
    );
    println!(
        "Metrics history enabled: {}",
        config.metrics_history_enabled
    );
    println!("Operation metrics enabled: {}", config.metrics_enabled);
}

fn unsupported_ratelimit_uri_message(config: &ServerConfig) -> Option<String> {
    if config
        .ratelimit_storage_uri
        .eq_ignore_ascii_case("memory://")
    {
        return None;
    }
    Some(format!(
        "RATE_LIMIT_STORAGE_URI={} is not supported yet; using in-memory rate limits.",
        config.ratelimit_storage_uri
    ))
}

fn warn_unsupported_ratelimit_uri(config: &ServerConfig) {
    if let Some(message) = unsupported_ratelimit_uri_message(config) {
        tracing::warn!("{}", message);
    }
}

fn validate_config(config: &ServerConfig) -> Vec<String> {
    let mut issues = Vec::new();

    if config.ui_enabled && config.bind_addr == config.ui_bind_addr {
        issues.push(
            "CRITICAL: API and UI bind addresses cannot be identical when UI is enabled."
                .to_string(),
        );
    }
    if config.presigned_url_min_expiry > config.presigned_url_max_expiry {
        issues.push("CRITICAL: PRESIGNED_URL_MIN_EXPIRY_SECONDS cannot exceed PRESIGNED_URL_MAX_EXPIRY_SECONDS.".to_string());
    }
    if config.encryption_chunk_size_bytes == 0 {
        issues.push("CRITICAL: ENCRYPTION_CHUNK_SIZE_BYTES must be greater than zero.".to_string());
    }
    if config.kms_generate_data_key_min_bytes == 0 {
        issues.push(
            "CRITICAL: KMS_GENERATE_DATA_KEY_MIN_BYTES must be greater than zero.".to_string(),
        );
    }
    if config.kms_generate_data_key_min_bytes > config.kms_generate_data_key_max_bytes {
        issues.push("CRITICAL: KMS_GENERATE_DATA_KEY_MIN_BYTES cannot exceed KMS_GENERATE_DATA_KEY_MAX_BYTES.".to_string());
    }
    if config.gc_interval_hours <= 0.0 {
        issues.push("CRITICAL: GC_INTERVAL_HOURS must be greater than zero.".to_string());
    }
    if config.bucket_config_cache_ttl_seconds < 0.0 {
        issues.push("CRITICAL: BUCKET_CONFIG_CACHE_TTL_SECONDS cannot be negative.".to_string());
    }
    if let Some(message) = unsupported_ratelimit_uri_message(config) {
        issues.push(format!("WARNING: {}", message));
    }
    if let Err(err) = std::fs::create_dir_all(&config.storage_root) {
        issues.push(format!(
            "CRITICAL: Cannot create storage root {}: {}",
            config.storage_root.display(),
            err
        ));
    }
    if let Some(parent) = config.iam_config_path.parent() {
        if let Err(err) = std::fs::create_dir_all(parent) {
            issues.push(format!(
                "CRITICAL: Cannot create IAM config directory {}: {}",
                parent.display(),
                err
            ));
        }
    }
    if config.encryption_enabled && config.secret_key.is_none() {
        issues.push(
            "WARNING: ENCRYPTION_ENABLED=true but SECRET_KEY is not configured; secure-at-rest config encryption is unavailable.".to_string(),
        );
    }
    if config.site_sync_enabled && !config.website_hosting_enabled {
        issues.push(
            "INFO: SITE_SYNC_ENABLED=true without WEBSITE_HOSTING_ENABLED; this is valid but unrelated.".to_string(),
        );
    }

    issues
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_from_env("RUST_LOG")
        .or_else(|_| {
            EnvFilter::try_new(std::env::var("LOG_LEVEL").unwrap_or_else(|_| "INFO".to_string()))
        })
        .unwrap_or_else(|_| EnvFilter::new("INFO"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn shutdown_signal_shared() -> std::sync::Arc<tokio::sync::Notify> {
    std::sync::Arc::new(tokio::sync::Notify::new())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("Failed to listen for SIGTERM");
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result.expect("Failed to listen for Ctrl+C");
            }
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to listen for Ctrl+C");
    }
}

fn initialize_unclean_shutdown_marker(
    storage_root: &std::path::Path,
) -> std::io::Result<(std::path::PathBuf, bool)> {
    let parent = storage_root.join(".myfsio.sys").join("config");
    std::fs::create_dir_all(&parent)?;
    let marker = parent.join("unclean-shutdown");
    let existed = marker.exists();
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&marker)?;
    file.sync_all()?;
    sync_directory(&parent)?;
    Ok((marker, existed))
}

fn finish_clean_shutdown(marker: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_file(marker) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    sync_directory(marker.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "unclean-shutdown marker has no parent",
        )
    })?)
}

fn sync_directory(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn load_env_files() {
    let inherited: std::collections::HashMap<std::ffi::OsString, std::ffi::OsString> =
        std::env::vars_os().collect();
    let cwd = std::env::current_dir().ok();
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    candidates.push(std::path::PathBuf::from("/opt/myfsio/myfsio.env"));
    if let Some(ref dir) = cwd {
        for ancestor in dir
            .ancestors()
            .skip(1)
            .take(4)
            .collect::<Vec<_>>()
            .iter()
            .rev()
        {
            candidates.push(ancestor.join(".env"));
            candidates.push(ancestor.join("myfsio.env"));
        }
        candidates.push(dir.join(".env"));
        candidates.push(dir.join("myfsio.env"));
    }

    let mut seen = std::collections::HashSet::new();
    for path in candidates {
        if !seen.insert(path.clone()) {
            continue;
        }
        if path.is_file() {
            match dotenvy::from_path_override(&path) {
                Ok(()) => eprintln!("Loaded env file: {}", path.display()),
                Err(e) => eprintln!("Failed to load env file {}: {}", path.display(), e),
            }
        }
    }

    let mut overridden: Vec<String> = Vec::new();
    for (key, value) in inherited {
        if std::env::var_os(&key).as_ref() != Some(&value) {
            overridden.push(key.to_string_lossy().into_owned());
            std::env::set_var(&key, &value);
        }
    }
    if !overridden.is_empty() {
        overridden.sort();
        eprintln!(
            "Ignored env-file values for variables already set in the process environment: {}",
            overridden.join(", ")
        );
    }
}

fn ensure_iam_bootstrap(config: &ServerConfig) {
    let iam_path = &config.iam_config_path;
    if iam_path.exists() {
        return;
    }

    let (access_key, secret_key, secret_from_env) = admin_credentials();

    if let Some(parent) = iam_path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            tracing::error!(
                "Failed to create IAM config dir {}: {}",
                parent.display(),
                e
            );
            return;
        }
    }

    let iam =
        myfsio_auth::iam::IamService::new_with_secret(iam_path.clone(), config.secret_key.clone());
    if let Err(e) = iam.bootstrap_admin(&access_key, &secret_key) {
        tracing::error!(
            "Failed to write IAM bootstrap config {}: {}",
            iam_path.display(),
            e
        );
        return;
    }

    print_admin_credentials(iam_path, &access_key, &secret_key, secret_from_env);
    tracing::info!(
        "Admin credentials initialized; access key written to {}",
        iam_path.display()
    );
}

fn admin_credentials() -> (String, String, bool) {
    let access_key = std::env::var("ADMIN_ACCESS_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("AK{}", uuid::Uuid::new_v4().simple()));
    let env_secret_key = std::env::var("ADMIN_SECRET_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let secret_from_env = env_secret_key.is_some();
    let secret_key =
        env_secret_key.unwrap_or_else(|| format!("SK{}", uuid::Uuid::new_v4().simple()));
    (access_key, secret_key, secret_from_env)
}

fn print_admin_credentials(
    iam_path: &std::path::Path,
    access_key: &str,
    secret_key: &str,
    secret_from_env: bool,
) {
    println!("============================================================");
    println!("MYFSIO - ADMIN CREDENTIALS INITIALIZED");
    println!("============================================================");
    println!("Access Key: {}", access_key);
    if secret_from_env {
        println!("Secret Key: (from ADMIN_SECRET_KEY)");
    } else {
        println!("Secret Key: {}", secret_key);
    }
    println!("Saved to: {}", iam_path.display());
    println!("============================================================");
}

fn migrate_peer_credentials(config: &ServerConfig) {
    use myfsio_auth::iam::{IamService, PeerMigrationOutcome};
    use myfsio_server::services::site_registry::SiteRegistry;

    let registry = SiteRegistry::new(&config.storage_root);
    let peers = registry.list_peers();
    let candidates: Vec<(String, String)> = peers
        .iter()
        .filter_map(|p| {
            p.peer_inbound_access_key
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|ak| (ak.to_string(), p.site_id.clone()))
        })
        .collect();

    if candidates.is_empty() {
        println!("No peer_inbound_access_key entries found in site registry; nothing to migrate.");
        return;
    }

    let iam =
        IamService::new_with_secret(config.iam_config_path.clone(), config.secret_key.clone());

    let mut migrated: Vec<String> = Vec::new();
    let mut already: Vec<String> = Vec::new();
    let mut errors: Vec<(String, String)> = Vec::new();
    for (access_key, site_id) in &candidates {
        match iam.mark_access_key_as_peer(access_key, site_id) {
            Ok(PeerMigrationOutcome::Migrated) => {
                migrated.push(format!("{} (site_id={})", access_key, site_id))
            }
            Ok(PeerMigrationOutcome::AlreadyPeer) => {
                already.push(format!("{} (site_id={})", access_key, site_id))
            }
            Err(e) => errors.push((access_key.clone(), e)),
        }
    }

    println!("============================================================");
    println!("PEER CREDENTIAL MIGRATION");
    println!("============================================================");
    if !migrated.is_empty() {
        println!("Migrated {} credential(s):", migrated.len());
        for m in &migrated {
            println!("  - {}", m);
        }
    }
    if !already.is_empty() {
        println!(
            "Skipped {} credential(s) already migrated for the same site:",
            already.len()
        );
        for s in &already {
            println!("  - {}", s);
        }
    }
    if !errors.is_empty() {
        println!(
            "Failed to migrate {} credential(s) (no changes written for these):",
            errors.len()
        );
        for (ak, err) in &errors {
            println!("  - {}: {}", ak, err);
        }
    }
    println!();
    if !migrated.is_empty() {
        println!(
            "WARNING: Migrated credentials are now restricted to /myfsio/admin/cluster/overview \
             and have had their IAM policies cleared. If you used the same access key for \
             site_sync, issue a new IAM user for that and update connections.json on the \
             remote side."
        );
    }
    println!("============================================================");
    if !errors.is_empty() {
        std::process::exit(1);
    }
}

fn migrate_metadata_to_sidecars(config: &ServerConfig) {
    use myfsio_storage::fs_backend::{FsStorageBackend, FsStorageBackendConfig, MetadataLayout};

    println!("============================================================");
    println!("METADATA MIGRATION: _index.json -> per-object sidecars");
    println!("============================================================");
    println!("Storage root: {}", config.storage_root.display());
    println!("NOTE: run this with the server stopped; the migration does not");
    println!("coordinate with a running myfsio-server process.");
    println!();

    let backend = FsStorageBackend::new_with_config(
        config.storage_root.clone(),
        FsStorageBackendConfig {
            metadata_layout: MetadataLayout::Sidecar,
            ..FsStorageBackendConfig::default()
        },
    );

    let preflight = backend.preflight_meta_migration();
    println!(
        "Preflight: {} index files, {} entries",
        preflight.index_files, preflight.entries
    );
    if !preflight.corrupt.is_empty() || !preflight.collisions.is_empty() {
        println!();
        println!("Preflight found problems; NOTHING has been modified.");
        for issue in preflight.corrupt.iter().chain(preflight.collisions.iter()) {
            println!("  - {}", issue);
        }
        println!();
        println!("Repair or remove the files above, then re-run --migrate-meta.");
        std::process::exit(1);
    }
    if preflight.index_files == 0 {
        println!("Nothing to migrate.");
        return;
    }
    println!();

    let report = backend.migrate_meta_indexes_to_sidecars();

    println!("Index files migrated : {}", report.index_files_migrated);
    println!("Index files failed   : {}", report.index_files_failed);
    println!("Entries written      : {}", report.entries_written);
    println!(
        "Entries skipped      : {} (sidecar already present)",
        report.entries_skipped
    );
    if !report.failures.is_empty() {
        println!();
        println!("Failures ({}):", report.failures.len());
        for failure in &report.failures {
            println!("  - {}", failure);
        }
    }
    println!();
    println!("============================================================");
    println!("WARNING");
    println!("============================================================");
    println!("- Object metadata now lives in per-object sidecar files");
    println!("  (.__myfsio_meta__*.json) under .myfsio.sys/buckets/<bucket>/meta/.");
    println!("- Older myfsio-server binaries CANNOT read sidecar metadata.");
    println!("  Do not downgrade this deployment after migrating.");
    println!("- Cleanly migrated _index.json files were renamed to");
    println!("  _index.json.migrated as a rollback backup: to roll back,");
    println!("  delete the new .__myfsio_meta__*.json sidecars and rename the");
    println!("  backups to _index.json. Delete the backups once you are");
    println!("  satisfied with the migration. Corrupt or partially migrated");
    println!("  indexes were left in place (see failures above) and keep");
    println!("  serving reads until fixed.");
    println!("- Re-running this command is safe; already-migrated entries are");
    println!("  skipped.");
    println!("============================================================");
    if !report.failures.is_empty() {
        std::process::exit(1);
    }
}

fn rebuild_listing_indexes(config: &ServerConfig) {
    use myfsio_storage::fs_backend::{FsStorageBackend, FsStorageBackendConfig};

    println!("============================================================");
    println!("LISTING INDEX REBUILD");
    println!("============================================================");
    println!("Storage root: {}", config.storage_root.display());
    println!("NOTE: run this with the server stopped; the rebuild does not");
    println!("coordinate with a running myfsio-server process.");
    println!();

    let backend = FsStorageBackend::new_with_config(
        config.storage_root.clone(),
        FsStorageBackendConfig::default(),
    );

    let mut buckets: Vec<String> = Vec::new();
    match std::fs::read_dir(&config.storage_root) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == ".myfsio.sys" {
                    continue;
                }
                if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    continue;
                }
                if let Some(reason) = myfsio_storage::validation::bucket_name_rejection(&name) {
                    if !myfsio_storage::validation::is_reserved_bucket_name(&name) {
                        println!("  {name}: skipped, not a valid bucket name ({reason})");
                    }
                    continue;
                }
                buckets.push(name);
            }
        }
        Err(err) => {
            eprintln!(
                "Failed to read storage root {}: {}",
                config.storage_root.display(),
                err
            );
            std::process::exit(1);
        }
    }
    buckets.sort();

    let mut failures = 0usize;
    for bucket in &buckets {
        match backend.rebuild_listing_index_sync(bucket) {
            Ok(count) => println!("  {bucket}: {count} entries"),
            Err(err) => {
                failures += 1;
                eprintln!("  {bucket}: FAILED ({err})");
            }
        }
    }
    println!();
    println!(
        "Rebuilt {} of {} bucket listing indexes.",
        buckets.len() - failures,
        buckets.len()
    );
    if failures > 0 {
        std::process::exit(1);
    }
}

fn reset_admin_credentials(config: &ServerConfig) {
    if let Some(parent) = config.iam_config_path.parent() {
        if let Err(err) = std::fs::create_dir_all(parent) {
            eprintln!(
                "Failed to create IAM config directory {}: {}",
                parent.display(),
                err
            );
            std::process::exit(1);
        }
    }

    let (access_key, secret_key, secret_from_env) = admin_credentials();
    let iam = myfsio_auth::iam::IamService::new_with_secret(
        config.iam_config_path.clone(),
        config.secret_key.clone(),
    );
    let backup = match iam.reset_admin(&access_key, &secret_key) {
        Ok(backup) => backup,
        Err(err) => {
            eprintln!("Failed to reset admin credentials: {}", err);
            std::process::exit(1);
        }
    };
    if let Some(backup) = backup {
        println!("Backed up existing IAM config to {}", backup.display());
        prune_iam_backups(&config.iam_config_path, 5);
    }

    print_admin_credentials(
        &config.iam_config_path,
        &access_key,
        &secret_key,
        secret_from_env,
    );
    println!("Admin credentials reset.");
}

fn prune_iam_backups(iam_path: &std::path::Path, keep: usize) {
    let parent = match iam_path.parent() {
        Some(p) => p,
        None => return,
    };
    let stem = match iam_path.file_stem().and_then(|s| s.to_str()) {
        Some(s) => s,
        None => return,
    };
    let prefix = format!("{}.bak-", stem);

    let entries = match std::fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    let mut backups: Vec<(i64, std::path::PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let path = e.path();
            let name = path.file_name()?.to_str()?;
            let rest = name.strip_prefix(&prefix)?;
            let ts: i64 = rest.parse().ok()?;
            Some((ts, path))
        })
        .collect();
    backups.sort_by_key(|a| std::cmp::Reverse(a.0));

    for (_, path) in backups.into_iter().skip(keep) {
        if let Err(err) = std::fs::remove_file(&path) {
            eprintln!(
                "Failed to remove old IAM backup {}: {}",
                path.display(),
                err
            );
        } else {
            println!("Pruned old IAM backup {}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use myfsio_storage::fs_backend::{FsStorageBackend, FsStorageBackendConfig};
    use myfsio_storage::traits::{AsyncReadStream, StorageEngine};

    #[tokio::test]
    async fn marker_boot_discards_stale_valid_listing_index_and_rebuilds_lazily() {
        let dir = tempfile::tempdir().unwrap();
        let listing_dir = dir
            .path()
            .join(".myfsio.sys")
            .join("buckets")
            .join("stale-list")
            .join("listing");
        let snapshot_path = listing_dir.join("snapshot.json");
        let journal_path = listing_dir.join("journal.1.jsonl");

        let backend = FsStorageBackend::new_with_config(
            dir.path().to_path_buf(),
            FsStorageBackendConfig::default(),
        );
        backend.create_bucket("stale-list").await.unwrap();
        backend
            .set_versioning_status(
                "stale-list",
                myfsio_common::types::VersioningStatus::Enabled,
            )
            .await
            .unwrap();
        let stream: AsyncReadStream = Box::pin(std::io::Cursor::new(b"stale".to_vec()));
        backend
            .put_object("stale-list", "stale.txt", stream, None)
            .await
            .unwrap();
        backend
            .list_objects("stale-list", &Default::default())
            .await
            .unwrap();
        let stale_snapshot = std::fs::read(&snapshot_path).unwrap();
        backend
            .delete_object("stale-list", "stale.txt")
            .await
            .unwrap();
        drop(backend);
        std::fs::write(&snapshot_path, stale_snapshot).unwrap();
        std::fs::write(&journal_path, b"").unwrap();

        let (marker, existed) = initialize_unclean_shutdown_marker(dir.path()).unwrap();
        assert!(!existed);
        let (_, existed) = initialize_unclean_shutdown_marker(dir.path()).unwrap();
        assert!(existed);

        let backend = FsStorageBackend::new_with_config(
            dir.path().to_path_buf(),
            FsStorageBackendConfig::default(),
        );
        assert_eq!(backend.invalidate_all_listing_indexes_sync().unwrap(), 1);
        assert!(!listing_dir.exists());
        let result = backend
            .list_objects("stale-list", &Default::default())
            .await
            .unwrap();
        assert!(result.objects.is_empty());
        assert!(snapshot_path.is_file());
        let stats = backend.bucket_stats("stale-list").await.unwrap();
        assert_eq!(stats.objects, 0);
        assert_eq!(stats.bytes, 0);
        assert_eq!(stats.version_count, 1);
        assert_eq!(stats.version_bytes, 5);
        finish_clean_shutdown(&marker).unwrap();
    }

    #[test]
    fn clean_shutdown_removes_marker() {
        let dir = tempfile::tempdir().unwrap();
        let (marker, existed) = initialize_unclean_shutdown_marker(dir.path()).unwrap();
        assert!(!existed);
        assert!(marker.is_file());
        finish_clean_shutdown(&marker).unwrap();
        assert!(!marker.exists());
    }
}
