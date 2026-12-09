use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use http_body_util::BodyExt;
use myfsio_common::types::{Principal, PrincipalKind};
use parking_lot::Mutex as ParkingMutex;
use sha2::{Digest, Sha256};

use crate::handlers::RelayContext;
use crate::services::audit_log::{
    AuditEntry, AuditTarget, ATTRIBUTION_CLAIMED_BY_ORIGIN, ATTRIBUTION_REJECTED,
    ATTRIBUTION_VERIFIED,
};
use crate::services::cluster_attest::{verify_admin_attest, verify_cluster_attest};
use crate::state::{AppState, RelayIdempotencyEntry};

struct InflightHandle {
    inflight_map: Arc<ParkingMutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    key: String,
    lock: Arc<tokio::sync::Mutex<()>>,
}

impl Drop for InflightHandle {
    fn drop(&mut self) {
        let mut guard = self.inflight_map.lock();
        if let Some(existing) = guard.get(&self.key) {
            if Arc::ptr_eq(existing, &self.lock) && Arc::strong_count(&self.lock) <= 2 {
                guard.remove(&self.key);
            }
        }
    }
}

const MAX_RELAY_BODY_BYTES: usize = 8 * 1024 * 1024;

fn json_error(code: &str, message: &str, status: StatusCode) -> Response {
    let body = serde_json::json!({"error": {"code": code, "message": message}}).to_string();
    (status, [("content-type", "application/json")], body).into_response()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

pub async fn relay_inbound_layer(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().to_string();
    let peer_ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip().to_string());

    let amz_date = header_str(req.headers(), "x-amz-date").to_string();
    let origin_site = header_str(req.headers(), "x-myfsio-origin-site").to_string();
    let admin_user = header_str(req.headers(), "x-myfsio-admin-user").to_string();
    let admin_attest = header_str(req.headers(), "x-myfsio-admin-attest").to_string();
    let cluster_attest = header_str(req.headers(), "x-myfsio-cluster-attest").to_string();
    let idempotency_key = header_str(req.headers(), "x-myfsio-idempotency-key").to_string();
    let correlation_id = {
        let v = header_str(req.headers(), "x-myfsio-correlation-id").to_string();
        if v.is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            v
        }
    };

    let record_relay_failure = |code: &str,
                                message: &str,
                                status: StatusCode,
                                origin_site_id: Option<String>,
                                admin_user_id: Option<String>| {
        let status_code = status.as_u16();
        let code = code.to_string();
        let message = message.to_string();
        let audit_log = state.audit_log.clone();
        let entry = AuditEntry {
            ts: chrono::Utc::now().to_rfc3339(),
            correlation_id: correlation_id.clone(),
            origin_site_id,
            admin_user_id,
            action: format!("relay-rejected:{} {} {}", code, method, path),
            method: method.clone(),
            path: path.clone(),
            target: AuditTarget::Local,
            result: "error".to_string(),
            status_code,
            peer_ip: peer_ip.clone(),
            idempotency_key: if idempotency_key.is_empty() {
                None
            } else {
                Some(idempotency_key.clone())
            },
            error: Some(message.clone()),
            attribution: Some(ATTRIBUTION_REJECTED.to_string()),
        };
        async move {
            audit_log.record_async(entry).await;
            json_error(&code, &message, status)
        }
    };

    let peer_principal = match req.extensions().get::<Principal>() {
        Some(p) if p.is_peer() => p.clone(),
        _ => {
            return record_relay_failure(
                "AccessDenied",
                "Peer principal required for /myfsio/admin/peer/*",
                StatusCode::FORBIDDEN,
                if origin_site.is_empty() {
                    None
                } else {
                    Some(origin_site.clone())
                },
                if admin_user.is_empty() {
                    None
                } else {
                    Some(admin_user.clone())
                },
            )
            .await;
        }
    };
    let peer_site_id = peer_principal.peer_site_id().unwrap_or("").to_string();

    let psk = match state.config.cluster_psk.as_deref() {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => {
            return record_relay_failure(
                "ServiceUnavailable",
                "Cluster federation is disabled (MYFSIO_CLUSTER_PSK not set)",
                StatusCode::SERVICE_UNAVAILABLE,
                if origin_site.is_empty() {
                    None
                } else {
                    Some(origin_site.clone())
                },
                if admin_user.is_empty() {
                    None
                } else {
                    Some(admin_user.clone())
                },
            )
            .await;
        }
    };

    if origin_site.is_empty()
        || admin_user.is_empty()
        || admin_attest.is_empty()
        || cluster_attest.is_empty()
        || idempotency_key.is_empty()
        || amz_date.is_empty()
    {
        return record_relay_failure(
            "InvalidArgument",
            "Missing relay attestation headers",
            StatusCode::BAD_REQUEST,
            if origin_site.is_empty() {
                None
            } else {
                Some(origin_site.clone())
            },
            if admin_user.is_empty() {
                None
            } else {
                Some(admin_user.clone())
            },
        )
        .await;
    }

    if origin_site != peer_site_id {
        return record_relay_failure(
            "AccessDenied",
            "x-myfsio-origin-site does not match peer principal site_id",
            StatusCode::FORBIDDEN,
            Some(origin_site.clone()),
            Some(admin_user.clone()),
        )
        .await;
    }

    if !verify_cluster_attest(
        &psk,
        &amz_date,
        &origin_site,
        &idempotency_key,
        &cluster_attest,
    ) {
        return record_relay_failure(
            "AccessDenied",
            "Invalid cluster attestation",
            StatusCode::FORBIDDEN,
            Some(origin_site.clone()),
            Some(admin_user.clone()),
        )
        .await;
    }

    let path_with_query = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());

    let (parts_for_replay, request_body) = req.into_parts();
    let body_bytes = match http_body_util::Limited::new(request_body, MAX_RELAY_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c.to_bytes(),
        Err(e) => {
            return record_relay_failure(
                "InvalidRequest",
                &format!(
                    "Body read failed or exceeds {} bytes: {}",
                    MAX_RELAY_BODY_BYTES, e
                ),
                StatusCode::PAYLOAD_TOO_LARGE,
                Some(origin_site.clone()),
                Some(admin_user.clone()),
            )
            .await;
        }
    };
    let body_sha256_hex = {
        let mut hasher = Sha256::new();
        hasher.update(&body_bytes);
        hex::encode(hasher.finalize())
    };
    let canonical_path_for_attest = parts_for_replay.uri.path().to_string();

    if !verify_admin_attest(
        &psk,
        &amz_date,
        &admin_user,
        parts_for_replay.method.as_str(),
        &canonical_path_for_attest,
        &body_sha256_hex,
        &idempotency_key,
        &admin_attest,
    ) {
        return record_relay_failure(
            "AccessDenied",
            "Invalid admin attestation",
            StatusCode::FORBIDDEN,
            Some(origin_site.clone()),
            Some(admin_user.clone()),
        )
        .await;
    }

    let request_fingerprint = {
        let mut hasher = Sha256::new();
        hasher.update(parts_for_replay.method.as_str().as_bytes());
        hasher.update(b"\n");
        hasher.update(path_with_query.as_bytes());
        hasher.update(b"\n");
        hasher.update(&body_bytes);
        hex::encode(hasher.finalize())
    };
    let mut req = Request::from_parts(parts_for_replay, Body::from(body_bytes.clone()));

    let idemp_cache_key = format!("{}:{}", origin_site, idempotency_key);
    let ttl = Duration::from_secs(state.config.relay_idempotency_ttl_secs);

    let inflight_arc = {
        let mut guard = state.relay_idempotency_inflight.lock();
        guard
            .entry(idemp_cache_key.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let inflight_handle = InflightHandle {
        inflight_map: state.relay_idempotency_inflight.clone(),
        key: idemp_cache_key.clone(),
        lock: inflight_arc,
    };
    let _inflight_guard = inflight_handle.lock.lock().await;

    let cached_replay = {
        let mut cache = state.relay_idempotency_cache.lock();
        match cache.get(&idemp_cache_key) {
            Some(entry) if entry.stored_at.elapsed() < ttl => {
                if entry.request_fingerprint != request_fingerprint {
                    Some(Err(()))
                } else {
                    let status = StatusCode::from_u16(entry.status)
                        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                    Some(Ok((status, entry.body.clone())))
                }
            }
            _ => None,
        }
    };

    match cached_replay {
        Some(Err(())) => {
            return record_relay_failure(
                "InvalidArgument",
                "x-myfsio-idempotency-key was previously used with a different method/path/body within the TTL window. Use a fresh idempotency key for distinct operations.",
                StatusCode::CONFLICT,
                Some(origin_site.clone()),
                Some(admin_user.clone()),
            ).await;
        }
        Some(Ok((status, body_bytes))) => {
            return (
                status,
                [
                    ("content-type", "application/json"),
                    ("x-myfsio-idempotent-replay", "true"),
                ],
                body_bytes,
            )
                .into_response();
        }
        None => {}
    }

    let synthetic_admin = Principal {
        access_key: peer_principal.access_key.clone(),
        user_id: admin_user.clone(),
        display_name: format!("relay:{}", admin_user),
        is_admin: true,
        kind: PrincipalKind::User,
    };
    req.extensions_mut().insert(synthetic_admin);
    req.extensions_mut().insert(RelayContext {
        origin_site_id: origin_site.clone(),
        admin_user_id: admin_user.clone(),
        idempotency_key: idempotency_key.clone(),
        correlation_id: correlation_id.clone(),
    });

    let response = next.run(req).await;

    let (parts, body) = response.into_parts();
    let collected = match http_body_util::Limited::new(body, MAX_RELAY_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c.to_bytes(),
        Err(e) => {
            tracing::error!("relay response read failed or too large: {}", e);
            return record_relay_failure(
                "InternalError",
                "Relay response read failed or exceeds size limit",
                StatusCode::INTERNAL_SERVER_ERROR,
                Some(origin_site.clone()),
                Some(admin_user.clone()),
            )
            .await;
        }
    };
    let status_code = parts.status.as_u16();
    let body_vec = collected.to_vec();

    {
        let mut cache = state.relay_idempotency_cache.lock();
        cache.put(
            idemp_cache_key.clone(),
            RelayIdempotencyEntry {
                stored_at: Instant::now(),
                status: status_code,
                body: body_vec.clone(),
                request_fingerprint: request_fingerprint.clone(),
            },
        );
    }

    let result = if (200..400).contains(&status_code) {
        "ok"
    } else {
        "error"
    };
    state
        .audit_log
        .record_async(AuditEntry {
            ts: chrono::Utc::now().to_rfc3339(),
            correlation_id,
            origin_site_id: Some(origin_site),
            admin_user_id: Some(admin_user),
            action: format!("{} {}", method, path),
            method,
            path,
            target: AuditTarget::Local,
            result: result.to_string(),
            status_code,
            peer_ip,
            idempotency_key: Some(idempotency_key),
            error: if result == "error" {
                Some(String::from_utf8_lossy(&body_vec).to_string())
            } else {
                None
            },
            attribution: Some(ATTRIBUTION_CLAIMED_BY_ORIGIN.to_string()),
        })
        .await;

    Response::from_parts(parts, Body::from(body_vec))
}

pub async fn relay_outbound(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((site_id, sub_path)): Path<(String, String)>,
    req: Request,
) -> Response {
    if !principal.is_admin {
        return json_error(
            "AccessDenied",
            "Admin access required to dispatch relay",
            StatusCode::FORBIDDEN,
        );
    }
    if principal.is_peer() {
        return json_error(
            "AccessDenied",
            "Peer principals cannot dispatch relays",
            StatusCode::FORBIDDEN,
        );
    }

    let psk = match state.config.cluster_psk.as_deref() {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => {
            return json_error(
                "ServiceUnavailable",
                "Cluster federation is disabled (MYFSIO_CLUSTER_PSK not set)",
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
    };

    let registry = match state.site_registry.as_ref() {
        Some(r) => r.clone(),
        None => {
            return json_error(
                "NotFound",
                "Site registry not configured",
                StatusCode::NOT_FOUND,
            );
        }
    };

    let _peer = match registry.get_peer(&site_id) {
        Some(p) => p,
        None => {
            return json_error(
                "NotFound",
                &format!("Peer '{}' not registered", site_id),
                StatusCode::NOT_FOUND,
            );
        }
    };

    let connection_id = match _peer.connection_id.as_deref() {
        Some(c) if !c.is_empty() => c.to_string(),
        _ => {
            return json_error(
                "InvalidArgument",
                &format!("Peer '{}' has no connection_id; cannot relay", site_id),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let connection = match state.connections.get(&connection_id) {
        Some(c) => c,
        None => {
            return json_error(
                "NotFound",
                &format!("Connection '{}' not found", connection_id),
                StatusCode::NOT_FOUND,
            );
        }
    };

    let local_site_id = registry
        .get_local_site()
        .map(|s| s.site_id)
        .unwrap_or_default();
    if local_site_id.is_empty() {
        return json_error(
            "ServiceUnavailable",
            "Local site identity not configured (set SITE_ID)",
            StatusCode::SERVICE_UNAVAILABLE,
        );
    }

    if !crate::services::peer_admin::is_safe_relay_sub_path(&sub_path) {
        return json_error(
            "InvalidArgument",
            "Relay path must not contain empty, '.', '..' or encoded separator segments",
            StatusCode::BAD_REQUEST,
        );
    }

    let method = req.method().clone();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{}", q))
        .unwrap_or_default();
    let target_path = format!("/myfsio/admin/peer/{}{}", sub_path, query);

    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let supplied_idempotency = req
        .headers()
        .get("x-myfsio-idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let supplied_correlation = req
        .headers()
        .get("x-myfsio-correlation-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let idempotency_key = supplied_idempotency
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let correlation_id = supplied_correlation
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let body_bytes = match http_body_util::Limited::new(req.into_body(), MAX_RELAY_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c.to_bytes().to_vec(),
        Err(e) => {
            return json_error(
                "InvalidRequest",
                &format!(
                    "Body read failed or exceeds {} bytes: {}",
                    MAX_RELAY_BODY_BYTES, e
                ),
                StatusCode::PAYLOAD_TOO_LARGE,
            );
        }
    };

    let method_str = method.as_str().to_string();
    let result = state
        .peer_admin
        .relay_request(
            &connection.endpoint_url,
            method.as_str(),
            &target_path,
            &connection,
            body_bytes,
            content_type.as_deref(),
            &psk,
            &local_site_id,
            &principal.user_id,
            &idempotency_key,
            &correlation_id,
        )
        .await;

    match result {
        Ok(resp) => {
            let status_u16 = resp.status;
            let status =
                StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let body = resp.body;

            let outcome = if (200..400).contains(&status_u16) {
                "ok"
            } else {
                "error"
            };
            state
                .audit_log
                .record_async(AuditEntry {
                    ts: chrono::Utc::now().to_rfc3339(),
                    correlation_id: correlation_id.clone(),
                    origin_site_id: Some(local_site_id),
                    admin_user_id: Some(principal.user_id.clone()),
                    action: format!("relay {} {}", method_str, target_path),
                    method: method_str,
                    path: format!("/myfsio/admin/relay/{}/{}", site_id, sub_path),
                    target: AuditTarget::Outbound,
                    result: outcome.to_string(),
                    status_code: status_u16,
                    peer_ip: None,
                    idempotency_key: Some(idempotency_key.clone()),
                    error: if outcome == "error" {
                        Some(String::from_utf8_lossy(&body).to_string())
                    } else {
                        None
                    },
                    attribution: Some(ATTRIBUTION_VERIFIED.to_string()),
                })
                .await;

            let mut response = Response::new(Body::from(body));
            *response.status_mut() = status;
            if let Some(ct) = resp.content_type {
                if let Ok(value) = ct.parse() {
                    response.headers_mut().insert("content-type", value);
                }
            }
            for (name, value) in resp.peer_headers {
                if name == "x-myfsio-correlation-id" || name == "x-myfsio-idempotency-key" {
                    continue;
                }
                if let (Ok(header_name), Ok(header_value)) = (
                    axum::http::HeaderName::try_from(&name),
                    axum::http::HeaderValue::try_from(&value),
                ) {
                    response.headers_mut().insert(header_name, header_value);
                }
            }
            response
                .headers_mut()
                .insert("x-myfsio-correlation-id", correlation_id.parse().unwrap());
            response
                .headers_mut()
                .insert("x-myfsio-idempotency-key", idempotency_key.parse().unwrap());
            response
        }
        Err(e) => {
            state
                .audit_log
                .record_async(AuditEntry {
                    ts: chrono::Utc::now().to_rfc3339(),
                    correlation_id: correlation_id.clone(),
                    origin_site_id: Some(local_site_id),
                    admin_user_id: Some(principal.user_id.clone()),
                    action: format!("relay {} {}", method_str, target_path),
                    method: method_str,
                    path: format!("/myfsio/admin/relay/{}/{}", site_id, sub_path),
                    target: AuditTarget::Outbound,
                    result: "error".to_string(),
                    status_code: 502,
                    peer_ip: None,
                    idempotency_key: Some(idempotency_key),
                    error: Some(e.clone()),
                    attribution: Some(ATTRIBUTION_VERIFIED.to_string()),
                })
                .await;
            json_error(
                "BadGateway",
                &format!("Relay failed: {}", e),
                StatusCode::BAD_GATEWAY,
            )
        }
    }
}
