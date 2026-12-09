use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};

use myfsio_common::error::{S3Error, S3ErrorCode};
use myfsio_storage::traits::StorageEngine;

use crate::services::acl::{
    acl_from_bucket_config, acl_from_object_metadata, acl_from_xml_strict, acl_to_xml,
    acl_to_xml_with_lookup, create_canned_acl, store_object_acl, Acl,
};
use crate::services::lifecycle::{validate_lifecycle_configuration, LifecycleConfigError};
use crate::services::notifications::parse_notification_configurations;
use crate::services::object_lock::{
    get_legal_hold, get_object_retention as retention_from_metadata,
    parse_object_lock_configuration, ObjectLockRetention, RetentionMode,
};
use crate::state::AppState;

fn xml_response(status: StatusCode, xml: String) -> Response {
    (status, [("content-type", "application/xml")], xml).into_response()
}

fn stored_xml(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn storage_err(err: myfsio_storage::error::StorageError) -> Response {
    crate::s3_response::s3_error_response(S3Error::from(err))
}

async fn mutate_bucket_config<F>(
    state: &AppState,
    bucket: &str,
    status: StatusCode,
    f: F,
) -> Response
where
    F: FnOnce(&mut myfsio_common::types::BucketConfig),
{
    match state.storage.mutate_bucket_config(bucket, f).await {
        Ok(_) => status.into_response(),
        Err(e) => storage_err(e),
    }
}

fn xml_error_response(err: S3Error) -> Response {
    crate::s3_response::s3_error_response(err)
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response {
    (
        status,
        [("content-type", "application/json")],
        value.to_string(),
    )
        .into_response()
}

pub(crate) fn custom_xml_error(status: StatusCode, code: &str, message: &str) -> Response {
    use myfsio_common::error::S3ErrorCode::*;
    let mapped = match code {
        "AccessDenied" => Some(AccessDenied),
        "InvalidArgument" => Some(InvalidArgument),
        "InvalidRequest" => Some(InvalidRequest),
        "MalformedXML" => Some(MalformedXML),
        "MalformedACLError" => Some(MalformedACLError),
        "NotImplemented" => Some(NotImplemented),
        "NoSuchBucket" => Some(NoSuchBucket),
        "NoSuchKey" => Some(NoSuchKey),
        "InvalidTag" => Some(InvalidTag),
        _ => None,
    };
    if let Some(known) = mapped {
        return crate::s3_response::s3_error_response(S3Error::new(known, message));
    }
    let request_id = uuid::Uuid::new_v4().simple().to_string();
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <Error><Code>{}</Code><Message>{}</Message><Resource>/</Resource><RequestId>{}</RequestId></Error>",
        xml_escape(code),
        xml_escape(message),
        xml_escape(&request_id),
    );
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("content-type", "application/xml".parse().unwrap());
    if let Ok(v) = axum::http::HeaderValue::from_str(code) {
        headers.insert("x-amz-error-code", v);
    }
    if let Ok(v) = axum::http::HeaderValue::from_str(&request_id) {
        headers.insert("x-amz-request-id", v);
    }
    (status, headers, xml).into_response()
}

pub async fn get_versioning(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_versioning_status(bucket).await {
        Ok(status) => {
            let body = match status {
                myfsio_common::types::VersioningStatus::Enabled => {
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                    <VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                    <Status>Enabled</Status>\
                    </VersioningConfiguration>"
                        .to_string()
                }
                myfsio_common::types::VersioningStatus::Suspended => {
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                    <VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                    <Status>Suspended</Status>\
                    </VersioningConfiguration>"
                        .to_string()
                }
                myfsio_common::types::VersioningStatus::Disabled => {
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                    <VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                    </VersioningConfiguration>"
                        .to_string()
                }
            };
            xml_response(StatusCode::OK, body)
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_versioning(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };

    let xml_str = String::from_utf8_lossy(&body_bytes);
    let doc = match roxmltree::Document::parse(&xml_str) {
        Ok(d) => d,
        Err(_) => {
            return xml_error_response(S3Error::from_code(S3ErrorCode::MalformedXML));
        }
    };
    let root = doc.root_element();
    if root.tag_name().name() != "VersioningConfiguration" {
        return xml_error_response(S3Error::new(
            S3ErrorCode::MalformedXML,
            "Expected <VersioningConfiguration> root element",
        ));
    }
    let status_text = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Status")
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string());
    let status = match status_text.as_deref() {
        Some("Enabled") => myfsio_common::types::VersioningStatus::Enabled,
        Some("Suspended") => myfsio_common::types::VersioningStatus::Suspended,
        _ => {
            return xml_error_response(S3Error::new(
                S3ErrorCode::MalformedXML,
                "VersioningConfiguration Status must be Enabled or Suspended",
            ));
        }
    };

    if status == myfsio_common::types::VersioningStatus::Suspended {
        match state.storage.get_bucket_config(bucket).await {
            Ok(config) if config.object_lock.is_some() => {
                return xml_error_response(S3Error::new(
                    S3ErrorCode::InvalidBucketState,
                    "Versioning cannot be suspended on a bucket with Object Lock enabled",
                ));
            }
            Ok(_) => {}
            Err(e) => return storage_err(e),
        }
    }

    match state.storage.set_versioning_status(bucket, status).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => storage_err(e),
    }
}

pub async fn get_tagging(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                <Tagging xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><TagSet>",
            );
            for tag in &config.tags {
                xml.push_str(&format!(
                    "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                    xml_escape(&tag.key),
                    xml_escape(&tag.value)
                ));
            }
            xml.push_str("</TagSet></Tagging>");
            xml_response(StatusCode::OK, xml)
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_tagging(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };

    let xml_str = String::from_utf8_lossy(&body_bytes);
    let tags = match parse_tagging_xml(&xml_str) {
        Ok(tags) => tags,
        Err(message) => {
            return xml_error_response(S3Error::new(S3ErrorCode::MalformedXML, message));
        }
    };

    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.tags = tags;
    })
    .await
}

pub async fn delete_tagging(state: &AppState, bucket: &str) -> Response {
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.tags.clear();
    })
    .await
}

pub async fn get_cors(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(cors) = &config.cors {
                xml_response(StatusCode::OK, stored_xml(cors))
            } else {
                xml_error_response(S3Error::new(
                    S3ErrorCode::NoSuchCORSConfiguration,
                    "The CORS configuration does not exist",
                ))
            }
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_cors(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };

    let body_str = String::from_utf8_lossy(&body_bytes);
    let value = serde_json::Value::String(body_str.to_string());

    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.cors = Some(value);
    })
    .await
}

pub async fn delete_cors(state: &AppState, bucket: &str) -> Response {
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.cors = None;
    })
    .await
}

pub async fn get_location(state: &AppState, _bucket: &str) -> Response {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{}</LocationConstraint>",
        state.config.region
    );
    xml_response(StatusCode::OK, xml)
}

pub(crate) fn parse_encryption_config(
    value: &serde_json::Value,
) -> Option<(String, Option<String>)> {
    if let Some(obj) = value.as_object() {
        if let Some(alg) = obj
            .get("sse_algorithm")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
        {
            let kms_key = obj
                .get("kms_master_key_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            return Some((alg, kms_key));
        }
        if let Some(default) = obj
            .get("Rules")
            .and_then(|rules| rules.as_array())
            .and_then(|rules| rules.first())
            .and_then(|rule| rule.get("ApplyServerSideEncryptionByDefault"))
            .and_then(|inner| inner.as_object())
        {
            if let Some(alg) = default
                .get("SSEAlgorithm")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
            {
                let kms_key = default
                    .get("KMSMasterKeyID")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                return Some((alg, kms_key));
            }
        }
    }
    if let Some(raw) = value.as_str() {
        return parse_encryption_xml(raw).ok();
    }
    None
}

fn parse_encryption_xml(xml: &str) -> Result<(String, Option<String>), S3Error> {
    let doc = roxmltree::Document::parse(xml).map_err(|err| {
        S3Error::new(
            S3ErrorCode::MalformedXML,
            format!("Could not parse ServerSideEncryptionConfiguration: {}", err),
        )
    })?;
    let root = doc.root_element();
    if root.tag_name().name() != "ServerSideEncryptionConfiguration" {
        return Err(S3Error::new(
            S3ErrorCode::MalformedXML,
            "Expected <ServerSideEncryptionConfiguration> root element",
        ));
    }
    let rule = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Rule")
        .ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::MalformedXML,
                "Missing <Rule> in ServerSideEncryptionConfiguration",
            )
        })?;
    let default = rule
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "ApplyServerSideEncryptionByDefault")
        .ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::MalformedXML,
                "Missing <ApplyServerSideEncryptionByDefault> in Rule",
            )
        })?;
    let algorithm = default
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "SSEAlgorithm")
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::MalformedXML,
                "Missing <SSEAlgorithm> in ApplyServerSideEncryptionByDefault",
            )
        })?;
    if algorithm != "AES256" && algorithm != "aws:kms" {
        return Err(S3Error::new(
            S3ErrorCode::InvalidArgument,
            format!(
                "Unsupported SSEAlgorithm '{}'; supported values are AES256 and aws:kms",
                algorithm
            ),
        ));
    }
    let kms_key_id = default
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "KMSMasterKeyID")
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if algorithm == "AES256" && kms_key_id.is_some() {
        return Err(S3Error::new(
            S3ErrorCode::InvalidArgument,
            "KMSMasterKeyID is only valid when SSEAlgorithm is aws:kms",
        ));
    }
    Ok((algorithm, kms_key_id))
}

fn render_encryption_xml(value: &serde_json::Value) -> String {
    let (algorithm, kms_key_id) = match parse_encryption_config(value) {
        Some(parsed) => parsed,
        None => {
            return stored_xml(value);
        }
    };
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ServerSideEncryptionConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Rule><ApplyServerSideEncryptionByDefault>",
    );
    xml.push_str(&format!("<SSEAlgorithm>{}</SSEAlgorithm>", algorithm));
    if let Some(key) = kms_key_id {
        xml.push_str(&format!(
            "<KMSMasterKeyID>{}</KMSMasterKeyID>",
            super::xml_escape(&key)
        ));
    }
    xml.push_str(
        "</ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>",
    );
    xml
}

pub async fn get_encryption(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(enc) = &config.encryption {
                xml_response(StatusCode::OK, render_encryption_xml(enc))
            } else {
                xml_error_response(S3Error::from_code(
                    S3ErrorCode::ServerSideEncryptionConfigurationNotFoundError,
                ))
            }
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_encryption(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let xml_str = String::from_utf8_lossy(&body_bytes);
    let (algorithm, kms_key_id) = match parse_encryption_xml(&xml_str) {
        Ok(parsed) => parsed,
        Err(err) => {
            return xml_error_response(err);
        }
    };
    if !state.config.encryption_enabled {
        return xml_error_response(S3Error::new(
            S3ErrorCode::InvalidArgument,
            "Server-side encryption is not enabled on this server (set ENCRYPTION_ENABLED=true)",
        ));
    }
    if algorithm == "aws:kms" && !state.config.kms_enabled {
        return xml_error_response(S3Error::new(
            S3ErrorCode::InvalidArgument,
            "KMS support is not enabled on this server (set KMS_ENABLED=true)",
        ));
    }

    let mut stored = serde_json::Map::new();
    stored.insert(
        "sse_algorithm".to_string(),
        serde_json::Value::String(algorithm),
    );
    if let Some(key) = kms_key_id {
        stored.insert(
            "kms_master_key_id".to_string(),
            serde_json::Value::String(key),
        );
    }
    let value = serde_json::Value::Object(stored);

    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.encryption = Some(value);
    })
    .await
}

pub async fn delete_encryption(state: &AppState, bucket: &str) -> Response {
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.encryption = None;
    })
    .await
}

pub async fn get_lifecycle(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(lc) = &config.lifecycle {
                xml_response(StatusCode::OK, stored_xml(lc))
            } else {
                xml_error_response(S3Error::from_code(
                    S3ErrorCode::NoSuchLifecycleConfiguration,
                ))
            }
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_lifecycle(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let raw = String::from_utf8_lossy(&body_bytes).to_string();
    if let Err(err) = validate_lifecycle_configuration(&raw) {
        return xml_error_response(lifecycle_config_error(err));
    }
    let value = serde_json::Value::String(raw);

    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.lifecycle = Some(value);
    })
    .await
}

fn lifecycle_config_error(err: LifecycleConfigError) -> S3Error {
    let code = match err {
        LifecycleConfigError::Malformed(_) => S3ErrorCode::MalformedXML,
        LifecycleConfigError::Unsupported(_) => S3ErrorCode::NotImplemented,
        LifecycleConfigError::Invalid(_) => S3ErrorCode::InvalidArgument,
    };
    S3Error::new(code, err.message())
}

pub async fn delete_lifecycle(state: &AppState, bucket: &str) -> Response {
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.lifecycle = None;
    })
    .await
}

pub async fn get_quota(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(quota) = &config.quota {
                let usage = match state.storage.bucket_stats(bucket).await {
                    Ok(s) => s,
                    Err(e) => return storage_err(e),
                };
                json_response(
                    StatusCode::OK,
                    serde_json::json!({
                        "quota": {
                            "max_size_bytes": quota.max_bytes,
                            "max_objects": quota.max_objects,
                        },
                        "usage": {
                            "bytes": usage.bytes,
                            "objects": usage.objects,
                        }
                    }),
                )
            } else {
                xml_error_response(S3Error::new(
                    S3ErrorCode::NoSuchKey,
                    "No quota configuration found",
                ))
            }
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_quota(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };

    let payload: serde_json::Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => {
            return xml_error_response(S3Error::new(
                S3ErrorCode::InvalidArgument,
                "Request body must be valid JSON",
            ));
        }
    };

    let max_size = payload.get("max_size_bytes").and_then(|v| v.as_u64());
    let max_objects = payload.get("max_objects").and_then(|v| v.as_u64());

    if max_size.is_none() && max_objects.is_none() {
        return xml_error_response(S3Error::new(
            S3ErrorCode::InvalidArgument,
            "At least one of max_size_bytes or max_objects is required",
        ));
    }

    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.quota = Some(myfsio_common::types::QuotaConfig {
            max_bytes: max_size,
            max_objects,
        });
    })
    .await
}

pub async fn delete_quota(state: &AppState, bucket: &str) -> Response {
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.quota = None;
    })
    .await
}

pub async fn get_policy(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(policy) = &config.policy {
                json_response(StatusCode::OK, policy.clone())
            } else {
                xml_error_response(S3Error::from_code(S3ErrorCode::NoSuchBucketPolicy))
            }
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_policy(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };

    let policy: serde_json::Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => {
            return xml_error_response(S3Error::new(
                S3ErrorCode::MalformedPolicy,
                "Policy document must be JSON",
            ));
        }
    };

    if body_bytes.len() > BUCKET_POLICY_MAX_BYTES {
        return xml_error_response(S3Error::new(
            S3ErrorCode::MalformedPolicy,
            format!(
                "Bucket policy exceeds the maximum size of {} bytes",
                BUCKET_POLICY_MAX_BYTES
            ),
        ));
    }

    if let Err(reason) = validate_bucket_policy(&policy, bucket) {
        return xml_error_response(S3Error::new(S3ErrorCode::MalformedPolicy, reason));
    }

    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, move |config| {
        config.policy = Some(policy);
    })
    .await
}

pub const BUCKET_POLICY_MAX_BYTES: usize = 20 * 1024;

const STATEMENT_FIELDS: &[&str] = &[
    "Sid",
    "Effect",
    "Principal",
    "NotPrincipal",
    "Action",
    "NotAction",
    "Resource",
    "NotResource",
    "Condition",
];

fn string_or_string_array(value: &serde_json::Value) -> Option<Vec<&str>> {
    match value {
        serde_json::Value::String(s) => Some(vec![s.as_str()]),
        serde_json::Value::Array(items) => items.iter().map(|item| item.as_str()).collect(),
        _ => None,
    }
}

fn validate_principal_value(value: &serde_json::Value) -> Result<(), String> {
    match value {
        serde_json::Value::String(_) => Ok(()),
        serde_json::Value::Array(items) => {
            if items.iter().all(|item| item.is_string()) {
                Ok(())
            } else {
                Err("Principal entries must be strings".to_string())
            }
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                return Err("Principal must not be empty".to_string());
            }
            for (kind, inner) in map {
                match kind.to_ascii_lowercase().as_str() {
                    "aws" | "canonicaluser" => {}
                    other => {
                        return Err(format!(
                            "Unsupported principal type '{}' (only AWS and CanonicalUser principals can match on this server)",
                            other
                        ))
                    }
                }
                if string_or_string_array(inner).is_none() {
                    return Err(format!(
                        "Principal '{}' must be a string or array of strings",
                        kind
                    ));
                }
            }
            Ok(())
        }
        _ => Err("Principal must be a string, array, or object".to_string()),
    }
}

fn validate_statement(statement: &serde_json::Value, bucket: &str) -> Result<(), String> {
    let serde_json::Value::Object(fields) = statement else {
        return Err("Statement entries must be JSON objects".to_string());
    };
    for field in fields.keys() {
        if !STATEMENT_FIELDS.contains(&field.as_str()) {
            return Err(format!("Unknown statement field '{}'", field));
        }
    }
    match fields.get("Effect").and_then(|v| v.as_str()) {
        Some(effect)
            if effect.eq_ignore_ascii_case("allow") || effect.eq_ignore_ascii_case("deny") => {}
        Some(other) => return Err(format!("Effect must be Allow or Deny, got '{}'", other)),
        None => return Err("Statement is missing Effect".to_string()),
    }
    if let Some(sid) = fields.get("Sid") {
        if !sid.is_string() {
            return Err("Sid must be a string".to_string());
        }
    }

    let has = |name: &str| fields.get(name).is_some_and(|v| !v.is_null());
    match (has("Principal"), has("NotPrincipal")) {
        (true, true) => {
            return Err("Statement may not have both Principal and NotPrincipal".to_string())
        }
        (false, false) => return Err("Statement is missing Principal".to_string()),
        _ => {}
    }
    match (has("Action"), has("NotAction")) {
        (true, true) => return Err("Statement may not have both Action and NotAction".to_string()),
        (false, false) => return Err("Statement is missing Action".to_string()),
        _ => {}
    }
    match (has("Resource"), has("NotResource")) {
        (true, true) => {
            return Err("Statement may not have both Resource and NotResource".to_string())
        }
        (false, false) => return Err("Statement is missing Resource".to_string()),
        _ => {}
    }

    for name in ["Principal", "NotPrincipal"] {
        if let Some(value) = fields.get(name).filter(|v| !v.is_null()) {
            validate_principal_value(value).map_err(|e| format!("{}: {}", name, e))?;
        }
    }
    for name in ["Action", "NotAction"] {
        if let Some(value) = fields.get(name).filter(|v| !v.is_null()) {
            let actions = string_or_string_array(value)
                .ok_or_else(|| format!("{} must be a string or array of strings", name))?;
            if actions.is_empty() {
                return Err(format!("{} must not be empty", name));
            }
            for action in actions {
                let trimmed = action.trim();
                if trimmed.is_empty() {
                    return Err(format!("{} entries must not be empty", name));
                }
                let lower = trimmed.to_ascii_lowercase();
                let known_coarse = myfsio_auth::s3_action::S3_ACTION_TABLE
                    .iter()
                    .any(|(_, internal)| *internal == lower);
                if !(trimmed == "*"
                    || lower.starts_with("s3:")
                    || known_coarse
                    || lower == "create_bucket"
                    || lower == "delete_bucket")
                {
                    return Err(format!("Unsupported action '{}'", trimmed));
                }
            }
        }
    }
    for name in ["Resource", "NotResource"] {
        if let Some(value) = fields.get(name).filter(|v| !v.is_null()) {
            let resources = string_or_string_array(value)
                .ok_or_else(|| format!("{} must be a string or array of strings", name))?;
            if resources.is_empty() {
                return Err(format!("{} must not be empty", name));
            }
            for resource in resources {
                let trimmed = resource.trim();
                let remainder = match trimmed {
                    "*" => continue,
                    other => other
                        .strip_prefix("arn:aws:s3:::")
                        .ok_or_else(|| format!("Invalid resource '{}'", trimmed))?,
                };
                let resource_bucket = remainder.split('/').next().unwrap_or("");
                if resource_bucket.is_empty() {
                    return Err(format!("Invalid resource '{}'", trimmed));
                }
                if !myfsio_auth::s3_action::wildcard_match(bucket, resource_bucket) {
                    return Err(format!(
                        "Resource '{}' does not belong to bucket '{}'",
                        trimmed, bucket
                    ));
                }
            }
        }
    }
    if let Some(condition) = fields.get("Condition").filter(|v| !v.is_null()) {
        myfsio_auth::policy::validate_condition(condition)
            .map_err(|e| format!("Condition: {}", e))?;
    }
    Ok(())
}

pub(crate) fn validate_bucket_policy(
    policy: &serde_json::Value,
    bucket: &str,
) -> Result<(), String> {
    let serde_json::Value::Object(fields) = policy else {
        return Err("Policy document must be a JSON object".to_string());
    };
    for field in fields.keys() {
        if !matches!(field.as_str(), "Version" | "Id" | "Statement") {
            return Err(format!("Unknown policy field '{}'", field));
        }
    }
    if let Some(version) = fields.get("Version") {
        match version.as_str() {
            Some("2012-10-17") | Some("2008-10-17") => {}
            _ => return Err("Version must be \"2012-10-17\" or \"2008-10-17\"".to_string()),
        }
    }
    let statements: Vec<&serde_json::Value> = match fields.get("Statement") {
        Some(serde_json::Value::Array(items)) => items.iter().collect(),
        Some(item @ serde_json::Value::Object(_)) => vec![item],
        Some(_) => return Err("Statement must be an object or array of objects".to_string()),
        None => return Err("Policy is missing Statement".to_string()),
    };
    if statements.is_empty() {
        return Err("Statement must not be empty".to_string());
    }
    for (index, statement) in statements.into_iter().enumerate() {
        validate_statement(statement, bucket)
            .map_err(|e| format!("Statement {}: {}", index + 1, e))?;
    }
    Ok(())
}

pub async fn delete_policy(state: &AppState, bucket: &str) -> Response {
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.policy = None;
    })
    .await
}

pub async fn get_policy_status(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            let is_public = config
                .policy
                .as_ref()
                .map(policy_is_public)
                .unwrap_or(false);
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><PolicyStatus><IsPublic>{}</IsPublic></PolicyStatus>",
                if is_public { "TRUE" } else { "FALSE" }
            );
            xml_response(StatusCode::OK, xml)
        }
        Err(e) => storage_err(e),
    }
}

pub async fn get_replication(state: &AppState, bucket: &str) -> Response {
    if let Err(e) = state.storage.get_bucket_config(bucket).await {
        return storage_err(e);
    }
    match state.replication.get_rule(bucket) {
        Some(rule) => xml_response(StatusCode::OK, replication_configuration_xml(&rule)),
        None => xml_error_response(S3Error::new(
            S3ErrorCode::ReplicationConfigurationNotFoundError,
            "The replication configuration was not found",
        )),
    }
}

pub async fn put_replication(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };

    if body_bytes.is_empty() {
        return xml_error_response(S3Error::new(
            S3ErrorCode::MalformedXML,
            "Request body is required",
        ));
    }

    if let Err(e) = state.storage.get_bucket_config(bucket).await {
        return storage_err(e);
    }

    xml_error_response(S3Error::new(
        S3ErrorCode::NotImplemented,
        "Replication rules cannot be created through this API because a ReplicationConfiguration \
         destination names only a bucket, while this server replicates to a named remote \
         connection carrying its own endpoint and credentials. Create the rule through the \
         management API or the bucket's Replication tab; GET and DELETE of this subresource \
         report and remove the rule that is actually in effect.",
    ))
}

pub async fn delete_replication(state: &AppState, bucket: &str) -> Response {
    if let Err(e) = state.storage.get_bucket_config(bucket).await {
        return storage_err(e);
    }
    if state.replication.get_rule(bucket).is_some() {
        if let Err(reason) = state.replication.delete_rule(bucket) {
            return xml_error_response(S3Error::new(S3ErrorCode::InternalError, reason));
        }
    }
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.replication = None;
    })
    .await
}

fn replication_configuration_xml(rule: &crate::services::replication::ReplicationRule) -> String {
    let status = if rule.enabled { "Enabled" } else { "Disabled" };
    let prefix = rule.filter_prefix.clone().unwrap_or_default();
    let delete_marker_status = if rule.sync_deletions {
        "Enabled"
    } else {
        "Disabled"
    };
    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<ReplicationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            "<Role></Role><Rule><ID>{}</ID><Status>{}</Status>",
            "<Filter><Prefix>{}</Prefix></Filter>",
            "<DeleteMarkerReplication><Status>{}</Status></DeleteMarkerReplication>",
            "<Destination><Bucket>arn:aws:s3:::{}</Bucket></Destination>",
            "</Rule></ReplicationConfiguration>"
        ),
        xml_escape(&rule.target_connection_id),
        status,
        xml_escape(&prefix),
        delete_marker_status,
        xml_escape(&rule.target_bucket),
    )
}

fn policy_is_public(policy: &serde_json::Value) -> bool {
    let statements = match policy.get("Statement") {
        Some(serde_json::Value::Array(items)) => items,
        Some(item) => {
            return is_allow_public_statement(item);
        }
        None => return false,
    };

    statements.iter().any(is_allow_public_statement)
}

fn is_allow_public_statement(statement: &serde_json::Value) -> bool {
    let effect_allow = statement
        .get("Effect")
        .and_then(|v| v.as_str())
        .map(|s| s.eq_ignore_ascii_case("allow"))
        .unwrap_or(false);
    if !effect_allow {
        return false;
    }

    let principal_public = match statement.get("Principal") {
        Some(serde_json::Value::String(s)) => s == "*",
        Some(serde_json::Value::Array(items)) => items.iter().any(|v| v == "*"),
        Some(serde_json::Value::Object(obj)) => obj.values().any(|v| match v {
            serde_json::Value::String(s) => s == "*",
            serde_json::Value::Array(items) => items.iter().any(|item| item == "*"),
            _ => false,
        }),
        _ => statement.get("NotPrincipal").is_some_and(|v| !v.is_null()),
    };
    if !principal_public {
        return false;
    }

    !statement
        .get("Condition")
        .filter(|v| !v.is_null())
        .is_some_and(myfsio_auth::policy::condition_restricts_principal)
}

pub async fn get_acl(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(acl) = &config.acl {
                xml_response(StatusCode::OK, stored_xml(acl))
            } else {
                let owner = default_owner_for(state);
                let owner_display = state
                    .iam
                    .get_display_name(&owner)
                    .unwrap_or_else(|| owner.clone());
                let xml = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                    <AccessControlPolicy xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                    <Owner><ID>{owner}</ID><DisplayName>{display}</DisplayName></Owner>\
                    <AccessControlList>\
                    <Grant><Grantee xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:type=\"CanonicalUser\">\
                    <ID>{owner}</ID><DisplayName>{display}</DisplayName></Grantee>\
                    <Permission>FULL_CONTROL</Permission></Grant>\
                    </AccessControlList></AccessControlPolicy>",
                    owner = xml_escape(&owner),
                    display = xml_escape(&owner_display),
                );
                xml_response(StatusCode::OK, xml)
            }
        }
        Err(e) => storage_err(e),
    }
}

fn default_owner_for(_state: &AppState) -> String {
    "myfsio".to_string()
}

pub async fn set_bucket_acl(state: &AppState, bucket: &str, acl: &Acl) -> Response {
    let value = serde_json::Value::String(acl_to_xml(acl));
    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.acl = Some(value);
    })
    .await
}

pub async fn put_acl(state: &AppState, bucket: &str, headers: &HeaderMap, body: Body) -> Response {
    let acl_request = match super::header_acl_request(headers) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();

    if acl_request.is_some() && !body_str.trim().is_empty() {
        return xml_error_response(S3Error::new(
            S3ErrorCode::InvalidRequest,
            "Specifying both Canned ACLs and Header Grants is not allowed",
        ));
    }

    let owner = match state.storage.get_bucket_config(bucket).await {
        Ok(config) => config
            .acl
            .as_ref()
            .and_then(acl_from_bucket_config)
            .map(|acl| acl.owner)
            .unwrap_or_else(|| default_owner_for(state)),
        Err(e) => return storage_err(e),
    };

    let Some(acl_request) = acl_request else {
        let Some(parsed) = acl_from_xml_strict(body_str.trim()) else {
            return xml_error_response(S3Error::from_code(S3ErrorCode::MalformedACLError));
        };
        if parsed.owner != owner {
            return xml_error_response(S3Error::new(
                S3ErrorCode::AccessDenied,
                "The Owner ID in the ACL does not match the existing bucket owner",
            ));
        }
        return set_bucket_acl(state, bucket, &parsed).await;
    };

    set_bucket_acl(state, bucket, &acl_request.into_acl(&owner)).await
}

pub async fn get_website(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(ws) = &config.website {
                xml_response(StatusCode::OK, stored_xml(ws))
            } else {
                xml_error_response(S3Error::new(
                    S3ErrorCode::NoSuchWebsiteConfiguration,
                    "The specified bucket does not have a website configuration",
                ))
            }
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_website(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let value = serde_json::Value::String(String::from_utf8_lossy(&body_bytes).to_string());

    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.website = Some(value);
    })
    .await
}

pub async fn delete_website(state: &AppState, bucket: &str) -> Response {
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.website = None;
    })
    .await
}

pub async fn get_ownership_controls(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(value) = &config.ownership_controls {
                xml_response(StatusCode::OK, stored_xml(value))
            } else {
                let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                    <OwnershipControls xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                    <Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule>\
                    </OwnershipControls>";
                xml_response(StatusCode::OK, xml.to_string())
            }
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_ownership_controls(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();
    if roxmltree::Document::parse(&body_str).is_err() {
        return xml_error_response(S3Error::from_code(S3ErrorCode::MalformedXML));
    }
    let value = serde_json::Value::String(body_str);
    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.ownership_controls = Some(value);
    })
    .await
}

pub async fn delete_ownership_controls(state: &AppState, bucket: &str) -> Response {
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.ownership_controls = None;
    })
    .await
}

pub async fn get_public_access_block(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(value) = &config.public_access_block {
                xml_response(StatusCode::OK, stored_xml(value))
            } else {
                xml_error_response(S3Error::new(
                    S3ErrorCode::NoSuchPublicAccessBlockConfiguration,
                    "The public access block configuration was not found",
                ))
            }
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_public_access_block(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();
    if roxmltree::Document::parse(&body_str).is_err() {
        return xml_error_response(S3Error::from_code(S3ErrorCode::MalformedXML));
    }
    let value = serde_json::Value::String(body_str);
    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.public_access_block = Some(value);
    })
    .await
}

pub async fn delete_public_access_block(state: &AppState, bucket: &str) -> Response {
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.public_access_block = None;
    })
    .await
}

pub async fn get_object_lock(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(ol) = &config.object_lock {
                xml_response(StatusCode::OK, stored_xml(ol))
            } else {
                xml_error_response(S3Error::from_code(
                    S3ErrorCode::ObjectLockConfigurationNotFoundError,
                ))
            }
        }
        Err(e) => storage_err(e),
    }
}

pub async fn get_notification(state: &AppState, bucket: &str) -> Response {
    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if let Some(n) = &config.notification {
                xml_response(StatusCode::OK, stored_xml(n))
            } else {
                let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                    <NotificationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                    </NotificationConfiguration>";
                xml_response(StatusCode::OK, xml.to_string())
            }
        }
        Err(e) => storage_err(e),
    }
}

pub async fn get_logging(state: &AppState, bucket: &str) -> Response {
    match state.storage.bucket_exists(bucket).await {
        Ok(true) => {}
        Ok(false) => {
            return storage_err(myfsio_storage::error::StorageError::BucketNotFound(
                bucket.to_string(),
            ))
        }
        Err(e) => return storage_err(e),
    }

    let logging_config = if let Some(cfg) = state.access_logging.get(bucket) {
        Some(cfg)
    } else {
        match state.storage.get_bucket_config(bucket).await {
            Ok(config) => {
                let legacy = legacy_logging_config(&config);
                if let Some(cfg) = legacy.as_ref() {
                    if let Err(err) = state.access_logging.set(bucket, cfg.clone()) {
                        tracing::warn!(
                            "Failed to migrate legacy bucket logging config for {}: {}",
                            bucket,
                            err
                        );
                    }
                }
                legacy
            }
            Err(e) => return storage_err(e),
        }
    };

    let body = match logging_config {
        Some(cfg) if cfg.enabled => format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <BucketLoggingStatus xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <LoggingEnabled><TargetBucket>{}</TargetBucket><TargetPrefix>{}</TargetPrefix></LoggingEnabled>\
             </BucketLoggingStatus>",
            xml_escape(&cfg.target_bucket),
            xml_escape(&cfg.target_prefix),
        ),
        _ => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
              <BucketLoggingStatus xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></BucketLoggingStatus>"
            .to_string(),
    };
    xml_response(StatusCode::OK, body)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn legacy_logging_config(
    config: &myfsio_common::types::BucketConfig,
) -> Option<crate::services::access_logging::LoggingConfiguration> {
    let value = config.logging.as_ref()?;
    match value {
        serde_json::Value::String(xml) => parse_logging_config_xml(xml),
        serde_json::Value::Object(_) => parse_logging_config_value(value.clone()),
        _ => None,
    }
}

fn parse_logging_config_value(
    value: serde_json::Value,
) -> Option<crate::services::access_logging::LoggingConfiguration> {
    let logging_enabled = value.get("LoggingEnabled")?;
    let target_bucket = logging_enabled
        .get("TargetBucket")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())?
        .to_string();
    let target_prefix = logging_enabled
        .get("TargetPrefix")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .to_string();
    Some(crate::services::access_logging::LoggingConfiguration {
        target_bucket,
        target_prefix,
        enabled: true,
    })
}

fn parse_logging_config_xml(
    xml: &str,
) -> Option<crate::services::access_logging::LoggingConfiguration> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let root = doc.root_element();
    let logging_enabled = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "LoggingEnabled")?;
    let target_bucket = logging_enabled
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "TargetBucket")
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|value| !value.is_empty())?
        .to_string();
    let target_prefix = logging_enabled
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "TargetPrefix")
        .and_then(|n| n.text())
        .unwrap_or_default()
        .to_string();
    Some(crate::services::access_logging::LoggingConfiguration {
        target_bucket,
        target_prefix,
        enabled: true,
    })
}

pub async fn put_object_lock(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();
    if let Err(err) = parse_object_lock_configuration(&body_str) {
        return xml_error_response(err);
    }

    match state.storage.get_bucket_config(bucket).await {
        Ok(config) => {
            if config.versioning_status() != myfsio_common::types::VersioningStatus::Enabled {
                return xml_error_response(S3Error::new(
                    S3ErrorCode::InvalidBucketState,
                    "Object Lock requires versioning to be enabled on the bucket",
                ));
            }
        }
        Err(e) => return storage_err(e),
    }

    let value = serde_json::Value::String(body_str);
    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.object_lock = Some(value);
    })
    .await
}

pub async fn set_object_lock_enabled_default(state: &AppState, bucket: &str) -> Response {
    let value = serde_json::Value::String(
        "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
            .to_string(),
    );
    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.object_lock = Some(value);
    })
    .await
}

pub async fn put_notification(state: &AppState, bucket: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let raw = String::from_utf8_lossy(&body_bytes).to_string();
    let notification = if raw.trim().is_empty() {
        None
    } else {
        match parse_notification_configurations(&raw) {
            Ok(configs) => {
                for config in &configs {
                    if let Err(reason) = crate::services::notifications::validate_webhook_url(
                        &config.destination.url,
                        state.config.allow_internal_endpoints,
                    )
                    .await
                    {
                        return custom_xml_error(
                            StatusCode::BAD_REQUEST,
                            "InvalidArgument",
                            &format!("Invalid webhook destination URL: {}", reason),
                        );
                    }
                }
                Some(serde_json::Value::String(raw))
            }
            Err(message) => {
                let code = if message.contains("Destination URL is required") {
                    "InvalidArgument"
                } else {
                    "MalformedXML"
                };
                return custom_xml_error(StatusCode::BAD_REQUEST, code, &message);
            }
        }
    };

    mutate_bucket_config(state, bucket, StatusCode::OK, move |config| {
        config.notification = notification;
    })
    .await
}

pub async fn delete_notification(state: &AppState, bucket: &str) -> Response {
    mutate_bucket_config(state, bucket, StatusCode::NO_CONTENT, |config| {
        config.notification = None;
    })
    .await
}

pub async fn put_logging(
    state: &AppState,
    bucket: &str,
    principal: Option<&myfsio_common::types::Principal>,
    body: Body,
) -> Response {
    match state.storage.bucket_exists(bucket).await {
        Ok(true) => {}
        Ok(false) => {
            return storage_err(myfsio_storage::error::StorageError::BucketNotFound(
                bucket.to_string(),
            ))
        }
        Err(e) => return storage_err(e),
    }

    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };

    if body_bytes.iter().all(u8::is_ascii_whitespace) {
        state.access_logging.delete(bucket);
        return StatusCode::OK.into_response();
    }

    let xml = match std::str::from_utf8(&body_bytes) {
        Ok(s) => s,
        Err(_) => {
            return s3_error_response(
                S3ErrorCode::MalformedXML,
                "Unable to parse XML document",
                StatusCode::BAD_REQUEST,
            )
        }
    };

    let doc = match roxmltree::Document::parse(xml) {
        Ok(d) => d,
        Err(_) => {
            return s3_error_response(
                S3ErrorCode::MalformedXML,
                "Unable to parse XML document",
                StatusCode::BAD_REQUEST,
            )
        }
    };

    let root = doc.root_element();
    let logging_enabled = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "LoggingEnabled");

    let Some(le) = logging_enabled else {
        state.access_logging.delete(bucket);
        return StatusCode::OK.into_response();
    };

    let target_bucket = le
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "TargetBucket")
        .and_then(|n| n.text())
        .map(str::trim)
        .unwrap_or_default();

    if target_bucket.is_empty() {
        return s3_error_response(
            S3ErrorCode::InvalidArgument,
            "TargetBucket is required",
            StatusCode::BAD_REQUEST,
        );
    }

    if let Some(reason) = myfsio_storage::validation::bucket_name_rejection(target_bucket) {
        return s3_error_response(
            S3ErrorCode::InvalidBucketName,
            &reason,
            StatusCode::BAD_REQUEST,
        );
    }

    let cfg = crate::services::access_logging::LoggingConfiguration {
        target_bucket: target_bucket.to_string(),
        target_prefix: le
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "TargetPrefix")
            .and_then(|n| n.text())
            .unwrap_or_default()
            .to_string(),
        enabled: true,
    };

    let target_key = format!("{}access-log", cfg.target_prefix);
    if let Err(err) = crate::middleware::authorize_action(
        state,
        principal,
        &cfg.target_bucket,
        "write",
        Some("s3:PutObject"),
        Some(target_key.as_str()),
        Some(true),
        &crate::middleware::current_request_context(principal),
    )
    .await
    {
        return xml_error_response(err);
    }

    match state.storage.bucket_exists(&cfg.target_bucket).await {
        Ok(true) => {}
        Ok(false) => {
            return s3_error_response(
                S3ErrorCode::InvalidArgument,
                "Target bucket does not exist",
                StatusCode::BAD_REQUEST,
            )
        }
        Err(e) => return storage_err(e),
    }

    if let Err(e) = state.access_logging.set(bucket, cfg) {
        tracing::error!(
            "Failed to persist bucket logging config for {}: {}",
            bucket,
            e
        );
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    StatusCode::OK.into_response()
}

pub async fn delete_logging(state: &AppState, bucket: &str) -> Response {
    match state.storage.bucket_exists(bucket).await {
        Ok(true) => {}
        Ok(false) => {
            return storage_err(myfsio_storage::error::StorageError::BucketNotFound(
                bucket.to_string(),
            ))
        }
        Err(e) => return storage_err(e),
    }
    state.access_logging.delete(bucket);
    StatusCode::NO_CONTENT.into_response()
}

fn s3_error_response(code: S3ErrorCode, message: &str, _status: StatusCode) -> Response {
    crate::s3_response::s3_error_response(S3Error::new(code, message.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub async fn list_object_versions(
    state: &AppState,
    bucket: &str,
    prefix: Option<&str>,
    delimiter: Option<&str>,
    key_marker: Option<&str>,
    version_id_marker: Option<&str>,
    max_keys: usize,
    encoding_type: Option<&str>,
) -> Response {
    match state.storage.bucket_exists(bucket).await {
        Ok(true) => {}
        Ok(false) => {
            return storage_err(myfsio_storage::error::StorageError::BucketNotFound(
                bucket.to_string(),
            ));
        }
        Err(e) => return storage_err(e),
    }

    let params = myfsio_common::types::ListParams {
        max_keys: usize::MAX,
        prefix: prefix.map(ToOwned::to_owned),
        ..Default::default()
    };

    let object_result = match state.storage.list_objects(bucket, &params).await {
        Ok(result) => result,
        Err(e) => return storage_err(e),
    };
    let live_objects = object_result.objects;

    let archived_versions = match state
        .storage
        .list_bucket_object_versions(bucket, prefix)
        .await
    {
        Ok(versions) => versions,
        Err(e) => return storage_err(e),
    };

    #[derive(Clone)]
    struct Entry {
        key: String,
        version_id: String,
        last_modified: chrono::DateTime<chrono::Utc>,
        etag: Option<String>,
        size: u64,
        storage_class: String,
        is_delete_marker: bool,
        is_live: bool,
    }

    let mut entries: Vec<Entry> = Vec::with_capacity(live_objects.len() + archived_versions.len());
    for obj in &live_objects {
        entries.push(Entry {
            key: obj.key.clone(),
            version_id: obj.version_id.clone().unwrap_or_else(|| "null".to_string()),
            last_modified: obj.last_modified,
            etag: obj.etag.clone(),
            size: obj.size,
            storage_class: obj
                .storage_class
                .clone()
                .unwrap_or_else(|| "STANDARD".to_string()),
            is_delete_marker: false,
            is_live: true,
        });
    }
    for version in &archived_versions {
        entries.push(Entry {
            key: version.key.clone(),
            version_id: version.version_id.clone(),
            last_modified: version.last_modified,
            etag: version.etag.clone(),
            size: version.size,
            storage_class: "STANDARD".to_string(),
            is_delete_marker: version.is_delete_marker,
            is_live: false,
        });
    }

    entries.sort_by(|a, b| {
        a.key
            .cmp(&b.key)
            .then_with(|| b.is_live.cmp(&a.is_live))
            .then_with(|| b.last_modified.cmp(&a.last_modified))
            .then_with(|| a.version_id.cmp(&b.version_id))
    });

    let mut latest_marked: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut is_latest_flags: Vec<bool> = Vec::with_capacity(entries.len());
    for entry in &entries {
        if latest_marked.insert(entry.key.clone()) {
            is_latest_flags.push(true);
        } else {
            is_latest_flags.push(false);
        }
    }

    let km = key_marker.unwrap_or("");
    let vim = version_id_marker.unwrap_or("");
    let start_index = if km.is_empty() {
        0
    } else if vim.is_empty() {
        entries
            .iter()
            .position(|e| e.key.as_str() > km)
            .unwrap_or(entries.len())
    } else if let Some(pos) = entries
        .iter()
        .position(|e| e.key == km && e.version_id == vim)
    {
        pos + 1
    } else {
        entries
            .iter()
            .position(|e| e.key.as_str() > km)
            .unwrap_or(entries.len())
    };

    let delim = delimiter.unwrap_or("");
    let prefix_str = prefix.unwrap_or("");

    let mut common_prefixes: Vec<String> = Vec::new();
    let mut seen_prefixes: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut rendered = String::new();
    let mut count = 0usize;
    let mut is_truncated = false;
    let mut next_key_marker: Option<String> = None;
    let mut next_version_id_marker: Option<String> = None;
    let mut last_emitted: Option<(String, String)> = None;

    let mut idx = start_index;
    while idx < entries.len() {
        let entry = &entries[idx];
        let is_latest = is_latest_flags[idx];

        if !delim.is_empty() {
            let rest = entry.key.strip_prefix(prefix_str).unwrap_or(&entry.key);
            if let Some(delim_pos) = rest.find(delim) {
                let grouped = entry.key[..prefix_str.len() + delim_pos + delim.len()].to_string();
                if seen_prefixes.contains(&grouped) {
                    idx += 1;
                    continue;
                }
                if count >= max_keys {
                    is_truncated = true;
                    if let Some((k, v)) = last_emitted.clone() {
                        next_key_marker = Some(k);
                        next_version_id_marker = Some(v);
                    }
                    break;
                }
                common_prefixes.push(grouped.clone());
                seen_prefixes.insert(grouped.clone());
                count += 1;

                let mut group_last = (entry.key.clone(), entry.version_id.clone());
                idx += 1;
                while idx < entries.len() && entries[idx].key.starts_with(&grouped) {
                    group_last = (entries[idx].key.clone(), entries[idx].version_id.clone());
                    idx += 1;
                }
                last_emitted = Some(group_last);
                continue;
            }
        }

        if count >= max_keys {
            is_truncated = true;
            if let Some((k, v)) = last_emitted.clone() {
                next_key_marker = Some(k);
                next_version_id_marker = Some(v);
            }
            break;
        }

        let tag = if entry.is_delete_marker {
            "DeleteMarker"
        } else {
            "Version"
        };
        rendered.push_str(&format!("<{}>", tag));
        rendered.push_str(&format!(
            "<Key>{}</Key>",
            xml_escape(&myfsio_xml::response::maybe_url_encode(
                &entry.key,
                encoding_type
            ))
        ));
        rendered.push_str(&format!(
            "<VersionId>{}</VersionId>",
            xml_escape(&entry.version_id)
        ));
        rendered.push_str(&format!("<IsLatest>{}</IsLatest>", is_latest));
        rendered.push_str(&format!(
            "<LastModified>{}</LastModified>",
            myfsio_xml::response::format_s3_datetime(&entry.last_modified)
        ));
        if !entry.is_delete_marker {
            if let Some(ref etag) = entry.etag {
                rendered.push_str(&format!("<ETag>\"{}\"</ETag>", xml_escape(etag)));
            }
            rendered.push_str(&format!("<Size>{}</Size>", entry.size));
            rendered.push_str(&format!(
                "<StorageClass>{}</StorageClass>",
                xml_escape(&entry.storage_class)
            ));
        }
        rendered.push_str(&format!("</{}>", tag));

        last_emitted = Some((entry.key.clone(), entry.version_id.clone()));
        count += 1;
        idx += 1;
    }

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <ListVersionsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
    );
    xml.push_str(&format!("<Name>{}</Name>", xml_escape(bucket)));
    xml.push_str(&format!(
        "<Prefix>{}</Prefix>",
        xml_escape(&myfsio_xml::response::maybe_url_encode(
            prefix_str,
            encoding_type
        ))
    ));
    if !km.is_empty() {
        xml.push_str(&format!(
            "<KeyMarker>{}</KeyMarker>",
            xml_escape(&myfsio_xml::response::maybe_url_encode(km, encoding_type))
        ));
    } else {
        xml.push_str("<KeyMarker></KeyMarker>");
    }
    if !vim.is_empty() {
        xml.push_str(&format!(
            "<VersionIdMarker>{}</VersionIdMarker>",
            xml_escape(vim)
        ));
    } else {
        xml.push_str("<VersionIdMarker></VersionIdMarker>");
    }
    xml.push_str(&format!("<MaxKeys>{}</MaxKeys>", max_keys));
    if !delim.is_empty() {
        xml.push_str(&format!(
            "<Delimiter>{}</Delimiter>",
            xml_escape(&myfsio_xml::response::maybe_url_encode(
                delim,
                encoding_type
            ))
        ));
    }
    xml.push_str(&format!("<IsTruncated>{}</IsTruncated>", is_truncated));
    if let Some(ref nk) = next_key_marker {
        xml.push_str(&format!(
            "<NextKeyMarker>{}</NextKeyMarker>",
            xml_escape(&myfsio_xml::response::maybe_url_encode(nk, encoding_type))
        ));
    }
    if let Some(ref nv) = next_version_id_marker {
        xml.push_str(&format!(
            "<NextVersionIdMarker>{}</NextVersionIdMarker>",
            xml_escape(nv)
        ));
    }
    if let Some(encoding) = encoding_type {
        if !encoding.is_empty() {
            xml.push_str(&format!(
                "<EncodingType>{}</EncodingType>",
                xml_escape(encoding)
            ));
        }
    }

    xml.push_str(&rendered);
    for cp in &common_prefixes {
        xml.push_str(&format!(
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            xml_escape(&myfsio_xml::response::maybe_url_encode(cp, encoding_type))
        ));
    }

    xml.push_str("</ListVersionsResult>");
    xml_response(StatusCode::OK, xml)
}

pub async fn get_object_tagging(
    state: &AppState,
    bucket: &str,
    key: &str,
    version_id: Option<&str>,
) -> Response {
    let lookup = match version_id {
        Some(v) => state.storage.get_object_version_tags(bucket, key, v).await,
        None => state.storage.get_object_tags(bucket, key).await,
    };
    match lookup {
        Ok(tags) => {
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                <Tagging xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><TagSet>",
            );
            for tag in &tags {
                xml.push_str(&format!(
                    "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                    xml_escape(&tag.key),
                    xml_escape(&tag.value)
                ));
            }
            xml.push_str("</TagSet></Tagging>");
            xml_response(StatusCode::OK, xml)
        }
        Err(e) => storage_err(e),
    }
}

pub async fn put_object_tagging(state: &AppState, bucket: &str, key: &str, body: Body) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };

    let xml_str = String::from_utf8_lossy(&body_bytes);
    let tags = match parse_tagging_xml(&xml_str) {
        Ok(tags) => tags,
        Err(message) => {
            return xml_error_response(S3Error::new(S3ErrorCode::MalformedXML, message));
        }
    };
    if tags.len() > state.config.object_tag_limit {
        return xml_error_response(S3Error::new(
            S3ErrorCode::InvalidTag,
            format!("Maximum {} tags allowed", state.config.object_tag_limit),
        ));
    }
    for tag in &tags {
        if tag.key.is_empty() || tag.key.len() > 128 {
            return xml_error_response(S3Error::new(
                S3ErrorCode::InvalidTag,
                "Tag key length must be 1-128",
            ));
        }
        if tag.value.len() > 256 {
            return xml_error_response(S3Error::new(
                S3ErrorCode::InvalidTag,
                "Tag value length must be 0-256",
            ));
        }
        if tag.key.contains('=') {
            return xml_error_response(S3Error::new(
                S3ErrorCode::InvalidTag,
                "Tag keys must not contain '='",
            ));
        }
    }

    match state.storage.set_object_tags(bucket, key, &tags).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => storage_err(e),
    }
}

pub async fn delete_object_tagging(state: &AppState, bucket: &str, key: &str) -> Response {
    match state.storage.delete_object_tags(bucket, key).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => storage_err(e),
    }
}

pub async fn put_object_acl(
    state: &AppState,
    bucket: &str,
    key: &str,
    version_id: Option<&str>,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let body_str = String::from_utf8_lossy(&body_bytes);
    let body_trimmed = body_str.trim();
    let acl_request = match super::header_acl_request(headers) {
        Ok(value) => value,
        Err(response) => return response,
    };

    if !body_trimmed.is_empty() && acl_request.is_some() {
        return xml_error_response(S3Error::new(
            S3ErrorCode::InvalidRequest,
            "Specifying both Canned ACLs and Header Grants is not allowed",
        ));
    }

    let head_res = match version_id {
        Some(vid) => state.storage.head_object_version(bucket, key, vid).await,
        None => state.storage.head_object(bucket, key).await,
    };
    if let Err(e) = head_res {
        return storage_err(e);
    }
    let metadata_res = match version_id {
        Some(vid) => {
            state
                .storage
                .get_object_version_metadata(bucket, key, vid)
                .await
        }
        None => state.storage.get_object_metadata(bucket, key).await,
    };
    let mut metadata = match metadata_res {
        Ok(metadata) => metadata,
        Err(err) => return storage_err(err),
    };
    let existing_owner = acl_from_object_metadata(&metadata)
        .map(|acl| acl.owner)
        .unwrap_or_else(|| default_owner_for(state));

    let acl = if !body_trimmed.is_empty() {
        match acl_from_xml_strict(body_trimmed) {
            Some(parsed) => {
                if parsed.owner != existing_owner {
                    return xml_error_response(S3Error::new(
                        S3ErrorCode::AccessDenied,
                        "The Owner ID in the ACL does not match the existing object owner",
                    ));
                }
                parsed
            }
            None => {
                return xml_error_response(S3Error::from_code(S3ErrorCode::MalformedACLError));
            }
        }
    } else {
        match acl_request {
            Some(request) => request.into_acl(&existing_owner),
            None => create_canned_acl("private", &existing_owner),
        }
    };

    store_object_acl(&mut metadata, &acl);
    let write_res = match version_id {
        Some(vid) => {
            state
                .storage
                .put_object_version_metadata(bucket, key, vid, &metadata)
                .await
        }
        None => {
            state
                .storage
                .put_object_metadata(bucket, key, &metadata)
                .await
        }
    };
    match write_res {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => storage_err(err),
    }
}

pub async fn get_object_retention(
    state: &AppState,
    bucket: &str,
    key: &str,
    version_id: Option<&str>,
) -> Response {
    let head_res = match version_id {
        Some(vid) => state.storage.head_object_version(bucket, key, vid).await,
        None => state.storage.head_object(bucket, key).await,
    };
    if let Err(e) = head_res {
        return storage_err(e);
    }
    let metadata_res = match version_id {
        Some(vid) => {
            state
                .storage
                .get_object_version_metadata(bucket, key, vid)
                .await
        }
        None => state.storage.get_object_metadata(bucket, key).await,
    };
    let metadata = match metadata_res {
        Ok(m) => m,
        Err(err) => return storage_err(err),
    };
    if let Some(retention) = retention_from_metadata(&metadata) {
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Mode>{}</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
            match retention.mode {
                RetentionMode::GOVERNANCE => "GOVERNANCE",
                RetentionMode::COMPLIANCE => "COMPLIANCE",
            },
            retention.retain_until_date.format("%Y-%m-%dT%H:%M:%S.000Z"),
        );
        xml_response(StatusCode::OK, xml)
    } else {
        custom_xml_error(
            StatusCode::NOT_FOUND,
            "NoSuchObjectLockConfiguration",
            "No retention policy",
        )
    }
}

pub async fn put_object_retention(
    state: &AppState,
    bucket: &str,
    key: &str,
    version_id: Option<&str>,
    principal: Option<&myfsio_common::types::Principal>,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    let head_res = match version_id {
        Some(vid) => state.storage.head_object_version(bucket, key, vid).await,
        None => state.storage.head_object(bucket, key).await,
    };
    if let Err(e) = head_res {
        return storage_err(e);
    }

    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let body_str = String::from_utf8_lossy(&body_bytes);
    let doc = match roxmltree::Document::parse(&body_str) {
        Ok(doc) => doc,
        Err(_) => {
            return custom_xml_error(
                StatusCode::BAD_REQUEST,
                "MalformedXML",
                "Unable to parse XML document",
            )
        }
    };
    let mode = find_xml_text(&doc, "Mode").unwrap_or_default();
    let retain_until = find_xml_text(&doc, "RetainUntilDate").unwrap_or_default();
    if mode.is_empty() || retain_until.is_empty() {
        return custom_xml_error(
            StatusCode::BAD_REQUEST,
            "InvalidArgument",
            "Mode and RetainUntilDate are required",
        );
    }
    let mode = match mode.as_str() {
        "GOVERNANCE" => RetentionMode::GOVERNANCE,
        "COMPLIANCE" => RetentionMode::COMPLIANCE,
        other => {
            return custom_xml_error(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                &format!("Invalid retention mode: {}", other),
            )
        }
    };
    let retain_until_date = match DateTime::parse_from_rfc3339(&retain_until) {
        Ok(value) => value.with_timezone(&Utc),
        Err(_) => {
            return custom_xml_error(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                &format!("Invalid date format: {}", retain_until),
            )
        }
    };

    let bypass_governance =
        super::governance_bypass_allowed(state, principal, bucket, Some(key), headers).await;
    match state
        .storage
        .update_object_retention(
            bucket,
            key,
            version_id,
            &ObjectLockRetention {
                mode,
                retain_until_date,
            },
            bypass_governance,
        )
        .await
    {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => storage_err(err),
    }
}

pub async fn get_object_legal_hold(
    state: &AppState,
    bucket: &str,
    key: &str,
    version_id: Option<&str>,
) -> Response {
    let head_res = match version_id {
        Some(vid) => state.storage.head_object_version(bucket, key, vid).await,
        None => state.storage.head_object(bucket, key).await,
    };
    if let Err(e) = head_res {
        return storage_err(e);
    }
    let metadata_res = match version_id {
        Some(vid) => {
            state
                .storage
                .get_object_version_metadata(bucket, key, vid)
                .await
        }
        None => state.storage.get_object_metadata(bucket, key).await,
    };
    let metadata = match metadata_res {
        Ok(m) => m,
        Err(err) => return storage_err(err),
    };
    let status = if get_legal_hold(&metadata) {
        "ON"
    } else {
        "OFF"
    };
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <LegalHold xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Status>{}</Status></LegalHold>",
        status
    );
    xml_response(StatusCode::OK, xml)
}

pub async fn put_object_legal_hold(
    state: &AppState,
    bucket: &str,
    key: &str,
    version_id: Option<&str>,
    body: Body,
) -> Response {
    let head_res = match version_id {
        Some(vid) => state.storage.head_object_version(bucket, key, vid).await,
        None => state.storage.head_object(bucket, key).await,
    };
    if let Err(e) = head_res {
        return storage_err(e);
    }

    let body_bytes = match super::collect_body_limited(body, super::CONFIG_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let body_str = String::from_utf8_lossy(&body_bytes);
    let doc = match roxmltree::Document::parse(&body_str) {
        Ok(doc) => doc,
        Err(_) => {
            return custom_xml_error(
                StatusCode::BAD_REQUEST,
                "MalformedXML",
                "Unable to parse XML document",
            )
        }
    };
    let status = find_xml_text(&doc, "Status").unwrap_or_default();
    let enabled = match status.as_str() {
        "ON" => true,
        "OFF" => false,
        _ => {
            return custom_xml_error(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                "Status must be ON or OFF",
            )
        }
    };
    match state
        .storage
        .update_object_legal_hold(bucket, key, version_id, enabled)
        .await
    {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => storage_err(err),
    }
}

pub async fn get_object_acl(
    state: &AppState,
    bucket: &str,
    key: &str,
    version_id: Option<&str>,
) -> Response {
    let head_res = match version_id {
        Some(vid) => state.storage.head_object_version(bucket, key, vid).await,
        None => state.storage.head_object(bucket, key).await,
    };
    if let Err(e) = head_res {
        return storage_err(e);
    }
    let metadata_res = match version_id {
        Some(vid) => {
            state
                .storage
                .get_object_version_metadata(bucket, key, vid)
                .await
        }
        None => state.storage.get_object_metadata(bucket, key).await,
    };
    let metadata = match metadata_res {
        Ok(metadata) => metadata,
        Err(err) => return storage_err(err),
    };
    let owner = default_owner_for(state);
    let acl =
        acl_from_object_metadata(&metadata).unwrap_or_else(|| create_canned_acl("private", &owner));
    let lookup = |id: &str| {
        state
            .iam
            .get_display_name(id)
            .unwrap_or_else(|| id.to_string())
    };
    xml_response(StatusCode::OK, acl_to_xml_with_lookup(&acl, lookup))
}

fn find_xml_text(doc: &roxmltree::Document<'_>, name: &str) -> Option<String> {
    doc.descendants()
        .find(|node| node.is_element() && node.tag_name().name() == name)
        .and_then(|node| node.text())
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{legacy_logging_config, parse_logging_config_xml};
    use myfsio_common::types::BucketConfig;

    #[test]
    fn parses_legacy_logging_xml_string() {
        let config = BucketConfig {
            logging: Some(serde_json::Value::String(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                <BucketLoggingStatus xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                <LoggingEnabled><TargetBucket>logs</TargetBucket><TargetPrefix>audit/</TargetPrefix></LoggingEnabled>\
                </BucketLoggingStatus>"
                    .to_string(),
            )),
            ..Default::default()
        };

        let parsed = legacy_logging_config(&config).expect("expected legacy logging config");
        assert_eq!(parsed.target_bucket, "logs");
        assert_eq!(parsed.target_prefix, "audit/");
        assert!(parsed.enabled);
    }

    #[test]
    fn parses_legacy_logging_json_object() {
        let config = BucketConfig {
            logging: Some(serde_json::json!({
                "LoggingEnabled": {
                    "TargetBucket": "logs",
                    "TargetPrefix": "archive/"
                }
            })),
            ..Default::default()
        };

        let parsed = legacy_logging_config(&config).expect("expected legacy logging config");
        assert_eq!(parsed.target_bucket, "logs");
        assert_eq!(parsed.target_prefix, "archive/");
        assert!(parsed.enabled);
    }

    #[test]
    fn ignores_logging_xml_without_enabled_block() {
        let parsed = parse_logging_config_xml(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
            <BucketLoggingStatus xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
            </BucketLoggingStatus>",
        );

        assert!(parsed.is_none());
    }
}

fn parse_tagging_xml(xml: &str) -> Result<Vec<myfsio_common::types::Tag>, String> {
    let doc =
        roxmltree::Document::parse(xml).map_err(|err| format!("Malformed tagging XML: {}", err))?;
    if doc.root_element().tag_name().name() != "Tagging" {
        return Err("Malformed tagging XML: root element must be Tagging".to_string());
    }
    let mut tags = Vec::new();
    let mut in_tag = false;
    let mut current_key = String::new();
    let mut current_value = String::new();
    let mut current_element = String::new();

    let mut reader = quick_xml::Reader::from_str(xml);
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(quick_xml::events::Event::Start(ref e)) => {
                let name = e.name().as_ref().to_string();
                current_element = name.clone();
                if name == "Tag" {
                    in_tag = true;
                    current_key.clear();
                    current_value.clear();
                }
            }
            Ok(quick_xml::events::Event::Text(ref e)) => {
                if in_tag {
                    let text = e.xml10_content();
                    match current_element.as_str() {
                        "Key" => current_key.push_str(&text),
                        "Value" => current_value.push_str(&text),
                        _ => {}
                    }
                }
            }
            Ok(quick_xml::events::Event::GeneralRef(ref e)) => {
                if in_tag {
                    let text = myfsio_xml::resolve_general_ref(e)?;
                    match current_element.as_str() {
                        "Key" => current_key.push_str(&text),
                        "Value" => current_value.push_str(&text),
                        _ => {}
                    }
                }
            }
            Ok(quick_xml::events::Event::End(ref e)) => {
                let name = e.name().as_ref().to_string();
                if name == "Tag" && in_tag {
                    if !current_key.is_empty() {
                        tags.push(myfsio_common::types::Tag {
                            key: current_key.clone(),
                            value: current_value.clone(),
                        });
                    }
                    in_tag = false;
                }
                current_element.clear();
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Err(err) => return Err(format!("Malformed tagging XML: {}", err)),
            _ => {}
        }
        buf.clear();
    }

    Ok(tags)
}

#[cfg(test)]
mod lifecycle_xml_tests {
    use super::lifecycle_config_error;
    use crate::services::lifecycle::{validate_lifecycle_configuration, LifecycleConfigError};
    use myfsio_common::error::S3ErrorCode;

    fn error_code_for(raw: &str) -> S3ErrorCode {
        let err = validate_lifecycle_configuration(raw).expect_err("expected rejection");
        lifecycle_config_error(err).code
    }

    #[test]
    fn malformed_xml_maps_to_malformed_xml() {
        assert_eq!(
            error_code_for("<LifecycleConfiguration>"),
            S3ErrorCode::MalformedXML
        );
    }

    #[test]
    fn unsupported_element_maps_to_not_implemented() {
        let xml = "<LifecycleConfiguration><Rule><Status>Enabled</Status>\
                   <Filter><ObjectSizeGreaterThan>5368709120</ObjectSizeGreaterThan></Filter>\
                   <Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>";
        assert_eq!(error_code_for(xml), S3ErrorCode::NotImplemented);
    }

    #[test]
    fn invalid_days_maps_to_invalid_argument() {
        let xml = "<LifecycleConfiguration><Rule><Status>Enabled</Status>\
                   <Expiration><Days>0</Days></Expiration></Rule></LifecycleConfiguration>";
        assert_eq!(error_code_for(xml), S3ErrorCode::InvalidArgument);
    }

    #[test]
    fn error_message_names_the_offending_element() {
        let xml = "<LifecycleConfiguration><Rule><Status>Enabled</Status>\
                   <Transition><Days>30</Days></Transition></Rule></LifecycleConfiguration>";
        let err = validate_lifecycle_configuration(xml).expect_err("expected rejection");
        assert!(matches!(err, LifecycleConfigError::Unsupported(_)));
        assert!(lifecycle_config_error(err).message.contains("Transition"));
    }

    #[test]
    fn supported_configuration_is_accepted() {
        let xml = "<LifecycleConfiguration><Rule><ID>r1</ID><Status>Enabled</Status>\
                   <Filter><Prefix>logs/</Prefix></Filter>\
                   <Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>";
        assert!(validate_lifecycle_configuration(xml).is_ok());
    }
}

#[cfg(test)]
mod tagging_xml_tests {
    use super::parse_tagging_xml;

    #[test]
    fn parse_compact_tagging() {
        let xml =
            "<Tagging><TagSet><Tag><Key>env</Key><Value>prod</Value></Tag></TagSet></Tagging>";
        let tags = parse_tagging_xml(xml).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].key, "env");
        assert_eq!(tags[0].value, "prod");
    }

    #[test]
    fn parse_pretty_printed_tagging() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <TagSet>
    <Tag>
      <Key>env</Key>
      <Value>production</Value>
    </Tag>
    <Tag>
      <Key>team</Key>
      <Value>storage</Value>
    </Tag>
  </TagSet>
</Tagging>"#;
        let tags = parse_tagging_xml(xml).unwrap();
        assert_eq!(tags.len(), 2);
        assert_eq!(tags[0].key, "env");
        assert_eq!(tags[0].value, "production");
        assert_eq!(tags[1].key, "team");
        assert_eq!(tags[1].value, "storage");
    }

    #[test]
    fn parse_pretty_tagging_empty_value() {
        let xml = r#"<Tagging>
  <TagSet>
    <Tag>
      <Key>only-key</Key>
      <Value></Value>
    </Tag>
  </TagSet>
</Tagging>"#;
        let tags = parse_tagging_xml(xml).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].key, "only-key");
        assert_eq!(tags[0].value, "");
    }

    #[test]
    fn parse_pretty_tagging_preserves_whitespace_only_value() {
        let xml = r#"<Tagging>
  <TagSet>
    <Tag>
      <Key>spaced</Key>
      <Value>   </Value>
    </Tag>
  </TagSet>
</Tagging>"#;
        let tags = parse_tagging_xml(xml).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].key, "spaced");
        assert_eq!(tags[0].value, "   ");
    }

    #[test]
    fn parse_compact_tagging_preserves_leading_and_trailing_spaces() {
        let xml =
            "<Tagging><TagSet><Tag><Key>k</Key><Value>  hello  </Value></Tag></TagSet></Tagging>";
        let tags = parse_tagging_xml(xml).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].value, "  hello  ");
    }

    #[test]
    fn parse_tagging_resolves_entity_references() {
        let xml = "<Tagging><TagSet><Tag><Key>a&amp;b</Key>\
            <Value>&lt;x&gt; &quot;y&#39;</Value></Tag></TagSet></Tagging>";
        let tags = parse_tagging_xml(xml).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].key, "a&b");
        assert_eq!(tags[0].value, "<x> \"y'");
    }

    #[test]
    fn parse_tagging_rejects_invalid_entity_references() {
        for reference in ["&bogus;", "&#x110000;", "&#0;"] {
            let in_key = format!(
                "<Tagging><TagSet><Tag><Key>a{reference}b</Key>\
                <Value>v</Value></Tag></TagSet></Tagging>"
            );
            assert!(parse_tagging_xml(&in_key).is_err(), "key {reference}");
            let in_value = format!(
                "<Tagging><TagSet><Tag><Key>k</Key>\
                <Value>a{reference}b</Value></Tag></TagSet></Tagging>"
            );
            assert!(parse_tagging_xml(&in_value).is_err(), "value {reference}");
        }
    }

    #[test]
    fn parse_tagging_rejects_malformed_xml() {
        let xml = "<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></Wrong></Tagging>";
        assert!(parse_tagging_xml(xml).is_err());
    }

    #[test]
    fn parse_tagging_rejects_truncated_empty_and_foreign_documents() {
        for xml in [
            "<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value>",
            "not xml",
            "",
            "<Wrong/>",
        ] {
            assert!(parse_tagging_xml(xml).is_err(), "{xml:?}");
        }
    }

    #[test]
    fn parse_tagging_accepts_empty_tag_set() {
        assert!(parse_tagging_xml("<Tagging><TagSet/></Tagging>")
            .unwrap()
            .is_empty());
    }
}

#[cfg(test)]
mod encryption_xml_tests {
    use super::{parse_encryption_config, parse_encryption_xml};

    #[test]
    fn parse_aes256_default() {
        let xml = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault>\
                   <SSEAlgorithm>AES256</SSEAlgorithm>\
                   </ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
        let (algo, key) = parse_encryption_xml(xml).expect("parse");
        assert_eq!(algo, "AES256");
        assert_eq!(key, None);
    }

    #[test]
    fn parse_aws_kms_with_key() {
        let xml = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault>\
                   <SSEAlgorithm>aws:kms</SSEAlgorithm>\
                   <KMSMasterKeyID>arn:aws:kms:us-east-1:111:key/abc</KMSMasterKeyID>\
                   </ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
        let (algo, key) = parse_encryption_xml(xml).expect("parse");
        assert_eq!(algo, "aws:kms");
        assert_eq!(key.as_deref(), Some("arn:aws:kms:us-east-1:111:key/abc"));
    }

    #[test]
    fn reject_unknown_algorithm() {
        let xml = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault>\
                   <SSEAlgorithm>ROT13</SSEAlgorithm>\
                   </ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
        assert!(parse_encryption_xml(xml).is_err());
    }

    #[test]
    fn reject_aes256_with_kms_key() {
        let xml = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault>\
                   <SSEAlgorithm>AES256</SSEAlgorithm>\
                   <KMSMasterKeyID>k</KMSMasterKeyID>\
                   </ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
        assert!(parse_encryption_xml(xml).is_err());
    }

    #[test]
    fn reject_garbage_body() {
        assert!(parse_encryption_xml("this is not XML at all").is_err());
        assert!(parse_encryption_xml("<NotTheRightRoot/>").is_err());
    }

    #[test]
    fn parse_structured_config_object() {
        let value = serde_json::json!({"sse_algorithm": "AES256"});
        let (algo, key) = parse_encryption_config(&value).expect("parse");
        assert_eq!(algo, "AES256");
        assert_eq!(key, None);
    }

    #[test]
    fn parse_structured_config_with_kms_key() {
        let value = serde_json::json!({
            "sse_algorithm": "aws:kms",
            "kms_master_key_id": "arn:aws:kms:r:111:key/abc",
        });
        let (algo, key) = parse_encryption_config(&value).expect("parse");
        assert_eq!(algo, "aws:kms");
        assert_eq!(key.as_deref(), Some("arn:aws:kms:r:111:key/abc"));
    }

    #[test]
    fn parse_legacy_string_config() {
        let value = serde_json::Value::String(
            "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault>\
             <SSEAlgorithm>AES256</SSEAlgorithm>\
             </ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>"
                .to_string(),
        );
        let (algo, _) = parse_encryption_config(&value).expect("parse legacy");
        assert_eq!(algo, "AES256");
    }

    #[test]
    fn parse_ui_aes256_shape() {
        let value = serde_json::json!({
            "Rules": [{
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "AES256"
                }
            }]
        });
        let (algo, key) = parse_encryption_config(&value).expect("parse ui shape");
        assert_eq!(algo, "AES256");
        assert_eq!(key, None);
    }

    #[test]
    fn parse_ui_aws_kms_shape_with_key() {
        let value = serde_json::json!({
            "Rules": [{
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": "arn:aws:kms:us-east-1:111:key/abc"
                }
            }]
        });
        let (algo, key) = parse_encryption_config(&value).expect("parse ui kms shape");
        assert_eq!(algo, "aws:kms");
        assert_eq!(key.as_deref(), Some("arn:aws:kms:us-east-1:111:key/abc"));
    }

    #[test]
    fn parse_ui_shape_with_blank_kms_key_treated_as_none() {
        let value = serde_json::json!({
            "Rules": [{
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": "  "
                }
            }]
        });
        let (algo, key) = parse_encryption_config(&value).expect("parse ui shape");
        assert_eq!(algo, "aws:kms");
        assert_eq!(key, None);
    }
}
