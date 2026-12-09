use super::*;

pub(super) fn post_form_error(err: multer::Error) -> S3Error {
    match err {
        multer::Error::FieldSizeExceeded { limit, .. } => post_form_field_limit_error(limit),
        other => S3Error::new(
            S3ErrorCode::MalformedXML,
            format!("Malformed multipart: {}", other),
        ),
    }
}

pub(super) fn post_form_field_limit_error(limit: u64) -> S3Error {
    S3Error::new(
        S3ErrorCode::MaxMessageLengthExceeded,
        format!(
            "Your request was too big; a form field other than the file may not exceed {} bytes",
            limit
        ),
    )
}

const POST_FORM_MAX_TEXT_FIELDS: usize = 256;
const POST_FORM_TOTAL_TEXT_LIMIT: usize = 4 * 1024 * 1024;

const POST_FORM_UNCOVERED_FIELDS: [&str; 3] = ["policy", "x-amz-signature", "file"];

fn invalid_policy(message: impl Into<String>) -> Response {
    s3_error_response(S3Error::new(S3ErrorCode::InvalidPolicyDocument, message))
}

fn post_form_request_context(
    principal: &myfsio_common::types::Principal,
    fields: &HashMap<String, String>,
) -> myfsio_auth::policy::RequestContext {
    let request_ctx = crate::middleware::current_request_context(None);
    let mut ctx = myfsio_auth::policy::RequestContext::for_principal(Some(principal));
    for key in [
        "aws:SourceIp",
        "aws:SecureTransport",
        "aws:RequestedRegion",
        "aws:UserAgent",
        "aws:Referer",
    ] {
        if let Some(values) = request_ctx.get(key) {
            ctx.set_multi(key, values.to_vec());
        }
    }
    for (name, value) in fields {
        if name.starts_with("x-amz-") {
            ctx.set(&format!("s3:{}", name), value.trim().to_string());
        }
    }
    ctx.set("s3:authType", "POST".to_string());
    ctx.set("s3:signatureversion", "AWS4-HMAC-SHA256".to_string());
    ctx
}

pub(super) async fn read_post_form_text(field: &mut multer::Field<'_>) -> Result<String, S3Error> {
    let mut bytes = bytes::BytesMut::new();
    loop {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                if bytes.len().saturating_add(chunk.len()) > POST_FORM_FIELD_LIMIT as usize {
                    return Err(post_form_field_limit_error(POST_FORM_FIELD_LIMIT));
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(String::from_utf8_lossy(&bytes).into_owned()),
            Err(error) => return Err(post_form_error(error)),
        }
    }
}

pub(super) async fn post_object_form_handler(
    state: &AppState,
    bucket: &str,
    content_type: &str,
    peer_marker: Option<&crate::middleware::ReplicationPeerRequest>,
    body: Body,
) -> Response {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use futures::TryStreamExt;

    if !state.storage.bucket_exists(bucket).await.unwrap_or(false) {
        return s3_error_response(S3Error::from_code(S3ErrorCode::NoSuchBucket));
    }

    let boundary = match multer::parse_boundary(content_type) {
        Ok(b) => b,
        Err(_) => {
            return s3_error_response(S3Error::new(
                S3ErrorCode::InvalidArgument,
                "Missing multipart boundary",
            ));
        }
    };

    let stream = http_body_util::BodyStream::new(body)
        .map_ok(|frame| frame.into_data().unwrap_or_default())
        .map_err(std::io::Error::other);
    let constraints =
        multer::Constraints::new().size_limit(multer::SizeLimit::new().per_field(u64::MAX));
    let mut multipart = multer::Multipart::with_constraints(stream, boundary, constraints);

    enum PostFormEvent {
        Text {
            name: String,
            value: String,
        },
        File {
            file_name: Option<String>,
            data: tokio::sync::mpsc::Receiver<std::io::Result<bytes::Bytes>>,
        },
    }

    let (event_tx, mut event_rx) = tokio::sync::mpsc::channel::<Result<PostFormEvent, S3Error>>(8);
    tokio::spawn(async move {
        loop {
            let mut field = match multipart.next_field().await {
                Ok(Some(f)) => f,
                Ok(None) => return,
                Err(e) => {
                    let _ = event_tx.send(Err(post_form_error(e))).await;
                    return;
                }
            };
            let name = field.name().map(|s| s.to_string()).unwrap_or_default();
            if name.eq_ignore_ascii_case("file") {
                let file_name = field.file_name().map(|s| s.to_string());
                let (data_tx, data_rx) =
                    tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(4);
                if event_tx
                    .send(Ok(PostFormEvent::File {
                        file_name,
                        data: data_rx,
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            if data_tx.send(Ok(chunk)).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = data_tx.send(Err(std::io::Error::other(e))).await;
                            return;
                        }
                    }
                }
                return;
            } else if !name.is_empty() {
                match read_post_form_text(&mut field).await {
                    Ok(value) => {
                        if event_tx
                            .send(Ok(PostFormEvent::Text { name, value }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = event_tx.send(Err(e)).await;
                        return;
                    }
                }
            }
        }
    });

    let mut fields: HashMap<String, String> = HashMap::new();
    let mut file_stream: Option<tokio::sync::mpsc::Receiver<std::io::Result<bytes::Bytes>>> = None;
    let mut file_name: Option<String> = None;
    let mut text_bytes: usize = 0;
    while let Some(event) = event_rx.recv().await {
        match event {
            Err(err) => {
                return s3_error_response(err);
            }
            Ok(PostFormEvent::Text { name, value }) => {
                text_bytes = text_bytes.saturating_add(name.len() + value.len());
                if fields.len() >= POST_FORM_MAX_TEXT_FIELDS
                    || text_bytes > POST_FORM_TOTAL_TEXT_LIMIT
                {
                    return s3_error_response(S3Error::new(
                        S3ErrorCode::MaxMessageLengthExceeded,
                        "Your request was too big; too many or too large form fields",
                    ));
                }
                let name = name.to_ascii_lowercase();
                if fields.contains_key(&name) {
                    return s3_error_response(S3Error::new(
                        S3ErrorCode::InvalidArgument,
                        format!("Duplicate form field: {}", name),
                    ));
                }
                fields.insert(name, value);
            }
            Ok(PostFormEvent::File {
                file_name: fname,
                data,
            }) => {
                file_name = fname;
                file_stream = Some(data);
                break;
            }
        }
    }

    let key_template = match fields.get("key").cloned() {
        Some(k) => k,
        None => {
            return s3_error_response(S3Error::new(
                S3ErrorCode::InvalidArgument,
                "Missing key field",
            ))
        }
    };
    let policy_b64 = match fields.get("policy").cloned() {
        Some(v) => v,
        None => {
            return s3_error_response(S3Error::new(
                S3ErrorCode::InvalidArgument,
                "Missing policy field",
            ))
        }
    };
    let signature = match fields.get("x-amz-signature").cloned() {
        Some(v) => v,
        None => {
            return s3_error_response(S3Error::new(
                S3ErrorCode::InvalidArgument,
                "Missing signature",
            ))
        }
    };
    let credential = match fields.get("x-amz-credential").cloned() {
        Some(v) => v,
        None => {
            return s3_error_response(S3Error::new(
                S3ErrorCode::InvalidArgument,
                "Missing credential",
            ))
        }
    };
    let algorithm = match fields.get("x-amz-algorithm").cloned() {
        Some(v) => v,
        None => {
            return s3_error_response(S3Error::new(
                S3ErrorCode::InvalidArgument,
                "Missing algorithm",
            ))
        }
    };
    if algorithm != "AWS4-HMAC-SHA256" {
        return s3_error_response(S3Error::new(
            S3ErrorCode::InvalidArgument,
            "Unsupported signing algorithm",
        ));
    }

    let policy_bytes = match B64.decode(policy_b64.as_bytes()) {
        Ok(b) => b,
        Err(e) => {
            return s3_error_response(S3Error::new(
                S3ErrorCode::InvalidPolicyDocument,
                format!("Invalid policy base64: {}", e),
            ));
        }
    };
    let policy_value: serde_json::Value = match serde_json::from_slice(&policy_bytes) {
        Ok(v) => v,
        Err(e) => {
            return s3_error_response(S3Error::new(
                S3ErrorCode::InvalidPolicyDocument,
                format!("Invalid policy JSON: {}", e),
            ));
        }
    };

    let Some(exp) = policy_value.get("expiration").and_then(|v| v.as_str()) else {
        return invalid_policy("Policy must contain an expiration string");
    };
    {
        let normalized = exp.replace('Z', "+00:00");
        match chrono::DateTime::parse_from_rfc3339(&normalized) {
            Ok(exp_time) => {
                if Utc::now() > exp_time.with_timezone(&Utc) {
                    return s3_error_response(S3Error::new(
                        S3ErrorCode::AccessDenied,
                        "Policy expired",
                    ));
                }
            }
            Err(_) => {
                return s3_error_response(S3Error::new(
                    S3ErrorCode::InvalidPolicyDocument,
                    "Invalid expiration format",
                ));
            }
        }
    }

    let object_key = if key_template.contains("${filename}") {
        let fname = file_name.clone().unwrap_or_else(|| "upload".to_string());
        key_template.replace("${filename}", &fname)
    } else {
        key_template.clone()
    };

    let Some(conditions) = policy_value.get("conditions").and_then(|v| v.as_array()) else {
        return invalid_policy("Policy must contain a conditions array");
    };

    let credential_parts: Vec<&str> = credential.split('/').collect();
    if credential_parts.len() != 5
        || credential_parts[3] != "s3"
        || credential_parts[4] != "aws4_request"
        || credential_parts[2].is_empty()
        || credential_parts[1].len() != 8
        || !credential_parts[1].bytes().all(|b| b.is_ascii_digit())
        || fields.get("x-amz-date").is_some_and(|date| {
            chrono::NaiveDateTime::parse_from_str(date, "%Y%m%dT%H%M%SZ").is_err()
                || !date.starts_with(credential_parts[1])
        })
    {
        return s3_error_response(S3Error::new(
            S3ErrorCode::InvalidArgument,
            "Invalid credential format",
        ));
    }
    let access_key = credential_parts[0];
    let date_stamp = credential_parts[1];
    let region = credential_parts[2];
    let service = credential_parts[3];

    let secret_key = match state.iam.get_secret_key(access_key) {
        Some(s) => s,
        None => {
            return s3_error_response(S3Error::new(
                S3ErrorCode::AccessDenied,
                "Invalid access key",
            ))
        }
    };
    let signing_key =
        myfsio_auth::sigv4::derive_signing_key(&secret_key, date_stamp, region, service);
    let expected = myfsio_auth::sigv4::compute_post_policy_signature(&signing_key, &policy_b64);
    if !myfsio_auth::sigv4::constant_time_compare(&expected, &signature) {
        return s3_error_response(S3Error::new(
            S3ErrorCode::SignatureDoesNotMatch,
            "Signature verification failed",
        ));
    }

    let length_range =
        match validate_post_policy_conditions(bucket, &object_key, conditions, &fields) {
            Ok(range) => range,
            Err(PostPolicyError::Invalid(msg)) => return invalid_policy(msg),
            Err(PostPolicyError::Denied(msg)) => {
                return s3_error_response(S3Error::new(S3ErrorCode::AccessDenied, msg));
            }
        };

    let Some(form_principal) = state.iam.get_principal(access_key) else {
        return s3_error_response(S3Error::new(
            S3ErrorCode::AccessDenied,
            "Invalid access key",
        ));
    };
    let policy_key = object_key.trim_start_matches(['/', '\\']);
    let auth_ctx = post_form_request_context(&form_principal, &fields);
    if let Err(err) = crate::middleware::authorize_action(
        state,
        Some(&form_principal),
        bucket,
        "write",
        Some("s3:PutObject"),
        Some(policy_key),
        Some(true),
        &auth_ctx,
    )
    .await
    {
        return s3_error_response(err);
    }

    let file_data = match file_stream {
        Some(rx) => rx,
        None => {
            return s3_error_response(S3Error::new(
                S3ErrorCode::InvalidArgument,
                "Missing file field",
            ))
        }
    };

    let mut metadata = HashMap::new();
    for (k, v) in &fields {
        let lower = k.to_ascii_lowercase();
        if let Some(meta_key) = lower.strip_prefix("x-amz-meta-") {
            if !myfsio_storage::validation::is_reserved_user_metadata_key(meta_key) {
                metadata.insert(meta_key.to_string(), v.clone());
            }
        }
    }
    let content_type_value = fields.get("content-type").cloned();
    if content_type_value
        .as_deref()
        .is_some_and(|value| value.parse::<axum::http::HeaderValue>().is_err())
    {
        return s3_error_response(S3Error::new(
            S3ErrorCode::InvalidArgument,
            "Content-Type is not a valid header value",
        ));
    }
    metadata.insert(
        "__content_type__".to_string(),
        guessed_content_type(&object_key, content_type_value.as_deref()),
    );
    let mut checksum_headers = HeaderMap::new();
    for name in [
        "content-md5",
        "x-amz-checksum-sha256",
        "x-amz-checksum-sha1",
        "x-amz-checksum-crc32",
        "x-amz-checksum-crc32c",
        "x-amz-checksum-crc64nvme",
        "x-amz-sdk-checksum-algorithm",
    ] {
        if let Some(value) = fields.get(name) {
            let Ok(value) = value.parse() else {
                return invalid_digest_response(format!("Invalid value for {}", name));
            };
            checksum_headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value,
            );
        }
    }
    persist_additional_checksums(&checksum_headers, &mut metadata);
    object_lock::apply_default_retention(state, bucket, &mut metadata).await;

    let mut sse_headers = HeaderMap::new();
    for name in [
        "x-amz-server-side-encryption",
        "x-amz-server-side-encryption-aws-kms-key-id",
        "x-amz-server-side-encryption-customer-algorithm",
        "x-amz-server-side-encryption-customer-key",
        "x-amz-server-side-encryption-customer-key-md5",
    ] {
        if let Some(value) = fields.get(name) {
            let Ok(value) = value.parse() else {
                return s3_error_response(S3Error::new(
                    S3ErrorCode::InvalidArgument,
                    format!("Invalid value for {}", name),
                ));
            };
            sse_headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value,
            );
        }
    }
    if let Err(response) = validate_sse_request(state, &sse_headers) {
        return response;
    }
    let resolved_enc_ctx = match resolve_encryption_context(state, bucket, &sse_headers).await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    if let Err(response) = validate_kms_key_usable(state, resolved_enc_ctx.as_ref()).await {
        return response;
    }

    if let Err(response) =
        ensure_archived_null_lock_allows_overwrite(state, bucket, &object_key, false).await
    {
        return response;
    }

    let disk_permit = match acquire_disk_write_permit(state).await {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let disk_tail = crate::services::disk_limiter::DiskTailPermit::default();
    let raw: myfsio_storage::traits::AsyncReadStream = Box::pin(tokio_util::io::StreamReader::new(
        tokio_stream::wrappers::ReceiverStream::new(file_data),
    ));
    let raw: myfsio_storage::traits::AsyncReadStream = match length_range {
        Some((min, max)) => Box::pin(checksum_stream::LengthRangeReader::new(raw, min, max)),
        None => raw,
    };
    let raw = match apply_upload_checksum_verification(raw, &checksum_headers) {
        Ok(stream) => stream,
        Err(response) => return response,
    };
    let boxed = admit_upload_stream(state, raw, disk_permit, &disk_tail);

    let meta = if let Some(enc_ctx) = resolved_enc_ctx {
        let Some(enc_svc) = state.encryption.as_ref() else {
            return s3_error_response(S3Error::new(
                S3ErrorCode::InternalError,
                "Encryption requested but the encryption service is disabled",
            ));
        };
        let prepared = match state.storage.allocate_prepared_tmp_path() {
            Ok(path) => path,
            Err(e) => return storage_err_response(e),
        };
        let outcome = match enc_svc
            .encrypt_stream_to_file(boxed, &prepared, &enc_ctx)
            .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                let _ = tokio::fs::remove_file(&prepared).await;
                return encryption_failure_response(err);
            }
        };
        let enc_size = match tokio::fs::metadata(&prepared).await {
            Ok(m) => m.len(),
            Err(e) => {
                let _ = tokio::fs::remove_file(&prepared).await;
                return storage_err_response(myfsio_storage::error::StorageError::Io(e));
            }
        };
        for (k, v) in outcome.metadata.to_metadata_map() {
            metadata.insert(k, v);
        }
        if let Some(ref ck) = enc_ctx.customer_key {
            metadata.insert(SSE_C_KEY_MD5_META.to_string(), sse_c_key_md5(ck));
        }
        match state
            .storage
            .put_object_prepared(
                bucket,
                &object_key,
                &prepared,
                enc_size,
                outcome.plaintext_md5_hex.clone(),
                Some(metadata),
                myfsio_storage::traits::PutCommitOptions::default(),
            )
            .await
        {
            Ok(m) => m,
            Err(e) => {
                let _ = tokio::fs::remove_file(&prepared).await;
                return storage_err_response(e);
            }
        }
    } else {
        match state
            .storage
            .put_object(bucket, &object_key, boxed, Some(metadata))
            .await
        {
            Ok(m) => m,
            Err(e) => return storage_err_response(e),
        }
    };

    let Some(etag) = meta.etag.as_deref() else {
        tracing::error!(
            bucket = bucket,
            key = %object_key,
            "post-form put_object stored object without etag"
        );
        return s3_error_response(S3Error::from_code(S3ErrorCode::InternalError));
    };
    trigger_replication_for_request(state, peer_marker, bucket, &object_key, "write", None);
    let success_status = fields
        .get("success_action_status")
        .cloned()
        .unwrap_or_else(|| "204".to_string());
    let location = format!("/{}/{}", bucket, object_key);
    let xml = myfsio_xml::response::post_object_result_xml(&location, bucket, &object_key, etag);

    let status = match success_status.as_str() {
        "200" => StatusCode::OK,
        "201" => StatusCode::CREATED,
        _ => {
            let mut hdrs = HeaderMap::new();
            hdrs.insert("etag", format!("\"{}\"", etag).parse().unwrap());
            return (StatusCode::NO_CONTENT, hdrs).into_response();
        }
    };

    let mut hdrs = HeaderMap::new();
    hdrs.insert("content-type", "application/xml".parse().unwrap());
    hdrs.insert("etag", format!("\"{}\"", etag).parse().unwrap());
    (status, hdrs, xml).into_response()
}

pub(super) enum PostPolicyError {
    Invalid(String),
    Denied(String),
}

fn check_post_policy_condition(
    bucket: &str,
    object_key: &str,
    form: &HashMap<String, String>,
    op: &str,
    field: &str,
    expected: &str,
) -> Result<(), PostPolicyError> {
    let field = field.to_ascii_lowercase();
    let actual = match field.as_str() {
        "bucket" => bucket,
        "key" => object_key,
        other => form.get(other).map(String::as_str).unwrap_or(""),
    };
    let ok = match op {
        "eq" => actual == expected,
        "starts-with" => actual.starts_with(expected),
        other => {
            return Err(PostPolicyError::Invalid(format!(
                "Unknown condition operator {}",
                other
            )))
        }
    };
    if ok {
        Ok(())
    } else if op == "eq" {
        Err(PostPolicyError::Denied(format!(
            "Field {} must equal {}",
            field, expected
        )))
    } else {
        Err(PostPolicyError::Denied(format!(
            "Field {} must start with {}",
            field, expected
        )))
    }
}

pub(super) fn validate_post_policy_conditions(
    bucket: &str,
    object_key: &str,
    conditions: &[serde_json::Value],
    form: &HashMap<String, String>,
) -> Result<Option<(u64, u64)>, PostPolicyError> {
    let mut length_range: Option<(u64, u64)> = None;
    let mut covered: std::collections::HashSet<String> = std::collections::HashSet::new();
    for cond in conditions {
        if let Some(obj) = cond.as_object() {
            if obj.len() != 1 {
                return Err(PostPolicyError::Invalid(
                    "Each exact-match condition must have a single field".to_string(),
                ));
            }
            for (k, v) in obj {
                let Some(expected) = v.as_str() else {
                    return Err(PostPolicyError::Invalid(format!(
                        "Condition value for {} must be a string",
                        k
                    )));
                };
                check_post_policy_condition(bucket, object_key, form, "eq", k, expected)?;
                covered.insert(k.to_ascii_lowercase());
            }
        } else if let Some(arr) = cond.as_array() {
            let op = arr
                .first()
                .and_then(|v| v.as_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if op == "content-length-range" {
                let (3, Some(min), Some(max)) = (
                    arr.len(),
                    arr.get(1).and_then(|v| v.as_u64()),
                    arr.get(2).and_then(|v| v.as_u64()),
                ) else {
                    return Err(PostPolicyError::Invalid(
                        "content-length-range needs two non-negative integers".to_string(),
                    ));
                };
                if min > max {
                    return Err(PostPolicyError::Invalid(
                        "Invalid content-length-range condition".to_string(),
                    ));
                }
                length_range = Some(match length_range {
                    Some((prev_min, prev_max)) => (prev_min.max(min), prev_max.min(max)),
                    None => (min, max),
                });
                continue;
            }
            let (3, Some(field), Some(expected)) = (
                arr.len(),
                arr.get(1).and_then(|v| v.as_str()),
                arr.get(2).and_then(|v| v.as_str()),
            ) else {
                return Err(PostPolicyError::Invalid(
                    "Malformed policy condition".to_string(),
                ));
            };
            let Some(field) = field.strip_prefix('$') else {
                return Err(PostPolicyError::Invalid(format!(
                    "Condition field {} must start with $",
                    field
                )));
            };
            check_post_policy_condition(bucket, object_key, form, &op, field, expected)?;
            covered.insert(field.to_ascii_lowercase());
        } else {
            return Err(PostPolicyError::Invalid(
                "Malformed policy condition".to_string(),
            ));
        }
    }
    for name in form.keys() {
        if POST_FORM_UNCOVERED_FIELDS.contains(&name.as_str())
            || name.starts_with("x-ignore-")
            || covered.contains(name)
        {
            continue;
        }
        return Err(PostPolicyError::Denied(format!(
            "Invalid according to Policy: Extra input fields: {}",
            name
        )));
    }
    if form.get("bucket").is_some_and(|value| value != bucket) {
        return Err(PostPolicyError::Denied(
            "Form bucket field does not match the request bucket".to_string(),
        ));
    }
    Ok(length_range)
}
