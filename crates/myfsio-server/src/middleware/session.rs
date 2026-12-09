use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use cookie::{time::Duration as CookieDuration, Cookie, SameSite};
use parking_lot::Mutex;

use crate::session::{
    csrf_tokens_match, SessionData, SessionStore, CSRF_FIELD_NAME, CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
};

#[derive(Clone)]
pub struct SessionLayerState {
    pub store: Arc<SessionStore>,
    pub secure: bool,
    pub ttl: Duration,
}

#[derive(Clone)]
pub struct SessionHandle {
    pub id: String,
    inner: Arc<Mutex<SessionData>>,
    dirty: Arc<Mutex<bool>>,
    authoritative: Arc<Mutex<bool>>,
    rotated_id: Arc<Mutex<Option<String>>>,
    destroy_old: Arc<Mutex<Option<String>>>,
}

impl SessionHandle {
    pub fn new(id: String, data: SessionData) -> Self {
        Self {
            id,
            inner: Arc::new(Mutex::new(data)),
            dirty: Arc::new(Mutex::new(false)),
            authoritative: Arc::new(Mutex::new(false)),
            rotated_id: Arc::new(Mutex::new(None)),
            destroy_old: Arc::new(Mutex::new(None)),
        }
    }

    pub fn read<R>(&self, f: impl FnOnce(&SessionData) -> R) -> R {
        let guard = self.inner.lock();
        f(&guard)
    }

    pub fn write<R>(&self, f: impl FnOnce(&mut SessionData) -> R) -> R {
        let mut guard = self.inner.lock();
        let out = f(&mut guard);
        *self.dirty.lock() = true;
        out
    }

    pub fn snapshot(&self) -> SessionData {
        self.inner.lock().clone()
    }

    pub fn is_dirty(&self) -> bool {
        *self.dirty.lock()
    }

    pub fn write_authoritative<R>(&self, f: impl FnOnce(&mut SessionData) -> R) -> R {
        let out = self.write(f);
        *self.authoritative.lock() = true;
        out
    }

    pub fn is_authoritative(&self) -> bool {
        *self.authoritative.lock()
    }

    pub fn rotate_id(&self) {
        let new_id = crate::session::generate_token(32);
        *self.destroy_old.lock() = Some(self.id.clone());
        *self.rotated_id.lock() = Some(new_id);
        *self.dirty.lock() = true;
    }

    pub(crate) fn take_rotated_id(&self) -> Option<String> {
        self.rotated_id.lock().take()
    }

    pub(crate) fn take_destroy_old(&self) -> Option<String> {
        self.destroy_old.lock().take()
    }
}

pub async fn session_layer(
    State(state): State<SessionLayerState>,
    mut req: Request,
    next: Next,
) -> Response {
    let cookie_id = extract_session_cookie(&req);

    let stored = cookie_id.and_then(|id| state.store.get(&id).map(|data| (id.clone(), data)));
    let was_stored = stored.is_some();
    let (session_id, session_data) = stored.unwrap_or_else(|| state.store.ephemeral());

    let handle = SessionHandle::new(session_id.clone(), session_data);
    req.extensions_mut().insert(handle.clone());

    let mut resp = next.run(req).await;

    let rotated = handle.take_rotated_id();
    let destroy_old = handle.take_destroy_old();

    let effective_id = rotated.unwrap_or_else(|| handle.id.clone());
    let dirty = handle.is_dirty();

    if dirty {
        if handle.is_authoritative() {
            state
                .store
                .save_authoritative(&effective_id, handle.snapshot());
        } else if !state.store.save(&effective_id, handle.snapshot()) {
            tracing::debug!(
                "Discarded a stale session write for {}; a newer request already saved it",
                effective_id
            );
        }
    }

    if let Some(old) = destroy_old {
        state.store.destroy(&old);
    }

    if was_stored || dirty {
        let cookie = build_session_cookie(&effective_id, state.secure, state.ttl);
        if let Ok(value) = HeaderValue::from_str(&cookie.to_string()) {
            resp.headers_mut().append(header::SET_COOKIE, value);
        }
    }

    resp
}

pub async fn csrf_layer(
    State(state): State<crate::state::AppState>,
    req: Request,
    next: Next,
) -> Response {
    const CSRF_HEADER_ALIAS: &str = "x-csrftoken";

    let method = req.method().clone();
    let needs_check = matches!(
        method,
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE
    );

    if !needs_check {
        return next.run(req).await;
    }

    let is_ui = req.uri().path().starts_with("/ui/")
        || req.uri().path() == "/ui"
        || req.uri().path() == "/login"
        || req.uri().path() == "/logout";
    if !is_ui {
        return next.run(req).await;
    }

    let handle = match req.extensions().get::<SessionHandle>() {
        Some(h) => h.clone(),
        None => return (StatusCode::FORBIDDEN, "Missing session").into_response(),
    };

    let expected = handle.read(|s| s.csrf_token.clone());

    let header_token = req
        .headers()
        .get(CSRF_HEADER_NAME)
        .or_else(|| req.headers().get(CSRF_HEADER_ALIAS))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    if let Some(token) = header_token.as_deref() {
        if csrf_tokens_match(&expected, token) {
            return next.run(req).await;
        }
    }

    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    const NON_MULTIPART_BODY_LIMIT: usize = 1 << 20;
    const MULTIPART_PREFIX_LIMIT: usize = 256 * 1024;

    let is_multipart = content_type.starts_with("multipart/form-data");
    let is_form = content_type.starts_with("application/x-www-form-urlencoded");
    let is_json = content_type.starts_with("application/json");

    let (parts, body) = req.into_parts();

    let mismatch_response = |parts: &axum::http::request::Parts,
                             handle: SessionHandle,
                             state: crate::state::AppState,
                             content_type: &str,
                             expected_len: usize,
                             header_present: bool|
     -> Response {
        tracing::warn!(
            path = %parts.uri.path(),
            content_type = %content_type,
            expected_len = expected_len,
            header_present = header_present,
            "CSRF token mismatch"
        );
        let accept = parts
            .headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let is_form_submit = content_type.starts_with("application/x-www-form-urlencoded")
            || content_type.starts_with("multipart/form-data");
        let wants_json =
            accept.contains("application/json") || content_type.starts_with("application/json");
        if is_form_submit && !wants_json {
            let ctx = crate::handlers::ui::base_context(&handle, None);
            let mut resp = crate::handlers::ui::render(&state, "csrf_error.html", &ctx);
            *resp.status_mut() = StatusCode::FORBIDDEN;
            return resp;
        }
        let mut resp = (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"Invalid CSRF token. Send it via the X-CSRF-Token header or a csrf_token field in the form/JSON body."}"#,
        )
            .into_response();
        *resp.status_mut() = StatusCode::FORBIDDEN;
        resp
    };

    if is_multipart {
        use futures::StreamExt;
        use http_body_util::BodyStream;

        let mut frames = BodyStream::new(body);
        let mut prefix_chunks: Vec<bytes::Bytes> = Vec::new();
        let mut prefix_buf: Vec<u8> = Vec::with_capacity(8192);
        let mut found_token: Option<String> = None;
        let mut prefix_eof = false;

        while prefix_buf.len() < MULTIPART_PREFIX_LIMIT {
            match frames.next().await {
                Some(Ok(frame)) => {
                    let data = frame.into_data().unwrap_or_default();
                    if data.is_empty() {
                        continue;
                    }
                    prefix_buf.extend_from_slice(&data);
                    prefix_chunks.push(data);
                    if let Some(token) = extract_multipart_token(&content_type, &prefix_buf) {
                        found_token = Some(token);
                        break;
                    }
                }
                Some(Err(_)) => {
                    return (StatusCode::BAD_REQUEST, "Body read failed").into_response();
                }
                None => {
                    prefix_eof = true;
                    break;
                }
            }
        }

        let valid = found_token
            .as_deref()
            .map(|t| csrf_tokens_match(&expected, t))
            .unwrap_or(false);

        if !valid {
            return mismatch_response(
                &parts,
                handle.clone(),
                state.clone(),
                &content_type,
                expected.len(),
                header_token.is_some(),
            );
        }

        let prefix_stream = futures::stream::iter(
            prefix_chunks
                .into_iter()
                .map(Ok::<bytes::Bytes, std::io::Error>),
        );
        let new_body = if prefix_eof {
            axum::body::Body::from_stream(prefix_stream)
        } else {
            let rest_stream = frames.map(|res| {
                res.map(|frame| frame.into_data().unwrap_or_default())
                    .map_err(std::io::Error::other)
            });
            axum::body::Body::from_stream(prefix_stream.chain(rest_stream))
        };
        let req = Request::from_parts(parts, new_body);
        return next.run(req).await;
    }

    let bytes = match axum::body::to_bytes(body, NON_MULTIPART_BODY_LIMIT).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                [(header::CONTENT_TYPE, "application/json")],
                r#"{"error":"CSRF token must be sent in the X-CSRF-Token header for large requests."}"#,
            )
                .into_response();
        }
    };

    let form_token = if is_form {
        extract_form_token(&bytes)
    } else if is_json {
        extract_json_token(&bytes)
    } else {
        None
    };

    if let Some(token) = form_token {
        if csrf_tokens_match(&expected, &token) {
            let req = Request::from_parts(parts, axum::body::Body::from(bytes));
            return next.run(req).await;
        }
    }

    mismatch_response(
        &parts,
        handle,
        state,
        &content_type,
        expected.len(),
        header_token.is_some(),
    )
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn headers_match_csrf_field(header_bytes: &[u8]) -> bool {
    let Ok(headers_text) = std::str::from_utf8(header_bytes) else {
        return false;
    };
    for line in headers_text.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        for param in value.split(';') {
            let Some((k, v)) = param.trim().split_once('=') else {
                continue;
            };
            if k.trim().eq_ignore_ascii_case("name") {
                let unquoted = v.trim().trim_matches('"');
                if unquoted == CSRF_FIELD_NAME {
                    return true;
                }
            }
        }
    }
    false
}

fn extract_multipart_token(content_type: &str, body: &[u8]) -> Option<String> {
    let boundary = multer::parse_boundary(content_type).ok()?;
    let dash_boundary = format!("--{}", boundary).into_bytes();
    let crlf_boundary = format!("\r\n--{}", boundary).into_bytes();

    let mut pos = if body.starts_with(&dash_boundary) {
        dash_boundary.len()
    } else {
        let idx = find_subslice(body, &crlf_boundary)?;
        idx + crlf_boundary.len()
    };

    loop {
        if body[pos..].starts_with(b"--") {
            return None;
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else {
            let rel = find_subslice(&body[pos..], &crlf_boundary)?;
            pos += rel + crlf_boundary.len();
            continue;
        }

        let header_end_rel = find_subslice(&body[pos..], b"\r\n\r\n")?;
        let header_bytes = &body[pos..pos + header_end_rel];
        let value_start = pos + header_end_rel + 4;

        let next_rel = find_subslice(&body[value_start..], &crlf_boundary)?;
        let value_bytes = &body[value_start..value_start + next_rel];

        if headers_match_csrf_field(header_bytes) {
            let token = std::str::from_utf8(value_bytes).ok()?;
            return Some(token.trim().to_string());
        }

        pos = value_start + next_rel + crlf_boundary.len();
    }
}

fn extract_session_cookie(req: &Request) -> Option<String> {
    for value in req.headers().get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Ok(cookie) = Cookie::parse(pair.trim().to_string()) {
                if cookie.name() == SESSION_COOKIE_NAME {
                    return Some(cookie.value().to_string());
                }
            }
        }
    }
    None
}

fn build_session_cookie(id: &str, secure: bool, ttl: Duration) -> Cookie<'static> {
    let mut cookie = Cookie::new(SESSION_COOKIE_NAME, id.to_string());
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_secure(secure);
    cookie.set_path("/");
    let secs = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
    cookie.set_max_age(CookieDuration::seconds(secs));
    cookie
}

fn extract_json_token(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    value
        .get(CSRF_FIELD_NAME)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn extract_form_token(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let prefix = format!("{}=", CSRF_FIELD_NAME);
    for pair in text.split('&') {
        if let Some(rest) = pair.strip_prefix(&prefix) {
            return urldecode(rest);
        }
    }
    None
}

fn urldecode(s: &str) -> Option<String> {
    percent_encoding::percent_decode_str(&s.replace('+', " "))
        .decode_utf8()
        .ok()
        .map(|c| c.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_multipart_token_handles_binary_bytes_in_first_frame() {
        let content_type = "multipart/form-data; boundary=BOUND123";
        let mut frame = Vec::new();
        frame.extend_from_slice(
            b"--BOUND123\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\ntok-abc-123\r\n--BOUND123\r\nContent-Disposition: form-data; name=\"file\"; filename=\"pic.png\"\r\nContent-Type: image/png\r\n\r\n",
        );
        frame.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0xFE]);

        assert_eq!(
            extract_multipart_token(content_type, &frame).as_deref(),
            Some("tok-abc-123")
        );
    }

    #[test]
    fn extract_multipart_token_skips_leading_binary_part_and_spoofed_payload() {
        let content_type = "multipart/form-data; boundary=BOUND456";
        let mut body = Vec::new();
        body.extend_from_slice(
            b"--BOUND456\r\nContent-Disposition: form-data; name=\"file\"; filename=\"bin.dat\"\r\n\r\n",
        );
        body.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x80]);
        body.extend_from_slice(b"name=\"csrf_token\"\r\n\r\nspoofed");
        body.extend_from_slice(
            b"\r\n--BOUND456\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\nreal-token\r\n--BOUND456--\r\n",
        );

        assert_eq!(
            extract_multipart_token(content_type, &body).as_deref(),
            Some("real-token")
        );
    }

    #[test]
    fn extract_multipart_token_waits_for_closing_boundary() {
        let content_type = "multipart/form-data; boundary=BOUND789";
        let partial =
            b"--BOUND789\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\npart";
        assert_eq!(extract_multipart_token(content_type, partial), None);

        let mut complete = partial.to_vec();
        complete.extend_from_slice(b"ial-token\r\n--BOUND789--\r\n");
        assert_eq!(
            extract_multipart_token(content_type, &complete).as_deref(),
            Some("partial-token")
        );
    }

    #[test]
    fn extract_session_cookie_scans_all_cookie_headers() {
        let req = Request::builder()
            .uri("/ui")
            .header(header::COOKIE, "theme=dark")
            .header(
                header::COOKIE,
                HeaderValue::from_bytes(b"bad=\xff").unwrap(),
            )
            .header(
                header::COOKIE,
                format!("other=1; {}=sess-xyz", SESSION_COOKIE_NAME),
            )
            .body(axum::body::Body::empty())
            .unwrap();

        assert_eq!(extract_session_cookie(&req).as_deref(), Some("sess-xyz"));
    }
}
