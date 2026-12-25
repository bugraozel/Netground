//! Loopback-only, bearer-authenticated Axum HTTP/SSE transport for `ng-mcp`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures_util::stream::{self, Stream};
use ng_sync::SyncTransport;
use rand::RngExt;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::protocol::{
    handle_jsonrpc_message, jsonrpc_error_response, ERR_INVALID_REQUEST, ERR_PARSE_ERROR,
    MAX_JSONRPC_FRAME_BYTES, MCP_PROTOCOL_VERSION,
};
use crate::router::McpRouter;
use crate::McpError;

const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Configuration for the loopback-only HTTP/SSE MCP server.
#[derive(Clone, Debug)]
pub struct HttpMcpConfig {
    pub bind_addr: SocketAddr,
    pub agent_id: String,
}

/// Bound loopback HTTP/SSE MCP server state returned by [`bind_http_mcp_server`].
pub struct RunningHttpMcp {
    pub addr: SocketAddr,
    pub bearer_token: Zeroizing<String>,
    pub router: Router,
}

struct HttpMcpState<T: SyncTransport> {
    router: Arc<McpRouter<T>>,
    agent_id: Arc<str>,
    expected_token_hash: blake3::Hash,
}

impl<T: SyncTransport> Clone for HttpMcpState<T> {
    fn clone(&self) -> Self {
        Self {
            router: Arc::clone(&self.router),
            agent_id: Arc::clone(&self.agent_id),
            expected_token_hash: self.expected_token_hash,
        }
    }
}

/// Build the bearer-authenticated, DNS-rebinding-hardened Axum [`Router`] for HTTP/SSE MCP.
///
/// Immediately returns `Err(McpError::Protocol(_))` if `config.bind_addr` is not loopback.
/// The generated 32-byte CSPRNG bearer token is returned in [`Zeroizing<String>`]; only its
/// BLAKE3 digest is retained inside router state for constant-time comparison (`blake3::Hash::eq`).
pub fn build_http_mcp_router<T: SyncTransport + 'static>(
    router: Arc<McpRouter<T>>,
    config: HttpMcpConfig,
) -> Result<(Router, Zeroizing<String>), McpError> {
    if !config.bind_addr.ip().is_loopback() {
        return Err(McpError::Protocol(
            "HTTP MCP server must bind to a loopback address (127.0.0.1 or ::1)".to_owned(),
        ));
    }

    let mut raw_token = Zeroizing::new([0u8; 32]);
    rand::rng().fill(&mut *raw_token);
    let bearer_token = Zeroizing::new(hex_encode(&*raw_token));
    let expected_token_hash = blake3::hash(bearer_token.as_bytes());

    let state = HttpMcpState {
        router,
        agent_id: Arc::from(config.agent_id),
        expected_token_hash,
    };

    let axum_router = Router::new()
        .route("/mcp", post(handle_mcp_post::<T>))
        .route("/mcp/sse", get(handle_mcp_sse))
        .layer(DefaultBodyLimit::max(MAX_JSONRPC_FRAME_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_guard::<T>,
        ))
        .with_state(state);

    Ok((axum_router, bearer_token))
}

/// Validate `config.bind_addr` is loopback, construct the router, and bind a [`TcpListener`].
pub async fn bind_http_mcp_server<T: SyncTransport + 'static>(
    router: Arc<McpRouter<T>>,
    config: HttpMcpConfig,
) -> Result<(TcpListener, RunningHttpMcp), McpError> {
    let bind_addr = config.bind_addr;
    let (axum_router, bearer_token) = build_http_mcp_router(router, config)?;
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    Ok((
        listener,
        RunningHttpMcp {
            addr,
            bearer_token,
            router: axum_router,
        },
    ))
}

async fn security_guard<T: SyncTransport + 'static>(
    State(state): State<HttpMcpState<T>>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();
    if !validate_host_header(headers) || !validate_origin_header(headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !validate_bearer_header(headers, state.expected_token_hash) {
        return (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, "Bearer")], "").into_response();
    }
    next.run(req).await
}

async fn handle_mcp_post<T: SyncTransport + 'static>(
    State(state): State<HttpMcpState<T>>,
    body: Bytes,
) -> Response {
    if body.len() > MAX_JSONRPC_FRAME_BYTES {
        let err = jsonrpc_error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "frame exceeds 2 MiB limit",
        );
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            [(CONTENT_TYPE, "application/json")],
            err,
        )
            .into_response();
    }

    let text = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => {
            let err = jsonrpc_error_response(
                Value::Null,
                ERR_PARSE_ERROR,
                "invalid UTF-8 in JSON-RPC request",
            );
            return (StatusCode::OK, [(CONTENT_TYPE, "application/json")], err).into_response();
        }
    };

    match handle_jsonrpc_message(&state.router, &state.agent_id, text).await {
        Some(resp) => (StatusCode::OK, [(CONTENT_TYPE, "application/json")], resp).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn handle_mcp_sse() -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let ready_data = json!({
        "endpoint": "/mcp",
        "protocolVersion": MCP_PROTOCOL_VERSION,
    })
    .to_string();
    let ready = stream::once(async move {
        Ok::<Event, Infallible>(Event::default().event("ready").data(ready_data))
    });
    let combined = stream::select(ready, stream::pending());
    Sse::new(combined).keep_alive(
        KeepAlive::new()
            .interval(SSE_KEEPALIVE_INTERVAL)
            .text("ping"),
    )
}

pub(crate) fn validate_host_header(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(HOST).iter();
    let Some(first) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    first.to_str().is_ok_and(is_allowed_loopback_host_port)
}

pub(crate) fn validate_origin_header(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(ORIGIN).iter();
    let Some(first) = values.next() else {
        return true;
    };
    if values.next().is_some() {
        return false;
    }
    first.to_str().is_ok_and(is_allowed_origin)
}

pub(crate) fn validate_bearer_header(headers: &HeaderMap, expected_hash: blake3::Hash) -> bool {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(first) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let Some(token) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    // `blake3::Hash::eq` performs a constant-time 32-byte digest comparison.
    blake3::hash(token.as_bytes()) == expected_hash
}

fn is_allowed_origin(origin: &str) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    is_allowed_loopback_host_port(authority)
}

fn is_allowed_loopback_host_port(value: &str) -> bool {
    if value.is_empty()
        || value.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\')
        })
    {
        return false;
    }

    if let Some(rest) = value.strip_prefix('[') {
        let Some((host, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if host != "::1" {
            return false;
        }
        return match after_bracket {
            "" => true,
            s => s.strip_prefix(':').is_some_and(is_valid_port),
        };
    }

    let (host, port) = match value.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (value, None),
    };
    let host_ok = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1";
    let port_ok = port.is_none_or(is_valid_port);
    host_ok && port_ok
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_host_and_origin_validation_blocks_rebinding_tricks() {
        for good_host in [
            "127.0.0.1",
            "127.0.0.1:3000",
            "localhost",
            "LOCALHOST:8080",
            "[::1]",
            "[::1]:65535",
        ] {
            assert!(
                is_allowed_loopback_host_port(good_host),
                "expected loopback host {good_host:?} to be allowed"
            );
        }

        for bad_host in [
            "",
            "evil.example",
            "localhost.evil.com",
            "127.0.0.1.evil.com",
            "127.0.0.2:3000",
            "[::2]:3000",
            "[::1]:0",
            "localhost:0",
            "localhost:99999",
            "localhost:+80",
            "localhost:",
            "localhost:80:80",
            "127.0.0.1@evil.com",
            "localhost/path",
            "localhost?q=1",
        ] {
            assert!(
                !is_allowed_loopback_host_port(bad_host),
                "expected host {bad_host:?} to be rejected"
            );
        }

        for good_origin in [
            "http://127.0.0.1",
            "http://127.0.0.1:41234",
            "https://localhost:3000",
            "http://[::1]:3000",
            "HTTPS://[::1]",
        ] {
            assert!(
                is_allowed_origin(good_origin),
                "expected origin {good_origin:?} to be allowed"
            );
        }

        for bad_origin in [
            "null",
            "https://evil.example",
            "http://localhost.evil.com",
            "http://127.0.0.1.nip.io:8080",
            "http://127.0.0.1:3000@evil.com",
            "http://127.0.0.1:3000/",
            "http://127.0.0.1:3000/mcp",
            "ftp://127.0.0.1:21",
            "http://localhost:0",
        ] {
            assert!(
                !is_allowed_origin(bad_origin),
                "expected origin {bad_origin:?} to be rejected"
            );
        }
    }
}
