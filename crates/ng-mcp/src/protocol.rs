//! JSON-RPC 2.0 & MCP (`2025-03-26`) protocol schemas and dispatcher.

use ng_sync::SyncTransport;
use serde_json::{json, Map, Value};

use crate::router::McpRouter;
use crate::McpError;

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Maximum permitted byte length for a single JSON-RPC 2.0 request frame (2 MiB).
pub const MAX_JSONRPC_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Server implementation version reported in `initialize.serverInfo`.
pub const MCP_VERSION: &str = env!("CARGO_PKG_VERSION");

const MCP_SERVER_NAME: &str = "netground-mcp";

pub(crate) const ERR_PARSE_ERROR: i64 = -32700;
pub(crate) const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL_ERROR: i64 = -32603;
const ERR_ACCESS_DENIED: i64 = -32001;
const ERR_APPROVAL_DENIED: i64 = -32002;

/// Handle a single raw JSON-RPC 2.0 frame against [`McpRouter`].
///
/// Returns `None` for valid JSON-RPC 2.0 notifications (objects without an `"id"` member),
/// and `Some(json)` containing a serialized JSON-RPC 2.0 success or error response otherwise.
pub async fn handle_jsonrpc_message<T: SyncTransport>(
    router: &McpRouter<T>,
    agent_id: &str,
    raw_line: &str,
) -> Option<String> {
    if raw_line.len() > MAX_JSONRPC_FRAME_BYTES {
        return Some(jsonrpc_error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "frame exceeds 2 MiB limit",
        ));
    }

    let value: Value = match serde_json::from_str(raw_line) {
        Ok(v) => v,
        Err(err) => {
            return Some(jsonrpc_error_response(
                Value::Null,
                ERR_PARSE_ERROR,
                format!("parse error: {err}"),
            ));
        }
    };

    let Some(obj) = value.as_object() else {
        return Some(jsonrpc_error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "invalid request: expected JSON object",
        ));
    };

    let id = match parse_request_id(obj) {
        Ok(id) => id,
        Err(msg) => {
            return Some(jsonrpc_error_response(
                Value::Null,
                ERR_INVALID_REQUEST,
                msg,
            ));
        }
    };
    let response_id = id.clone().unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error_response(
            response_id,
            ERR_INVALID_REQUEST,
            "invalid request: 'jsonrpc' must be \"2.0\"",
        ));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error_response(
            response_id,
            ERR_INVALID_REQUEST,
            "invalid request: missing or non-string 'method'",
        ));
    };
    if method.is_empty() {
        return Some(jsonrpc_error_response(
            response_id,
            ERR_INVALID_REQUEST,
            "invalid request: 'method' must not be empty",
        ));
    }

    // Notifications carry no "id" member and must not emit a response.
    let req_id = id?;

    let params = obj.get("params");
    match dispatch_request(router, agent_id, method, params).await {
        Ok(result) => Some(jsonrpc_ok_response(req_id, result)),
        Err((code, message)) => Some(jsonrpc_error_response(req_id, code, message)),
    }
}

pub(crate) fn jsonrpc_error_response(id: Value, code: i64, message: impl Into<String>) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
    .to_string()
}

fn jsonrpc_ok_response(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
    .to_string()
}

fn parse_request_id(obj: &Map<String, Value>) -> Result<Option<Value>, &'static str> {
    let Some(raw_id) = obj.get("id") else {
        return Ok(None);
    };
    match raw_id {
        Value::String(_) | Value::Number(_) => Ok(Some(raw_id.clone())),
        _ => Err("invalid request: 'id' must be a string or number"),
    }
}

async fn dispatch_request<T: SyncTransport>(
    router: &McpRouter<T>,
    agent_id: &str,
    method: &str,
    params: Option<&Value>,
) -> Result<Value, (i64, String)> {
    match method {
        "initialize" => {
            if let Some(p) = params {
                if !p.is_object() && !p.is_null() {
                    return Err((
                        ERR_INVALID_PARAMS,
                        "invalid params: 'initialize' expects an object".to_owned(),
                    ));
                }
            }
            Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {},
                    "resources": {}
                },
                "serverInfo": {
                    "name": MCP_SERVER_NAME,
                    "version": MCP_VERSION
                }
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => {
            let tools: Vec<Value> = router
                .list_tools()
                .into_iter()
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "description": tool.description,
                        "inputSchema": tool.input_schema,
                    })
                })
                .collect();
            Ok(json!({ "tools": tools }))
        }
        "tools/call" => {
            let obj = expect_params_object(params)?;
            let name = expect_non_empty_string_param(obj, "name")?;
            let arguments = match obj.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v @ Value::Object(_)) => v.clone(),
                Some(_) => {
                    return Err((
                        ERR_INVALID_PARAMS,
                        "invalid params: 'arguments' must be an object".to_owned(),
                    ));
                }
            };
            let val = router
                .call_tool(agent_id, name, arguments)
                .await
                .map_err(map_mcp_error)?;
            let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
            Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": val,
                "isError": false
            }))
        }
        "resources/list" => {
            let resources: Vec<Value> = router
                .list_resources(agent_id)
                .map_err(map_mcp_error)?
                .into_iter()
                .map(|res| {
                    json!({
                        "uri": res.uri,
                        "name": res.name,
                        "description": res.description,
                        "mimeType": res.mime_type,
                    })
                })
                .collect();
            Ok(json!({ "resources": resources }))
        }
        "resources/templates/list" => {
            let templates: Vec<Value> = router
                .list_resource_templates()
                .into_iter()
                .map(|tpl| {
                    json!({
                        "uriTemplate": tpl.uri_template,
                        "name": tpl.name,
                        "description": tpl.description,
                        "mimeType": tpl.mime_type,
                    })
                })
                .collect();
            Ok(json!({ "resourceTemplates": templates }))
        }
        "resources/read" => {
            let obj = expect_params_object(params)?;
            let uri = expect_non_empty_string_param(obj, "uri")?;
            let val = router
                .read_resource(agent_id, uri)
                .await
                .map_err(map_mcp_error)?;
            let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": text
                }]
            }))
        }
        other => Err((ERR_METHOD_NOT_FOUND, format!("method not found: {other}"))),
    }
}

fn expect_params_object(params: Option<&Value>) -> Result<&Map<String, Value>, (i64, String)> {
    match params.and_then(Value::as_object) {
        Some(obj) => Ok(obj),
        None => Err((
            ERR_INVALID_PARAMS,
            "invalid params: expected JSON object".to_owned(),
        )),
    }
}

fn expect_non_empty_string_param<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a str, (i64, String)> {
    match obj.get(field).and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() => Ok(s),
        _ => Err((
            ERR_INVALID_PARAMS,
            format!("invalid params: missing or empty string '{field}'"),
        )),
    }
}

fn is_internal_task_error(msg: &str) -> bool {
    const INTERNAL_PREFIXES: &[&str] = &[
        "diff task failed: ",
        "commit task failed: ",
        "status task failed: ",
        "policy task failed: ",
        "audit task failed: ",
        "audit verification task failed: ",
    ];
    INTERNAL_PREFIXES
        .iter()
        .any(|prefix| msg.starts_with(prefix))
}

fn map_mcp_error(err: McpError) -> (i64, String) {
    let message = err.to_string();
    let code = match err {
        McpError::AccessDenied(_) | McpError::InvalidPolicy(_) => ERR_ACCESS_DENIED,
        McpError::ApprovalDenied => ERR_APPROVAL_DENIED,
        McpError::Protocol(ref inner) if !is_internal_task_error(inner) => ERR_INVALID_PARAMS,
        _ => ERR_INTERNAL_ERROR,
    };
    (code, message)
}
