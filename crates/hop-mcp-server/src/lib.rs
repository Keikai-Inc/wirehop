//! The MCP server shell, shared by `hop mcp` and Slade's `slade mcp`.
//!
//! A caller supplies its tools as a [`Tools`] implementation; this crate
//! speaks the protocol: newline-delimited JSON-RPC 2.0 on stdin/stdout (or any
//! reader/writer pair, for tests), `initialize`, `tools/list`, `tools/call`,
//! `ping`, and notifications. Logs go to tracing, never to stdout, which
//! carries only protocol frames.

pub mod protocol;

use std::future::Future;

use anyhow::{Context, Result};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::protocol::*;

/// The tools a server offers.
pub trait Tools {
    /// Every tool, for `tools/list`.
    fn list_tools(&self) -> Vec<ToolDefinition>;
    /// Run one tool. Failures the model should see are a [`ToolCallResult`]
    /// with `is_error`, not a protocol error.
    fn call_tool(&self, name: &str, args: Value) -> impl Future<Output = ToolCallResult>;
}

/// Who the server says it is in `initialize`.
#[derive(Debug, Clone)]
pub struct Identity {
    pub name: String,
    pub version: String,
    /// Optional usage notes for the client's model.
    pub instructions: Option<String>,
}

impl Identity {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self { name: name.into(), version: version.into(), instructions: None }
    }

    pub fn with_instructions(mut self, text: impl Into<String>) -> Self {
        self.instructions = Some(text.into());
        self
    }
}

/// Serve on stdin/stdout until stdin closes.
pub async fn run_stdio<T: Tools>(tools: &T, who: &Identity) -> Result<()> {
    serve(tools, who, BufReader::new(tokio::io::stdin()), tokio::io::stdout()).await
}

/// Serve one client: read requests from `reader`, one JSON object per line,
/// and write each response as one line to `writer`, until `reader` ends.
pub async fn serve<T, R, W>(tools: &T, who: &Identity, mut reader: R, mut writer: W) -> Result<()>
where
    T: Tools,
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    tracing::info!("MCP server ready, waiting for requests");
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.context("Failed to read a request")?;
        if n == 0 {
            tracing::info!("input closed, shutting down");
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(request) => dispatch(tools, who, request).await,
            Err(e) => Some(JsonRpcResponse::error(None, PARSE_ERROR, format!("Parse error: {e}"))),
        };
        // Notifications (no id) get no response.
        if let Some(resp) = response {
            let mut json = serde_json::to_string(&resp).context("Failed to serialize response")?;
            json.push('\n');
            writer.write_all(json.as_bytes()).await.context("Failed to write a response")?;
            writer.flush().await.context("Failed to flush")?;
        }
    }
}

/// Answer one request; `None` for a notification.
pub async fn dispatch<T: Tools>(tools: &T, who: &Identity, request: JsonRpcRequest) -> Option<JsonRpcResponse> {
    let Some(id) = request.id.clone() else {
        match request.method.as_str() {
            "notifications/initialized" => tracing::info!("Client initialized"),
            "notifications/cancelled" => tracing::debug!("Client cancelled request"),
            other => tracing::debug!("Unknown notification: {other}"),
        }
        return None;
    };
    let id = Some(id);
    Some(match request.method.as_str() {
        "initialize" => initialize(id, who, request.params.as_ref()),
        "tools/list" => to_response(id, &ToolsListResult { tools: tools.list_tools() }),
        "tools/call" => tools_call(tools, id, request.params).await,
        "ping" => JsonRpcResponse::success(id, serde_json::json!({})),
        method => {
            tracing::warn!("Unknown method: {method}");
            JsonRpcResponse::error(id, METHOD_NOT_FOUND, format!("Method not found: {method}"))
        }
    })
}

fn initialize(id: Option<Value>, who: &Identity, params: Option<&Value>) -> JsonRpcResponse {
    let asked = params.and_then(|p| p.get("protocolVersion")).and_then(Value::as_str);
    let version = match asked {
        None => DEFAULT_PROTOCOL_VERSION,
        Some(v) => PROTOCOL_VERSIONS.iter().copied().find(|s| *s == v).unwrap_or(PROTOCOL_VERSIONS[PROTOCOL_VERSIONS.len() - 1]),
    };
    let result = InitializeResult {
        protocol_version: version.into(),
        capabilities: ServerCapabilities { tools: ToolsCapability {} },
        server_info: ServerInfo { name: who.name.clone(), version: who.version.clone() },
        instructions: who.instructions.clone(),
    };
    to_response(id, &result)
}

async fn tools_call<T: Tools>(tools: &T, id: Option<Value>, params: Option<Value>) -> JsonRpcResponse {
    let Some(params) = params else {
        return JsonRpcResponse::error(id, INVALID_PARAMS, "Missing params");
    };
    let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
        return JsonRpcResponse::error(id, INVALID_PARAMS, "Missing tool name");
    };
    let arguments = params.get("arguments").cloned().unwrap_or(serde_json::json!({}));
    tracing::info!("tools/call: {name}");
    let result = tools.call_tool(name, arguments).await;
    to_response(id, &result)
}

fn to_response<S: serde::Serialize>(id: Option<Value>, v: &S) -> JsonRpcResponse {
    match serde_json::to_value(v) {
        Ok(v) => JsonRpcResponse::success(id, v),
        Err(e) => JsonRpcResponse::error(id, INTERNAL_ERROR, format!("serialize error: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo;

    impl Tools for Echo {
        fn list_tools(&self) -> Vec<ToolDefinition> {
            vec![ToolDefinition { name: "echo".into(), description: "Echo".into(), input_schema: serde_json::json!({ "type": "object" }) }]
        }

        async fn call_tool(&self, name: &str, args: Value) -> ToolCallResult {
            match name {
                "echo" => ToolCallResult::text(args.to_string()),
                _ => ToolCallResult::error(format!("Unknown tool: {name}")),
            }
        }
    }

    fn req(id: Option<i64>, method: &str, params: Option<Value>) -> JsonRpcRequest {
        JsonRpcRequest { jsonrpc: "2.0".into(), id: id.map(Value::from), method: method.into(), params }
    }

    #[tokio::test]
    async fn initialize_negotiates_the_version() {
        let who = Identity::new("t", "1").with_instructions("use echo");
        let r = dispatch(&Echo, &who, req(Some(1), "initialize", Some(serde_json::json!({})))).await.unwrap().result.unwrap();
        assert_eq!(r["protocolVersion"], DEFAULT_PROTOCOL_VERSION);
        assert_eq!(r["serverInfo"]["name"], "t");
        assert_eq!(r["instructions"], "use echo");
        assert!(r["capabilities"]["tools"].is_object());
        let asked = serde_json::json!({ "protocolVersion": "2025-03-26" });
        let r = dispatch(&Echo, &who, req(Some(2), "initialize", Some(asked))).await.unwrap().result.unwrap();
        assert_eq!(r["protocolVersion"], "2025-03-26");
        let asked = serde_json::json!({ "protocolVersion": "2099-01-01" });
        let r = dispatch(&Echo, &who, req(Some(3), "initialize", Some(asked))).await.unwrap().result.unwrap();
        assert_eq!(r["protocolVersion"], "2025-06-18");
        let r = dispatch(&Echo, &Identity::new("t", "1"), req(Some(4), "initialize", None)).await.unwrap().result.unwrap();
        assert!(r.get("instructions").is_none());
    }

    #[tokio::test]
    async fn serve_answers_requests_and_skips_notifications() {
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "",
            "not json",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"a":1}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope"}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call"}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"resources/list"}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#,
        ]
        .join("\n");
        let mut out = Vec::new();
        serve(&Echo, &Identity::new("t", "1"), input.as_bytes(), &mut out).await.unwrap();
        let lines: Vec<Value> = String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines.len(), 8, "{lines:?}");
        assert_eq!(lines[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(lines[1]["error"]["code"], PARSE_ERROR);
        assert_eq!(lines[2]["result"]["tools"][0]["name"], "echo");
        assert_eq!(lines[3]["result"]["content"][0]["text"], r#"{"a":1}"#);
        assert_eq!(lines[4]["result"]["isError"], true);
        assert_eq!(lines[5]["error"]["code"], INVALID_PARAMS);
        assert_eq!(lines[6]["error"]["code"], METHOD_NOT_FOUND);
        assert_eq!(lines[7]["id"], 7);
    }
}
