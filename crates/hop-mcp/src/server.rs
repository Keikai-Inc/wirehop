//! MCP stdio server: hop's tools behind the shared server shell
//! (`hop-mcp-server`), which reads newline-delimited JSON-RPC 2.0 from stdin
//! and writes responses to stdout. All tracing/logging goes to stderr.

use anyhow::Result;
use hop_mcp_server::{Identity, Tools};

use crate::protocol::*;
use crate::tools::ToolRegistry;

impl Tools for ToolRegistry {
    fn list_tools(&self) -> Vec<ToolDefinition> {
        ToolRegistry::list_tools(self)
    }

    async fn call_tool(&self, name: &str, args: serde_json::Value) -> ToolCallResult {
        ToolRegistry::call_tool(self, name, args).await
    }
}

/// How `hop mcp` introduces itself.
pub fn identity() -> Identity {
    Identity::new("hop-mcp", env!("CARGO_PKG_VERSION"))
}

/// Run the MCP server, reading from stdin and writing to stdout.
pub async fn run(registry: &ToolRegistry) -> Result<()> {
    hop_mcp_server::run_stdio(registry, &identity()).await
}

#[cfg(test)]
async fn dispatch(registry: &ToolRegistry, request: JsonRpcRequest) -> Option<JsonRpcResponse> {
    hop_mcp_server::dispatch(registry, &identity(), request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::local::LocalBackend;
    use crate::backend::BoxedBackend;

    fn test_registry() -> ToolRegistry {
        let backend: BoxedBackend = std::sync::Arc::new(LocalBackend::new(
            std::path::PathBuf::from("/tmp/hop-mcp-test"),
        ));
        ToolRegistry::new(backend)
    }

    #[tokio::test]
    async fn dispatch_initialize() {
        let registry = test_registry();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(serde_json::json!(1)),
            method: "initialize".into(),
            params: Some(serde_json::json!({})),
        };
        let resp = dispatch(&registry, req).await.unwrap();
        assert!(resp.result.is_some());
        let result = resp.result.unwrap();
        assert_eq!(result["protocolVersion"], "2024-11-05");
        assert_eq!(result["serverInfo"]["name"], "hop-mcp");
    }

    #[tokio::test]
    async fn dispatch_tools_list() {
        let registry = test_registry();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(serde_json::json!(2)),
            method: "tools/list".into(),
            params: None,
        };
        let resp = dispatch(&registry, req).await.unwrap();
        assert!(resp.result.is_some());
        let result = resp.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0]["name"], "hop_exec");
        assert_eq!(tools[1]["name"], "hop_skills");
    }

    #[tokio::test]
    async fn dispatch_unknown_method() {
        let registry = test_registry();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(serde_json::json!(3)),
            method: "nonexistent".into(),
            params: None,
        };
        let resp = dispatch(&registry, req).await.unwrap();
        assert!(resp.error.is_some());
        assert_eq!(resp.error.unwrap().code, METHOD_NOT_FOUND);
    }

    #[tokio::test]
    async fn dispatch_notification_no_response() {
        let registry = test_registry();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: None,
            method: "notifications/initialized".into(),
            params: None,
        };
        let resp = dispatch(&registry, req).await;
        assert!(resp.is_none());
    }

    #[tokio::test]
    async fn dispatch_tools_call_skills() {
        let registry = test_registry();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(serde_json::json!(4)),
            method: "tools/call".into(),
            params: Some(serde_json::json!({
                "name": "hop_skills",
                "arguments": {}
            })),
        };
        let resp = dispatch(&registry, req).await.unwrap();
        assert!(resp.result.is_some());
        let result = resp.result.unwrap();
        assert!(result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Categories"));
    }
}
