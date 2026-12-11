//! Tool registry and dispatch for MCP tools.

pub mod hop_cron;
pub mod hop_data;
pub mod hop_exec;
pub mod hop_skills;

use serde_json::Value;

use hop_core::datastore::Datastore;

use crate::backend::BoxedBackend;
use crate::js::JsRuntime;
use crate::protocol::{ToolCallResult, ToolDefinition};
use crate::skills::SkillStore;

/// Central tool dispatcher.
pub struct ToolRegistry {
    skill_store: SkillStore,
    js_runtime: JsRuntime,
    backend: BoxedBackend,
    datastore: Option<Datastore>,
    audit_dir: Option<std::path::PathBuf>,
}

impl ToolRegistry {
    pub fn new(backend: BoxedBackend) -> Self {
        let mut js_runtime = JsRuntime::new();
        // When the daemon runs as root, set the default user for hop.local()
        // so MCP tool invocations drop privileges instead of running as root.
        if let Some(user) = hop_core::unix_user::default_creator_username() {
            js_runtime.set_run_as_user(user);
        }
        Self {
            skill_store: SkillStore::new(),
            js_runtime,
            backend,
            datastore: None,
            audit_dir: None,
        }
    }

    /// Enable secret-scrubbed MCP tool audit logging (`mcp_audit.jsonl`) in `dir`.
    pub fn with_audit_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.audit_dir = Some(dir);
        self
    }

    /// Set the datastore for data/cron tools and JS bindings.
    pub fn with_datastore(mut self, datastore: Datastore) -> Self {
        self.js_runtime.set_datastore(datastore.clone());
        self.datastore = Some(datastore);
        self
    }

    /// Return all tool definitions for tools/list.
    pub fn list_tools(&self) -> Vec<ToolDefinition> {
        let mut tools = vec![
            hop_exec::tool_definition(),
            hop_skills::tool_definition(),
        ];
        if self.datastore.is_some() {
            tools.push(hop_data::tool_definition());
            tools.push(hop_cron::tool_definition());
        }
        tools
    }

    /// Dispatch a tool call, recording a secret-scrubbed audit entry when configured.
    pub async fn call_tool(&self, name: &str, args: Value) -> ToolCallResult {
        let started = std::time::Instant::now();
        let host = args
            .get("host")
            .and_then(|v| v.as_str())
            .map(String::from);
        let result = match name {
            "hop_exec" => hop_exec::call(&self.js_runtime, &self.backend, args.clone()).await,
            "hop_skills" => hop_skills::call(&self.skill_store, args.clone()),
            "hop_data" => match &self.datastore {
                Some(ds) => hop_data::call(ds, args.clone()),
                None => ToolCallResult::error("Datastore not available. Start hop in host mode to enable data storage."),
            },
            "hop_cron" => match &self.datastore {
                Some(ds) => hop_cron::call(ds, args.clone()),
                None => ToolCallResult::error("Datastore not available. Start hop in host mode to enable cron jobs."),
            },
            _ => ToolCallResult::error(format!("Unknown tool: {name}")),
        };
        if let Some(ref dir) = self.audit_dir {
            let success = !result.is_error.unwrap_or(false);
            let summary = result
                .content
                .first()
                .map(|c| {
                    let s = hop_core::pq::scrub_secrets(&c.text);
                    s.chars().take(200).collect::<String>()
                })
                .unwrap_or_default();
            let scrubbed_args = serde_json::from_str::<Value>(&hop_core::pq::scrub_secrets(
                &args.to_string(),
            ))
            .unwrap_or(Value::Null);
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs().to_string())
                .unwrap_or_default();
            crate::audit::log_entry(
                dir,
                &crate::audit::AuditEntry {
                    timestamp: ts,
                    tool: name.to_string(),
                    host,
                    arguments: scrubbed_args,
                    result_summary: summary,
                    duration_ms: started.elapsed().as_millis() as u64,
                    success,
                },
            );
        }
        result
    }
}
