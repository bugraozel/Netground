//! Policy-gated, audited MCP tool and resource router with mandatory `HumanApprovalGate`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use ng_core::{
    AllowAllGate, ApprovalAction, DecryptedFeedItem, HumanApprovalGate, NetgroundClient, RepoInfo,
    RepoRegistryEntry, SecretVault,
};
use ng_crypto::{CodeHistoryPolicy, RepoPolicy, SocialHistoryPolicy};
use ng_social::SocialEventKind;
use ng_sync::SyncTransport;
use ng_vcs::{
    compute_repo_diff, create_worktree_commit, inspect_repo_status, DIFF_TRUNCATION_MARKER,
};
use serde::Deserialize;
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::audit::{AuditDecision, AuditEntry, EncryptedAuditLog};
use crate::policy::{AgentTier, McpPolicyStore, RequiredTier};
use crate::McpError;

const DEFAULT_FEED_LIMIT: usize = 50;
const MAX_FEED_LIMIT: usize = 500;
const DEFAULT_AUTHOR_NAME: &str = "Netground User";
const DEFAULT_AUTHOR_EMAIL: &str = "user@netground.local";
const MAX_AUDIT_DETAIL_CHARS: usize = 200;
const MAX_APPROVAL_PREVIEW_CHARS: usize = 80;

/// Metadata describing an exposed V1 MCP tool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct McpToolDescriptor {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Metadata describing a concrete MCP resource exposed to a specific agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpResourceDescriptor {
    pub uri: String,
    pub name: String,
    pub description: String,
    pub mime_type: &'static str,
}

/// Metadata describing a parameterized MCP resource template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct McpResourceTemplate {
    pub uri_template: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub mime_type: &'static str,
}

/// Authoritative router for Netground's 10 V1 MCP tools and 3 V1 MCP resources.
///
/// `McpRouter` enforces deny-by-default per-agent/per-repo policy checks BEFORE looking up
/// repository paths on disk, records an AEAD-encrypted [`AuditEntry`] for every tool and resource
/// call (failing closed if auditing fails). Writes require approval with guarded access or
/// strict project policy. A full project grant skips the prompt when the project permits it.
///
/// To guarantee human approval is requested **exactly once** per guarded action and never
/// double-prompted when `strict_human_presence == true`, the internal [`NetgroundClient`] is
/// always constructed with [`AllowAllGate`].
pub struct McpRouter<T: SyncTransport> {
    client: NetgroundClient<T>,
    policy: Arc<McpPolicyStore>,
    audit: Arc<EncryptedAuditLog>,
    approval_gate: Arc<dyn HumanApprovalGate>,
}

impl<T: SyncTransport> McpRouter<T> {
    /// Construct an [`McpRouter`] backed by a [`NetgroundClient`] configured with [`AllowAllGate`],
    /// making `approval_gate` the single authoritative human approval hook for all MCP calls.
    pub fn new(
        transport: T,
        vault: Arc<dyn SecretVault>,
        state_dir: impl Into<PathBuf>,
        policy: Arc<McpPolicyStore>,
        audit: Arc<EncryptedAuditLog>,
        approval_gate: Arc<dyn HumanApprovalGate>,
    ) -> Self {
        Self {
            client: NetgroundClient::new(transport, vault, Arc::new(AllowAllGate), state_dir),
            policy,
            audit,
            approval_gate,
        }
    }

    /// Return the exact 10 V1 MCP tool descriptors with strict JSON schemas.
    pub fn list_tools(&self) -> Vec<McpToolDescriptor> {
        vec![
            McpToolDescriptor {
                name: "netground_repo_list",
                description: "List only Netground repositories granted to the calling agent.",
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            McpToolDescriptor {
                name: "netground_repo_status",
                description: "Inspect repository metadata, state_root_fingerprint, and working-tree status.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "repo_id": { "type": "string", "format": "uuid" }
                    },
                    "required": ["repo_id"],
                    "additionalProperties": false
                }),
            },
            McpToolDescriptor {
                name: "netground_repo_diff",
                description: "Compute a bounded unified diff between revisions or against the working tree.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "repo_id": { "type": "string", "format": "uuid" },
                        "base_rev": { "type": "string" },
                        "target_rev": { "type": "string" }
                    },
                    "required": ["repo_id"],
                    "additionalProperties": false
                }),
            },
            McpToolDescriptor {
                name: "netground_team_feed",
                description: "Read decrypted team social feed events (pings, chat notes, review comments).",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "repo_id": { "type": "string", "format": "uuid" },
                        "limit": { "type": "integer", "minimum": 0, "maximum": MAX_FEED_LIMIT }
                    },
                    "required": ["repo_id"],
                    "additionalProperties": false
                }),
            },
            McpToolDescriptor {
                name: "netground_fetch_updates",
                description: "Fetch and cryptographically verify remote updates without mutating worktree files.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "repo_id": { "type": "string", "format": "uuid" }
                    },
                    "required": ["repo_id"],
                    "additionalProperties": false
                }),
            },
            McpToolDescriptor {
                name: "netground_backup_list",
                description: "List encrypted server backup snapshot pointers for a repository.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "repo_id": { "type": "string", "format": "uuid" }
                    },
                    "required": ["repo_id"],
                    "additionalProperties": false
                }),
            },
            McpToolDescriptor {
                name: "netground_draft_commit",
                description: "Create a local Git commit only (zero network egress, zero PQC signing).",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "repo_id": { "type": "string", "format": "uuid" },
                        "message": { "type": "string", "minLength": 1 },
                        "paths": {
                            "type": "array",
                            "items": { "type": "string", "minLength": 1 },
                            "minItems": 1
                        }
                    },
                    "required": ["repo_id", "message"],
                    "additionalProperties": false
                }),
            },
            McpToolDescriptor {
                name: "netground_commit_and_push",
                description: "Optionally commit local changes, encrypt, PQC-sign, push, and send an optional ping. Human approval depends on the project grant and policy.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "repo_id": { "type": "string", "format": "uuid" },
                        "commit_message": { "type": "string", "minLength": 1 },
                        "ping_message": { "type": "string", "minLength": 1 },
                        "paths": {
                            "type": "array",
                            "items": { "type": "string", "minLength": 1 },
                            "minItems": 1
                        }
                    },
                    "required": ["repo_id"],
                    "additionalProperties": false
                }),
            },
            McpToolDescriptor {
                name: "netground_send_ping",
                description: "Send an encrypted team commit ping or chat note. Human approval depends on the project grant and policy.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "repo_id": { "type": "string", "format": "uuid" },
                        "message": { "type": "string", "minLength": 1 },
                        "commit_oid": { "type": "string", "minLength": 1 }
                    },
                    "required": ["repo_id", "message"],
                    "additionalProperties": false
                }),
            },
            McpToolDescriptor {
                name: "netground_backup_create",
                description: "Create an encrypted server backup snapshot pointer. Human approval depends on the project grant and policy.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "repo_id": { "type": "string", "format": "uuid" },
                        "label": { "type": "string", "minLength": 1 }
                    },
                    "required": ["repo_id"],
                    "additionalProperties": false
                }),
            },
        ]
    }

    /// Return the parameterized V1 MCP resource templates.
    pub fn list_resource_templates(&self) -> Vec<McpResourceTemplate> {
        vec![
            McpResourceTemplate {
                uri_template: "netground://repo/{repo_id}/feed",
                name: "Repository Team Feed",
                description: "Decrypted team social feed events for an authorized repository.",
                mime_type: "application/json",
            },
            McpResourceTemplate {
                uri_template: "netground://repo/{repo_id}/status",
                name: "Repository Status",
                description: "Metadata, state root fingerprint, and worktree status for an authorized repository.",
                mime_type: "application/json",
            },
        ]
    }

    /// List concrete MCP resources filtered strictly to repositories granted to `agent_id`.
    pub fn list_resources(&self, agent_id: &str) -> Result<Vec<McpResourceDescriptor>, McpError> {
        let granted = self.policy.granted_repo_ids(agent_id)?;
        let mut repos: Vec<RepoRegistryEntry> = self
            .client
            .list_repos()?
            .into_iter()
            .filter(|entry| granted.contains(&entry.repo_id) && entry.verified_state().is_ok())
            .collect();
        repos.sort_by_key(|entry| entry.repo_id);

        let mut resources = Vec::with_capacity(1 + repos.len() * 2);
        resources.push(McpResourceDescriptor {
            uri: "netground://repos".to_owned(),
            name: "Netground Repositories".to_owned(),
            description: "List of Netground repositories granted to the calling agent.".to_owned(),
            mime_type: "application/json",
        });

        for entry in repos {
            let repo_id = entry.repo_id;
            resources.push(McpResourceDescriptor {
                uri: format!("netground://repo/{repo_id}/status"),
                name: format!("{} status", entry.repo_name),
                description: format!(
                    "Repository status and worktree state for '{}' ({repo_id}).",
                    entry.repo_name
                ),
                mime_type: "application/json",
            });
            resources.push(McpResourceDescriptor {
                uri: format!("netground://repo/{repo_id}/feed"),
                name: format!("{} feed", entry.repo_name),
                description: format!("Decrypted team feed for '{}' ({repo_id}).", entry.repo_name),
                mime_type: "application/json",
            });
        }

        Ok(resources)
    }

    /// Execute a policy-checked, audited MCP tool call.
    pub async fn call_tool(
        &self,
        agent_id: &str,
        name: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let audit_agent = normalize_audit_agent_id(agent_id);
        match name {
            "netground_repo_list" => {
                self.tool_repo_list(&audit_agent, agent_id, name, args)
                    .await
            }
            "netground_repo_status" => {
                self.tool_repo_status(&audit_agent, agent_id, name, args)
                    .await
            }
            "netground_repo_diff" => {
                self.tool_repo_diff(&audit_agent, agent_id, name, args)
                    .await
            }
            "netground_team_feed" => {
                self.tool_team_feed(&audit_agent, agent_id, name, args)
                    .await
            }
            "netground_fetch_updates" => {
                self.tool_fetch_updates(&audit_agent, agent_id, name, args)
                    .await
            }
            "netground_backup_list" => {
                self.tool_backup_list(&audit_agent, agent_id, name, args)
                    .await
            }
            "netground_draft_commit" => {
                self.tool_draft_commit(&audit_agent, agent_id, name, args)
                    .await
            }
            "netground_commit_and_push" => {
                self.tool_commit_and_push(&audit_agent, agent_id, name, args)
                    .await
            }
            "netground_send_ping" => {
                self.tool_send_ping(&audit_agent, agent_id, name, args)
                    .await
            }
            "netground_backup_create" => {
                self.tool_backup_create(&audit_agent, agent_id, name, args)
                    .await
            }
            other => {
                let bounded = truncate_chars(other, MAX_AUDIT_DETAIL_CHARS);
                let err =
                    McpError::AccessDenied(format!("unknown or forbidden MCP tool: {bounded}"));
                self.finish_err(
                    &audit_agent,
                    None,
                    &bounded,
                    RequiredTier::Admin,
                    AuditDecision::BlockedByPolicy,
                    format!("blocked unknown tool {bounded}"),
                    err,
                )
                .await
            }
        }
    }

    /// Read a policy-checked, audited MCP resource.
    pub async fn read_resource(&self, agent_id: &str, uri: &str) -> Result<Value, McpError> {
        let audit_agent = normalize_audit_agent_id(agent_id);
        let action = truncate_chars(&format!("resource:{uri}"), MAX_AUDIT_DETAIL_CHARS);
        match parse_resource_uri(uri) {
            Some(ParsedResource::RepoList) => match self.build_granted_repo_list(agent_id).await {
                Ok(val) => {
                    let count = val["repos"].as_array().map_or(0, Vec::len);
                    self.finish_ok(
                        &audit_agent,
                        None,
                        &action,
                        RequiredTier::Read,
                        AuditDecision::Allowed,
                        format!("listed {count} granted repo(s)"),
                        val,
                    )
                    .await
                }
                Err(err) => {
                    let decision = policy_or_failure_decision(&err);
                    let detail = err.to_string();
                    self.finish_err(
                        &audit_agent,
                        None,
                        &action,
                        RequiredTier::Read,
                        decision,
                        detail,
                        err,
                    )
                    .await
                }
            },
            Some(ParsedResource::Status(repo_id)) => {
                self.authorize_then_audit(
                    &audit_agent,
                    agent_id,
                    repo_id,
                    &action,
                    RequiredTier::Read,
                )
                .await?;
                match self.build_repo_status(repo_id).await {
                    Ok((repo_name, val)) => {
                        self.finish_ok(
                            &audit_agent,
                            Some(repo_id),
                            &action,
                            RequiredTier::Read,
                            AuditDecision::Allowed,
                            format!("read status for '{repo_name}'"),
                            val,
                        )
                        .await
                    }
                    Err(err) => {
                        let detail = err.to_string();
                        self.finish_err(
                            &audit_agent,
                            Some(repo_id),
                            &action,
                            RequiredTier::Read,
                            AuditDecision::Failed,
                            detail,
                            err,
                        )
                        .await
                    }
                }
            }
            Some(ParsedResource::Feed(repo_id)) => {
                self.authorize_then_audit(
                    &audit_agent,
                    agent_id,
                    repo_id,
                    &action,
                    RequiredTier::Read,
                )
                .await?;
                match self.build_team_feed(repo_id, DEFAULT_FEED_LIMIT).await {
                    Ok((repo_name, val)) => {
                        let count = val["events"].as_array().map_or(0, Vec::len);
                        self.finish_ok(
                            &audit_agent,
                            Some(repo_id),
                            &action,
                            RequiredTier::Read,
                            AuditDecision::Allowed,
                            format!("read {count} feed event(s) for '{repo_name}'"),
                            val,
                        )
                        .await
                    }
                    Err(err) => {
                        let detail = err.to_string();
                        self.finish_err(
                            &audit_agent,
                            Some(repo_id),
                            &action,
                            RequiredTier::Read,
                            AuditDecision::Failed,
                            detail,
                            err,
                        )
                        .await
                    }
                }
            }
            None => {
                let bounded = truncate_chars(uri, MAX_AUDIT_DETAIL_CHARS);
                let err =
                    McpError::AccessDenied(format!("unknown or disallowed resource: {bounded}"));
                self.finish_err(
                    &audit_agent,
                    None,
                    &action,
                    RequiredTier::Read,
                    AuditDecision::BlockedByPolicy,
                    format!("blocked resource {bounded}"),
                    err,
                )
                .await
            }
        }
    }

    async fn tool_repo_list(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let _: EmptyArgs = match parse_args(args) {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        None,
                        action,
                        RequiredTier::Read,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };
        match self.build_granted_repo_list(agent_id).await {
            Ok(val) => {
                let count = val["repos"].as_array().map_or(0, Vec::len);
                self.finish_ok(
                    audit_agent,
                    None,
                    action,
                    RequiredTier::Read,
                    AuditDecision::Allowed,
                    format!("listed {count} granted repo(s)"),
                    val,
                )
                .await
            }
            Err(err) => {
                let decision = policy_or_failure_decision(&err);
                let detail = err.to_string();
                self.finish_err(
                    audit_agent,
                    None,
                    action,
                    RequiredTier::Read,
                    decision,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn tool_repo_status(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let repo_id = self
            .authorize_repo_tool(audit_agent, agent_id, action, RequiredTier::Read, &args)
            .await?;
        let _: RepoIdArgs = match parse_args(args) {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::Read,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };
        match self.build_repo_status(repo_id).await {
            Ok((repo_name, val)) => {
                self.finish_ok(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Read,
                    AuditDecision::Allowed,
                    format!("inspected status for '{repo_name}'"),
                    val,
                )
                .await
            }
            Err(err) => {
                let detail = err.to_string();
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Read,
                    AuditDecision::Failed,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn tool_repo_diff(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let repo_id = self
            .authorize_repo_tool(audit_agent, agent_id, action, RequiredTier::Read, &args)
            .await?;
        let parsed: RepoDiffArgs = match parse_args(args) {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::Read,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };
        let res = async {
            validate_optional_non_empty("base_rev", parsed.base_rev.as_deref())?;
            validate_optional_non_empty("target_rev", parsed.target_rev.as_deref())?;
            let entry = self.find_repo_entry(repo_id)?;
            let repo_name = self.resolve_repo_name(&entry);
            let path = entry.local_path.clone();
            let base_rev = parsed.base_rev.clone();
            let target_rev = parsed.target_rev.clone();
            let diff = tokio::task::spawn_blocking(move || {
                compute_repo_diff(&path, base_rev.as_deref(), target_rev.as_deref())
            })
            .await
            .map_err(|e| McpError::Protocol(format!("diff task failed: {e}")))??;
            let truncated = diff.ends_with(DIFF_TRUNCATION_MARKER);
            let diff_len = diff.len();
            Ok::<_, McpError>((
                repo_name.clone(),
                diff_len,
                json!({
                    "repo_id": repo_id,
                    "repo_name": repo_name,
                    "base_rev": parsed.base_rev,
                    "target_rev": parsed.target_rev,
                    "diff": diff,
                    "truncated": truncated,
                }),
            ))
        }
        .await;
        match res {
            Ok((repo_name, diff_len, val)) => {
                self.finish_ok(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Read,
                    AuditDecision::Allowed,
                    format!("computed diff ({diff_len} bytes) for '{repo_name}'"),
                    val,
                )
                .await
            }
            Err(err) => {
                let detail = err.to_string();
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Read,
                    AuditDecision::Failed,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn tool_team_feed(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let repo_id = self
            .authorize_repo_tool(audit_agent, agent_id, action, RequiredTier::Read, &args)
            .await?;
        let parsed: TeamFeedArgs = match parse_args(args) {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::Read,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };
        let limit = parsed
            .limit
            .unwrap_or(DEFAULT_FEED_LIMIT)
            .min(MAX_FEED_LIMIT);
        match self.build_team_feed(repo_id, limit).await {
            Ok((repo_name, val)) => {
                let count = val["events"].as_array().map_or(0, Vec::len);
                self.finish_ok(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Read,
                    AuditDecision::Allowed,
                    format!("read {count} feed event(s) for '{repo_name}'"),
                    val,
                )
                .await
            }
            Err(err) => {
                let detail = err.to_string();
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Read,
                    AuditDecision::Failed,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn tool_fetch_updates(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let repo_id = self
            .authorize_repo_tool(audit_agent, agent_id, action, RequiredTier::Read, &args)
            .await?;
        let _: RepoIdArgs = match parse_args(args) {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::Read,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };
        let res = async {
            let entry = self.find_repo_entry(repo_id)?;
            let repo_name = self.resolve_repo_name(&entry);
            let summary = self.client.fetch(&entry.local_path).await?;
            Ok::<_, McpError>((
                repo_name,
                summary.new_social_events,
                json!({
                    "repo_id": summary.repo_id,
                    "epoch": summary.epoch,
                    "manifest_seq": summary.manifest_seq,
                    "new_social_events": summary.new_social_events,
                    "state_root_fingerprint": summary.state_root_fingerprint,
                }),
            ))
        }
        .await;
        match res {
            Ok((repo_name, new_events, val)) => {
                self.finish_ok(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Read,
                    AuditDecision::Allowed,
                    format!("fetched updates for '{repo_name}' ({new_events} new social event(s))"),
                    val,
                )
                .await
            }
            Err(err) => {
                let detail = err.to_string();
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Read,
                    AuditDecision::Failed,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn tool_backup_list(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let repo_id = self
            .authorize_repo_tool(audit_agent, agent_id, action, RequiredTier::Read, &args)
            .await?;
        let _: RepoIdArgs = match parse_args(args) {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::Read,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };
        let res = async {
            let entry = self.find_repo_entry(repo_id)?;
            let repo_name = self.resolve_repo_name(&entry);
            let records = self.client.list_server_snapshots(&entry.local_path).await?;
            let snapshots: Vec<Value> = records
                .into_iter()
                .map(|rec| {
                    json!({
                        "snapshot_id": rec.snapshot_id,
                        "repo_id": rec.repo_id,
                        "manifest_seq": rec.manifest_seq,
                        "created_at_unix": rec.created_at_unix,
                        "label_encrypted": true,
                    })
                })
                .collect();
            let count = snapshots.len();
            Ok::<_, McpError>((
                repo_name.clone(),
                count,
                json!({
                    "repo_id": repo_id,
                    "repo_name": repo_name,
                    "snapshots": snapshots,
                }),
            ))
        }
        .await;
        match res {
            Ok((repo_name, count, val)) => {
                self.finish_ok(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Read,
                    AuditDecision::Allowed,
                    format!("listed {count} snapshot(s) for '{repo_name}'"),
                    val,
                )
                .await
            }
            Err(err) => {
                let detail = err.to_string();
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Read,
                    AuditDecision::Failed,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn tool_draft_commit(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let repo_id = self
            .authorize_repo_tool(audit_agent, agent_id, action, RequiredTier::Draft, &args)
            .await?;
        let parsed: DraftCommitArgs = match parse_args(args) {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::Draft,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };
        // Fail closed before creating a local commit if the audit log is unreadable/corrupt.
        self.verify_audit_log().await?;
        let res = async {
            validate_non_empty("message", &parsed.message)?;
            validate_optional_paths(parsed.paths.as_deref())?;
            let entry = self.find_repo_entry(repo_id)?;
            let repo_name = self.resolve_repo_name(&entry);
            let path = entry.local_path.clone();
            let message = parsed.message.clone();
            let paths = parsed.paths.clone();
            let (commit_oid, changed_files_count) = tokio::task::spawn_blocking(move || {
                let (author_name, author_email) = read_git_author(&path);
                create_worktree_commit(
                    &path,
                    &message,
                    &author_name,
                    &author_email,
                    paths.as_deref(),
                )
            })
            .await
            .map_err(|e| McpError::Protocol(format!("commit task failed: {e}")))??;
            Ok::<_, McpError>((
                repo_name.clone(),
                commit_oid.clone(),
                changed_files_count,
                json!({
                    "repo_id": repo_id,
                    "repo_name": repo_name,
                    "commit_oid": commit_oid,
                    "changed_files_count": changed_files_count,
                    "pushed": false,
                }),
            ))
        }
        .await;
        match res {
            Ok((repo_name, oid, changed, val)) => {
                self.finish_ok(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Draft,
                    AuditDecision::Allowed,
                    format!("draft commit {oid} ({changed} file(s)) on '{repo_name}'"),
                    val,
                )
                .await
            }
            Err(err) => {
                let detail = err.to_string();
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::Draft,
                    AuditDecision::Failed,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn tool_commit_and_push(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let (repo_id, tier) = self
            .authorize_repo_tool_access(
                audit_agent,
                agent_id,
                action,
                RequiredTier::WriteGuarded,
                &args,
            )
            .await?;
        let parsed: CommitAndPushArgs = match parse_args(args) {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::WriteGuarded,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };

        // Fail closed before any commit/approval/network I/O if the audit log is unreadable/corrupt.
        self.verify_audit_log().await?;

        let (entry, repo_name) = match (|| -> Result<_, McpError> {
            if parsed.paths.is_some() && parsed.commit_message.is_none() {
                return Err(McpError::Protocol(
                    "paths requires commit_message".to_owned(),
                ));
            }
            validate_optional_non_empty("commit_message", parsed.commit_message.as_deref())?;
            validate_optional_non_empty("ping_message", parsed.ping_message.as_deref())?;
            validate_optional_paths(parsed.paths.as_deref())?;
            let entry = self.find_repo_entry(repo_id)?;
            let repo_name = self.resolve_repo_name(&entry);
            Ok((entry, repo_name))
        })() {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::WriteGuarded,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };

        let approval_summary = format_push_approval_message(
            parsed.commit_message.as_deref(),
            parsed.ping_message.as_deref(),
            parsed.paths.as_deref(),
        );
        let approval_action = ApprovalAction::Push {
            repo_name: repo_name.clone(),
            message: approval_summary,
        };
        let decision = self
            .authorize_project_write(
                audit_agent,
                action,
                tier,
                &entry,
                &repo_name,
                &approval_action,
            )
            .await?;

        let mut committed_oid: Option<String> = None;
        let res = async {
            let committed = if let Some(commit_msg) = parsed.commit_message.clone() {
                let path = entry.local_path.clone();
                let paths = parsed.paths.clone();
                let (oid, count) = tokio::task::spawn_blocking(move || {
                    let (author_name, author_email) = read_git_author(&path);
                    create_worktree_commit(
                        &path,
                        &commit_msg,
                        &author_name,
                        &author_email,
                        paths.as_deref(),
                    )
                })
                .await
                .map_err(|e| McpError::Protocol(format!("commit task failed: {e}")))??;
                committed_oid = Some(oid.clone());
                Some((oid, count))
            } else {
                None
            };
            let receipt = self
                .client
                .push(&entry.local_path, parsed.ping_message.clone())
                .await?;
            let (oid_out, changed_files_count) = match committed {
                Some((oid, count)) => (Some(oid), Some(count)),
                None => (None, None),
            };
            let ping_preview = parsed
                .ping_message
                .as_deref()
                .map(|m| format!(" ping=\"{}\"", truncate_chars(m, 60)))
                .unwrap_or_default();
            Ok::<_, McpError>((
                format!(
                    "pushed '{repo_name}' manifest_seq={} epoch={}{ping_preview}",
                    receipt.manifest_seq, receipt.epoch
                ),
                json!({
                    "repo_id": receipt.repo_id,
                    "repo_name": repo_name,
                    "committed_oid": oid_out,
                    "changed_files_count": changed_files_count,
                    "epoch": receipt.epoch,
                    "manifest_seq": receipt.manifest_seq,
                    "state_root_fingerprint": receipt.state_root_fingerprint,
                    "uploaded_chunks": receipt.uploaded_chunks,
                    "ping_seq": receipt.ping_seq,
                }),
            ))
        }
        .await;
        match res {
            Ok((detail, val)) => {
                self.finish_ok(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::WriteGuarded,
                    decision,
                    detail,
                    val,
                )
                .await
            }
            Err(err) => {
                let detail = match committed_oid {
                    Some(oid) => format!("local commit {oid} created before push failure: {err}"),
                    None => err.to_string(),
                };
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::WriteGuarded,
                    AuditDecision::Failed,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn tool_send_ping(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let (repo_id, tier) = self
            .authorize_repo_tool_access(
                audit_agent,
                agent_id,
                action,
                RequiredTier::WriteGuarded,
                &args,
            )
            .await?;
        let parsed: SendPingArgs = match parse_args(args) {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::WriteGuarded,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };

        // Fail closed before approval/network I/O if the audit log is unreadable/corrupt.
        self.verify_audit_log().await?;

        let (entry, repo_name) = match (|| -> Result<_, McpError> {
            validate_non_empty("message", &parsed.message)?;
            validate_optional_non_empty("commit_oid", parsed.commit_oid.as_deref())?;
            let entry = self.find_repo_entry(repo_id)?;
            let repo_name = self.resolve_repo_name(&entry);
            Ok((entry, repo_name))
        })() {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::WriteGuarded,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };

        let preview = format_preview_with_remainder(&parsed.message, MAX_APPROVAL_PREVIEW_CHARS);
        let approval_action = ApprovalAction::SendPing {
            repo_name: repo_name.clone(),
            preview: preview.clone(),
        };
        let decision = self
            .authorize_project_write(
                audit_agent,
                action,
                tier,
                &entry,
                &repo_name,
                &approval_action,
            )
            .await?;

        match self
            .client
            .send_ping(&entry.local_path, &parsed.message, parsed.commit_oid)
            .await
        {
            Ok(seq) => {
                self.finish_ok(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::WriteGuarded,
                    decision,
                    format!("sent ping seq={seq} to '{repo_name}': \"{preview}\""),
                    json!({
                        "repo_id": repo_id,
                        "repo_name": repo_name,
                        "seq": seq,
                    }),
                )
                .await
            }
            Err(err) => {
                let err = McpError::Core(err);
                let detail = err.to_string();
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::WriteGuarded,
                    AuditDecision::Failed,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn tool_backup_create(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        args: Value,
    ) -> Result<Value, McpError> {
        let (repo_id, tier) = self
            .authorize_repo_tool_access(
                audit_agent,
                agent_id,
                action,
                RequiredTier::WriteGuarded,
                &args,
            )
            .await?;
        let parsed: BackupCreateArgs = match parse_args(args) {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::WriteGuarded,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };

        // Fail closed before approval/network I/O if the audit log is unreadable/corrupt.
        self.verify_audit_log().await?;

        let (entry, repo_name) = match (|| -> Result<_, McpError> {
            validate_optional_non_empty("label", parsed.label.as_deref())?;
            let entry = self.find_repo_entry(repo_id)?;
            let repo_name = self.resolve_repo_name(&entry);
            Ok((entry, repo_name))
        })() {
            Ok(v) => v,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        Some(repo_id),
                        action,
                        RequiredTier::WriteGuarded,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };

        let approval_action = ApprovalAction::CreateBackup {
            repo_name: repo_name.clone(),
            label: parsed.label.clone(),
        };
        let decision = self
            .authorize_project_write(
                audit_agent,
                action,
                tier,
                &entry,
                &repo_name,
                &approval_action,
            )
            .await?;

        let effective_label = parsed
            .label
            .unwrap_or_else(|| format!("mcp-backup-{}", Utc::now().format("%Y-%m-%dT%H:%M:%SZ")));
        match self
            .client
            .create_server_snapshot(&entry.local_path, &effective_label)
            .await
        {
            Ok(rec) => {
                self.finish_ok(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::WriteGuarded,
                    decision,
                    format!(
                        "created snapshot {} for '{repo_name}' (label=\"{}\")",
                        rec.snapshot_id,
                        truncate_chars(&effective_label, 60)
                    ),
                    json!({
                        "snapshot_id": rec.snapshot_id,
                        "repo_id": rec.repo_id,
                        "repo_name": repo_name,
                        "manifest_seq": rec.manifest_seq,
                        "created_at_unix": rec.created_at_unix,
                        "label": effective_label,
                    }),
                )
                .await
            }
            Err(err) => {
                let err = McpError::Core(err);
                let detail = err.to_string();
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::WriteGuarded,
                    AuditDecision::Failed,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn authorize_project_write(
        &self,
        audit_agent: &str,
        action: &str,
        tier: AgentTier,
        entry: &RepoRegistryEntry,
        repo_name: &str,
        approval_action: &ApprovalAction,
    ) -> Result<AuditDecision, McpError> {
        let repo_id = entry.repo_id;
        if tier == AgentTier::ProjectFull {
            match self.client.repo_info(&entry.local_path) {
                Ok(info) if !info.policy.strict_human_presence => {
                    return Ok(AuditDecision::Allowed)
                }
                Ok(_) => {}
                Err(err) => {
                    let err = McpError::Core(err);
                    let detail = err.to_string();
                    return self
                        .finish_err(
                            audit_agent,
                            Some(repo_id),
                            action,
                            RequiredTier::WriteGuarded,
                            AuditDecision::Failed,
                            detail,
                            err,
                        )
                        .await;
                }
            }
        }

        match self.approval_gate.request_approval(approval_action).await {
            Ok(true) => Ok(AuditDecision::Approved),
            Ok(false) => {
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::WriteGuarded,
                    AuditDecision::DeniedByHuman,
                    format!("human denied {action} on '{repo_name}'"),
                    McpError::ApprovalDenied,
                )
                .await
            }
            Err(err) => {
                let err = McpError::Core(err);
                let detail = format!("approval gate failed: {err}");
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    RequiredTier::WriteGuarded,
                    AuditDecision::Failed,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn authorize_repo_tool(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        required: RequiredTier,
        args: &Value,
    ) -> Result<Uuid, McpError> {
        self.authorize_repo_tool_access(audit_agent, agent_id, action, required, args)
            .await
            .map(|(repo_id, _)| repo_id)
    }

    async fn authorize_repo_tool_access(
        &self,
        audit_agent: &str,
        agent_id: &str,
        action: &str,
        required: RequiredTier,
        args: &Value,
    ) -> Result<(Uuid, AgentTier), McpError> {
        let repo_id = match extract_repo_id(args) {
            Ok(id) => id,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .finish_err(
                        audit_agent,
                        None,
                        action,
                        required,
                        AuditDecision::Failed,
                        detail,
                        err,
                    )
                    .await;
            }
        };
        let tier = self
            .authorize_then_audit(audit_agent, agent_id, repo_id, action, required)
            .await?;
        Ok((repo_id, tier))
    }

    async fn authorize_then_audit(
        &self,
        audit_agent: &str,
        agent_id: &str,
        repo_id: Uuid,
        action: &str,
        required: RequiredTier,
    ) -> Result<AgentTier, McpError> {
        let policy = Arc::clone(&self.policy);
        let agent = agent_id.to_owned();
        let auth_res =
            tokio::task::spawn_blocking(move || policy.authorize(&agent, repo_id, required))
                .await
                .map_err(|e| McpError::InvalidPolicy(format!("policy task failed: {e}")))?;
        match auth_res {
            Ok(tier) => Ok(tier),
            Err(err) => {
                let detail = err.to_string();
                self.finish_err(
                    audit_agent,
                    Some(repo_id),
                    action,
                    required,
                    AuditDecision::BlockedByPolicy,
                    detail,
                    err,
                )
                .await
            }
        }
    }

    async fn build_granted_repo_list(&self, agent_id: &str) -> Result<Value, McpError> {
        let policy = Arc::clone(&self.policy);
        let agent = agent_id.to_owned();
        let policies = tokio::task::spawn_blocking(move || policy.list_grants(Some(&agent)))
            .await
            .map_err(|e| McpError::InvalidPolicy(format!("policy task failed: {e}")))??;
        let grants: HashMap<Uuid, AgentTier> = policies
            .into_iter()
            .flat_map(|p| p.grants)
            .map(|g| (g.repo_id, g.tier))
            .collect();

        let mut repos: Vec<RepoRegistryEntry> = self
            .client
            .list_repos()?
            .into_iter()
            .filter(|entry| grants.contains_key(&entry.repo_id) && entry.verified_state().is_ok())
            .collect();
        repos.sort_by_key(|entry| entry.repo_id);

        let items: Vec<Value> = repos
            .into_iter()
            .map(|entry| {
                let tier = grants
                    .get(&entry.repo_id)
                    .copied()
                    .unwrap_or(AgentTier::Read);
                match self.client.repo_info(&entry.local_path) {
                    Ok(info) => json!({
                        "repo_id": info.repo_id,
                        "repo_name": info.repo_name,
                        "tier": tier,
                        "epoch": info.epoch,
                        "manifest_seq": info.manifest_seq,
                        "social_seq": info.social_seq,
                        "state_root_fingerprint": info.state_root_fingerprint,
                        "policy": policy_json(&info.policy),
                    }),
                    Err(_) => json!({
                        "repo_id": entry.repo_id,
                        "repo_name": entry.repo_name,
                        "tier": tier,
                        "unavailable": true,
                    }),
                }
            })
            .collect();

        Ok(json!({ "repos": items }))
    }

    async fn build_repo_status(&self, repo_id: Uuid) -> Result<(String, Value), McpError> {
        let entry = self.find_repo_entry(repo_id)?;
        let info: RepoInfo = self.client.repo_info(&entry.local_path)?;
        let path = entry.local_path.clone();
        let worktree = tokio::task::spawn_blocking(move || inspect_repo_status(&path))
            .await
            .map_err(|e| McpError::Protocol(format!("status task failed: {e}")))??;
        let repo_name = info.repo_name.clone();
        Ok((
            repo_name.clone(),
            json!({
                "repo_id": info.repo_id,
                "repo_name": repo_name,
                "epoch": info.epoch,
                "manifest_seq": info.manifest_seq,
                "social_seq": info.social_seq,
                "state_root_fingerprint": info.state_root_fingerprint,
                "policy": policy_json(&info.policy),
                "worktree": worktree,
            }),
        ))
    }

    async fn build_team_feed(
        &self,
        repo_id: Uuid,
        limit: usize,
    ) -> Result<(String, Value), McpError> {
        let entry = self.find_repo_entry(repo_id)?;
        let repo_name = self.resolve_repo_name(&entry);
        let mut items = self.client.read_feed(&entry.local_path).await?;
        ng_core::chat::project(&mut items);
        let visibility = ng_core::chat_visibility(&items);
        let shown: Vec<_> = items
            .iter()
            .filter(|item| {
                !matches!(
                    item.payload.kind,
                    SocialEventKind::ChatVisibility { .. }
                        | SocialEventKind::TaskLabels { .. }
                        | SocialEventKind::ChatChannels { .. }
                        | SocialEventKind::InviteLifecycle { .. }
                        | SocialEventKind::PrivateChannelEpoch { .. }
                        | SocialEventKind::PrivateChannelMessage { .. }
                        | SocialEventKind::PrivateChannelCarry { .. }
                        | SocialEventKind::AttachmentMessage { .. }
                        | SocialEventKind::PrivateChannelAttachment { .. }
                        | SocialEventKind::ProfileAvatar { .. }
                )
            })
            .collect();
        let total_events = shown.len();
        let start = total_events.saturating_sub(limit);
        let events: Vec<Value> = shown[start..]
            .iter()
            .map(|item| {
                feed_item_json(
                    item,
                    visibility
                        .get(&item.event_hash)
                        .is_some_and(|change| change.hidden),
                )
            })
            .collect();
        Ok((
            repo_name.clone(),
            json!({
                "repo_id": repo_id,
                "repo_name": repo_name,
                "total_events": total_events,
                "events": events,
            }),
        ))
    }

    fn find_repo_entry(&self, repo_id: Uuid) -> Result<RepoRegistryEntry, McpError> {
        self.client
            .list_repos()?
            .into_iter()
            .find(|entry| entry.repo_id == repo_id)
            .filter(|entry| entry.verified_state().is_ok())
            .ok_or_else(|| McpError::RepoNotFound(repo_id.to_string()))
    }

    fn resolve_repo_name(&self, entry: &RepoRegistryEntry) -> String {
        self.client
            .repo_info(&entry.local_path)
            .map(|info| info.repo_name)
            .unwrap_or_else(|_| entry.repo_name.clone())
    }

    async fn verify_audit_log(&self) -> Result<(), McpError> {
        let audit = Arc::clone(&self.audit);
        tokio::task::spawn_blocking(move || audit.read_all())
            .await
            .map_err(|e| McpError::AuditIntegrityFailed(format!("audit task failed: {e}")))??;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_ok(
        &self,
        agent_id: &str,
        repo_id: Option<Uuid>,
        action: &str,
        required_tier: RequiredTier,
        decision: AuditDecision,
        detail: String,
        value: Value,
    ) -> Result<Value, McpError> {
        self.record_audit(agent_id, repo_id, action, required_tier, decision, detail)
            .await?;
        Ok(value)
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_err<R>(
        &self,
        agent_id: &str,
        repo_id: Option<Uuid>,
        action: &str,
        required_tier: RequiredTier,
        decision: AuditDecision,
        detail: String,
        err: McpError,
    ) -> Result<R, McpError> {
        // Fail closed if the audit log itself cannot be verified/appended.
        self.record_audit(agent_id, repo_id, action, required_tier, decision, detail)
            .await?;
        Err(err)
    }

    async fn record_audit(
        &self,
        agent_id: &str,
        repo_id: Option<Uuid>,
        action: &str,
        required_tier: RequiredTier,
        decision: AuditDecision,
        detail: String,
    ) -> Result<(), McpError> {
        let entry = AuditEntry {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            agent_id: truncate_chars(agent_id, MAX_AUDIT_DETAIL_CHARS),
            repo_id,
            action: truncate_chars(action, MAX_AUDIT_DETAIL_CHARS),
            required_tier: required_tier.as_str().to_owned(),
            decision,
            detail: truncate_chars(&detail, MAX_AUDIT_DETAIL_CHARS),
        };
        let audit = Arc::clone(&self.audit);
        tokio::task::spawn_blocking(move || audit.append(entry))
            .await
            .map_err(|e| McpError::AuditIntegrityFailed(format!("audit task failed: {e}")))??;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoIdArgs {
    #[allow(dead_code)]
    repo_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoDiffArgs {
    #[allow(dead_code)]
    repo_id: Uuid,
    base_rev: Option<String>,
    target_rev: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamFeedArgs {
    #[allow(dead_code)]
    repo_id: Uuid,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftCommitArgs {
    #[allow(dead_code)]
    repo_id: Uuid,
    message: String,
    paths: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitAndPushArgs {
    #[allow(dead_code)]
    repo_id: Uuid,
    commit_message: Option<String>,
    ping_message: Option<String>,
    paths: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendPingArgs {
    #[allow(dead_code)]
    repo_id: Uuid,
    message: String,
    commit_oid: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupCreateArgs {
    #[allow(dead_code)]
    repo_id: Uuid,
    label: Option<String>,
}

enum ParsedResource {
    RepoList,
    Status(Uuid),
    Feed(Uuid),
}

fn parse_resource_uri(uri: &str) -> Option<ParsedResource> {
    if uri == "netground://repos" {
        return Some(ParsedResource::RepoList);
    }
    if uri.contains('?') || uri.contains('#') {
        return None;
    }
    let rest = uri.strip_prefix("netground://repo/")?;
    let mut parts = rest.split('/');
    let id_str = parts.next()?;
    let leaf = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let repo_id = Uuid::parse_str(id_str).ok()?;
    match leaf {
        "status" => Some(ParsedResource::Status(repo_id)),
        "feed" => Some(ParsedResource::Feed(repo_id)),
        _ => None,
    }
}

fn extract_repo_id(args: &Value) -> Result<Uuid, McpError> {
    let raw = args
        .as_object()
        .and_then(|obj| obj.get("repo_id"))
        .and_then(Value::as_str)
        .ok_or_else(|| McpError::Protocol("missing or invalid 'repo_id' string".to_owned()))?;
    Uuid::parse_str(raw).map_err(|_| McpError::Protocol(format!("invalid 'repo_id' UUID: {raw:?}")))
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, McpError> {
    serde_json::from_value(args)
        .map_err(|err| McpError::Protocol(format!("invalid tool arguments: {err}")))
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), McpError> {
    if value.trim().is_empty() {
        return Err(McpError::Protocol(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_optional_non_empty(field: &str, value: Option<&str>) -> Result<(), McpError> {
    if let Some(s) = value {
        validate_non_empty(field, s)?;
    }
    Ok(())
}

fn validate_optional_paths(paths: Option<&[String]>) -> Result<(), McpError> {
    if let Some(list) = paths {
        if list.is_empty() {
            return Err(McpError::Protocol("paths must not be empty".to_owned()));
        }
        for path in list {
            validate_non_empty("paths entry", path)?;
        }
    }
    Ok(())
}

fn format_preview_with_remainder(input: &str, max_chars: usize) -> String {
    let total = input.chars().count();
    if total <= max_chars {
        return input.to_owned();
    }
    let head: String = input.chars().take(max_chars).collect();
    let remaining = total - max_chars;
    format!("{head}… (+{remaining} chars)")
}

fn format_push_approval_message(
    commit_message: Option<&str>,
    ping_message: Option<&str>,
    paths: Option<&[String]>,
) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(cm) = commit_message {
        parts.push(format!(
            "commit: \"{}\"",
            format_preview_with_remainder(cm, MAX_APPROVAL_PREVIEW_CHARS)
        ));
    }
    if let Some(path_list) = paths {
        let count = path_list.len();
        let noun = if count == 1 { "path" } else { "paths" };
        parts.push(format!("{count} {noun}"));
    }
    if let Some(pm) = ping_message {
        parts.push(format!(
            "ping: \"{}\"",
            format_preview_with_remainder(pm, MAX_APPROVAL_PREVIEW_CHARS)
        ));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" | "))
    }
}

fn policy_or_failure_decision(err: &McpError) -> AuditDecision {
    match err {
        McpError::AccessDenied(_) | McpError::InvalidPolicy(_) => AuditDecision::BlockedByPolicy,
        _ => AuditDecision::Failed,
    }
}

fn normalize_audit_agent_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        "<empty>".to_owned()
    } else {
        truncate_chars(&trimmed, 64)
    }
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_owned();
    }
    let mut out: String = input.chars().take(max_chars).collect();
    out.push('…');
    out
}

fn read_git_author(repo_path: &Path) -> (String, String) {
    let config_path = repo_path.join(".git").join("config");
    let file =
        gix::config::File::from_path_no_includes(config_path, gix::config::Source::Local).ok();
    let name = file
        .as_ref()
        .and_then(|f| f.string("user.name"))
        .and_then(|v| {
            std::str::from_utf8(v.as_ref())
                .ok()
                .map(str::trim)
                .map(str::to_owned)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_AUTHOR_NAME.to_owned());
    let email = file
        .as_ref()
        .and_then(|f| f.string("user.email"))
        .and_then(|v| {
            std::str::from_utf8(v.as_ref())
                .ok()
                .map(str::trim)
                .map(str::to_owned)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_AUTHOR_EMAIL.to_owned());
    (name, email)
}

fn policy_json(policy: &RepoPolicy) -> Value {
    let social_history = match policy.social_history {
        SocialHistoryPolicy::Full => "full",
        SocialHistoryPolicy::FromJoin => "from_join",
    };
    let code_history = match policy.code_history {
        CodeHistoryPolicy::Full => "full",
        CodeHistoryPolicy::FreshBaseline => "fresh_baseline",
    };
    json!({
        "social_history": social_history,
        "code_history": code_history,
        "strict_human_presence": policy.strict_human_presence,
    })
}

fn feed_item_json(item: &DecryptedFeedItem, hidden: bool) -> Value {
    let kind = match &item.payload.kind {
        SocialEventKind::CommitPing {
            message,
            commit_oid,
            changed_files_count,
            mentions,
        } => json!({
            "type": "commit_ping",
            "message": message,
            "commit_oid": commit_oid,
            "changed_files_count": changed_files_count,
            "mentions": mentions,
        }),
        SocialEventKind::ChatNote { .. } if hidden => json!({
            "type": "chat_note",
            "hidden": true,
        }),
        SocialEventKind::ChatNote { message, mentions } => json!({
            "type": "chat_note",
            "message": message,
            "mentions": mentions,
        }),
        SocialEventKind::ChatVisibility { .. }
        | SocialEventKind::TaskLabels { .. }
        | SocialEventKind::ChatChannels { .. }
        | SocialEventKind::InviteLifecycle { .. }
        | SocialEventKind::PrivateChannelEpoch { .. }
        | SocialEventKind::PrivateChannelMessage { .. }
        | SocialEventKind::PrivateChannelCarry { .. }
        | SocialEventKind::AttachmentMessage { .. }
        | SocialEventKind::PrivateChannelAttachment { .. }
        | SocialEventKind::ProfileAvatar { .. } => {
            json!({ "type": "chat_visibility" })
        }
        SocialEventKind::ReviewComment {
            commit_oid,
            file_path,
            start_line,
            end_line,
            body,
            status,
        } => json!({
            "type": "review_comment",
            "commit_oid": commit_oid,
            "file_path": file_path,
            "start_line": start_line,
            "end_line": end_line,
            "body": body,
            "status": format!("{status:?}"),
        }),
    };
    json!({
        "seq": item.seq,
        "epoch": item.epoch,
        "event_hash": hex_encode(&item.event_hash),
        "author_pubkey_hash": hex_encode(&item.author_pubkey_hash),
        "author_display_hint": item.payload.author_display_hint,
        "created_at_unix": item.payload.created_at_unix,
        "kind": kind,
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
