//! Per-agent, per-repository MCP policy engine with deny-by-default isolation.

use std::collections::HashSet;
use std::fmt;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::McpError;

/// File name under `<state_dir>` storing per-agent repository grants.
pub const POLICY_FILE_NAME: &str = "mcp_policy.json";

const POLICY_SCHEMA_VERSION: u32 = 1;
const MAX_AGENT_ID_LEN: usize = 64;
const MAX_POLICY_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn default_schema_version() -> u32 {
    POLICY_SCHEMA_VERSION
}

/// Grantable MCP authorization tiers.
///
/// `Admin` is intentionally unrepresentable here; any policy file specifying `"admin"`
/// is rejected with [`McpError::InvalidPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgentTier {
    Read,
    Draft,
    WriteGuarded,
    ProjectFull,
}

impl AgentTier {
    /// Canonical kebab-case string representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Draft => "draft",
            Self::WriteGuarded => "write-guarded",
            Self::ProjectFull => "project-full",
        }
    }

    /// Return `true` if this granted tier satisfies `required`.
    ///
    /// Always returns `false` for [`RequiredTier::Admin`].
    pub const fn satisfies(self, required: RequiredTier) -> bool {
        match required {
            RequiredTier::Read => true,
            RequiredTier::Draft => {
                matches!(self, Self::Draft | Self::WriteGuarded | Self::ProjectFull)
            }
            RequiredTier::WriteGuarded => matches!(self, Self::WriteGuarded | Self::ProjectFull),
            RequiredTier::Admin => false,
        }
    }
}

impl fmt::Display for AgentTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for AgentTier {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AgentTier {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AgentTierVisitor;

        impl Visitor<'_> for AgentTierVisitor {
            type Value = AgentTier;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(r#"one of "read", "draft", "write-guarded", or "project-full""#)
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "read" => Ok(AgentTier::Read),
                    "draft" => Ok(AgentTier::Draft),
                    "write-guarded" => Ok(AgentTier::WriteGuarded),
                    "project-full" => Ok(AgentTier::ProjectFull),
                    other if other.eq_ignore_ascii_case("admin") => {
                        Err(E::custom("admin tier is forbidden for MCP agents"))
                    }
                    other => Err(E::unknown_variant(
                        other,
                        &["read", "draft", "write-guarded", "project-full"],
                    )),
                }
            }
        }

        deserializer.deserialize_str(AgentTierVisitor)
    }
}

/// Required authorization tier for an MCP operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RequiredTier {
    Read,
    Draft,
    WriteGuarded,
    Admin,
}

impl RequiredTier {
    /// Canonical kebab-case string representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Draft => "draft",
            Self::WriteGuarded => "write-guarded",
            Self::Admin => "admin",
        }
    }
}

impl fmt::Display for RequiredTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single repository grant assigned to an MCP agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoGrant {
    pub repo_id: Uuid,
    pub tier: AgentTier,
}

/// All repository grants belonging to a single normalized `agent_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPolicy {
    pub agent_id: String,
    pub grants: Vec<RepoGrant>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default = "default_schema_version")]
    version: u32,
    #[serde(default)]
    agents: Vec<AgentPolicy>,
}

/// File-backed MCP policy store persisted at `<state_dir>/mcp_policy.json`.
pub struct McpPolicyStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl fmt::Debug for McpPolicyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpPolicyStore")
            .field("path", &self.path)
            .finish()
    }
}

impl McpPolicyStore {
    /// Create a policy store backed by `<state_dir>/mcp_policy.json`.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            path: state_dir.into().join(POLICY_FILE_NAME),
            lock: Mutex::new(()),
        }
    }

    /// Return the full path to `mcp_policy.json`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load and strictly validate all agent policies from disk.
    ///
    /// Returns an empty list if `mcp_policy.json` does not exist yet (deny-by-default).
    pub fn load(&self) -> Result<Vec<AgentPolicy>, McpError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| McpError::InvalidPolicy("policy store lock poisoned".into()))?;
        self.load_unlocked()
    }

    /// Grant or update `agent_id`'s tier on `repo_id`, persisting atomically.
    pub fn grant_repo(
        &self,
        agent_id: &str,
        repo_id: Uuid,
        tier: AgentTier,
    ) -> Result<(), McpError> {
        let normalized = normalize_agent_id(agent_id)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| McpError::InvalidPolicy("policy store lock poisoned".into()))?;
        let mut agents = self.load_unlocked()?;

        if let Some(agent) = agents.iter_mut().find(|a| a.agent_id == normalized) {
            if let Some(grant) = agent.grants.iter_mut().find(|g| g.repo_id == repo_id) {
                grant.tier = tier;
            } else {
                agent.grants.push(RepoGrant { repo_id, tier });
            }
            agent.grants.sort_by_key(|g| g.repo_id);
        } else {
            agents.push(AgentPolicy {
                agent_id: normalized,
                grants: vec![RepoGrant { repo_id, tier }],
            });
            agents.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        }

        self.save_unlocked(&agents)
    }

    /// Revoke `agent_id`'s access to `repo_id`, returning `true` if a grant was removed.
    pub fn revoke_repo(&self, agent_id: &str, repo_id: Uuid) -> Result<bool, McpError> {
        let normalized = normalize_agent_id(agent_id)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| McpError::InvalidPolicy("policy store lock poisoned".into()))?;
        let mut agents = self.load_unlocked()?;

        let mut removed = false;
        if let Some(pos) = agents.iter().position(|a| a.agent_id == normalized) {
            let before = agents[pos].grants.len();
            agents[pos].grants.retain(|g| g.repo_id != repo_id);
            removed = agents[pos].grants.len() != before;
            if agents[pos].grants.is_empty() {
                agents.remove(pos);
            }
        }

        if removed {
            self.save_unlocked(&agents)?;
        }
        Ok(removed)
    }

    /// List grants for a specific `agent_id`, or for all agents when `None`.
    pub fn list_grants(&self, agent_id: Option<&str>) -> Result<Vec<AgentPolicy>, McpError> {
        let filter = agent_id.map(normalize_agent_id).transpose()?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| McpError::InvalidPolicy("policy store lock poisoned".into()))?;
        let agents = self.load_unlocked()?;
        match filter {
            Some(target) => Ok(agents
                .into_iter()
                .filter(|a| a.agent_id == target)
                .collect()),
            None => Ok(agents),
        }
    }

    /// Return the set of repository IDs explicitly granted to `agent_id`.
    pub fn granted_repo_ids(&self, agent_id: &str) -> Result<HashSet<Uuid>, McpError> {
        let normalized = normalize_agent_id(agent_id)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| McpError::InvalidPolicy("policy store lock poisoned".into()))?;
        let agents = self.load_unlocked()?;
        Ok(agents
            .into_iter()
            .find(|a| a.agent_id == normalized)
            .map(|a| a.grants.into_iter().map(|g| g.repo_id).collect())
            .unwrap_or_default())
    }

    /// Check whether `agent_id` is authorized for `required` on `repo_id`.
    ///
    /// Unlisted agents and repositories fail closed with [`McpError::AccessDenied`], and
    /// [`RequiredTier::Admin`] is unconditionally denied regardless of granted tier.
    pub fn authorize(
        &self,
        agent_id: &str,
        repo_id: Uuid,
        required: RequiredTier,
    ) -> Result<AgentTier, McpError> {
        let normalized = normalize_agent_id(agent_id)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| McpError::InvalidPolicy("policy store lock poisoned".into()))?;
        let agents = self.load_unlocked()?;

        if required == RequiredTier::Admin {
            return Err(McpError::AccessDenied(
                "admin operations are never permitted via MCP".into(),
            ));
        }

        let grant = agents
            .iter()
            .find(|a| a.agent_id == normalized)
            .and_then(|a| a.grants.iter().find(|g| g.repo_id == repo_id))
            .ok_or_else(|| {
                McpError::AccessDenied(format!(
                    "agent {normalized:?} has no grant for repository {repo_id}"
                ))
            })?;

        if !grant.tier.satisfies(required) {
            return Err(McpError::AccessDenied(format!(
                "agent {normalized:?} tier {} on repository {repo_id} does not satisfy required tier {}",
                grant.tier, required
            )));
        }

        Ok(grant.tier)
    }

    fn load_unlocked(&self) -> Result<Vec<AgentPolicy>, McpError> {
        let meta = match std::fs::metadata(&self.path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(McpError::Io(err)),
        };
        if meta.len() > MAX_POLICY_FILE_BYTES {
            return Err(McpError::InvalidPolicy(format!(
                "policy file exceeds maximum size of {MAX_POLICY_FILE_BYTES} bytes"
            )));
        }

        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(McpError::Io(err)),
        };
        let parsed: PolicyFile =
            serde_json::from_slice(&bytes).map_err(|e| McpError::InvalidPolicy(e.to_string()))?;

        if parsed.version != POLICY_SCHEMA_VERSION {
            return Err(McpError::InvalidPolicy(format!(
                "unsupported policy version {} (expected {POLICY_SCHEMA_VERSION})",
                parsed.version
            )));
        }

        let mut seen_agents = HashSet::new();
        let mut agents = Vec::with_capacity(parsed.agents.len());
        for agent in parsed.agents {
            let normalized = normalize_agent_id(&agent.agent_id)?;
            if !seen_agents.insert(normalized.clone()) {
                return Err(McpError::InvalidPolicy(format!(
                    "duplicate agent_id {normalized:?} in policy file"
                )));
            }

            let mut seen_repos = HashSet::new();
            let mut grants = Vec::with_capacity(agent.grants.len());
            for grant in agent.grants {
                if !seen_repos.insert(grant.repo_id) {
                    return Err(McpError::InvalidPolicy(format!(
                        "duplicate grant for repository {} under agent {normalized:?}",
                        grant.repo_id
                    )));
                }
                grants.push(grant);
            }
            grants.sort_by_key(|g| g.repo_id);
            agents.push(AgentPolicy {
                agent_id: normalized,
                grants,
            });
        }
        agents.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        Ok(agents)
    }

    fn save_unlocked(&self, agents: &[AgentPolicy]) -> Result<(), McpError> {
        let payload = PolicyFile {
            version: POLICY_SCHEMA_VERSION,
            agents: agents.to_vec(),
        };
        let json = serde_json::to_vec_pretty(&payload)
            .map_err(|e| McpError::InvalidPolicy(format!("failed to encode policy: {e}")))?;
        write_file_atomic(&self.path, &json)
    }
}

/// Validate and normalize an MCP `agent_id` to lowercase ASCII `[a-z0-9._-]`.
pub fn normalize_agent_id(raw: &str) -> Result<String, McpError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(McpError::InvalidPolicy("agent_id must not be empty".into()));
    }
    if normalized.len() > MAX_AGENT_ID_LEN {
        return Err(McpError::InvalidPolicy(format!(
            "agent_id exceeds maximum length of {MAX_AGENT_ID_LEN} characters"
        )));
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(McpError::InvalidPolicy(format!(
            "agent_id {raw:?} contains disallowed characters (allowed: ASCII letters, digits, '-', '_', '.')"
        )));
    }
    Ok(normalized)
}

/// Atomically write `bytes` to `path` via a same-directory temp file (`0o600` on Unix), fsync, and rename.
pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), McpError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mcp-policy");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> Result<(), McpError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}
