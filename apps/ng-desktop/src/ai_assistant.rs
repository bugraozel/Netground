//! Read-only & drafting AI assistant client (Ollama & OpenAI-compatible BYOK)
//! with strict path boundary enforcement, pre-send context preview, and bounded HTTP I/O.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use ng_vcs::{compute_repo_diff, read_file_content};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::backend::DesktopBackendError;

/// Hard maximum total context size (selected files + optional diff) sent to an AI endpoint (256 KiB).
pub const MAX_AI_CONTEXT_BYTES: usize = 256 * 1024;
/// Hard maximum prompt byte length accepted by [`AiAssistant::run_assistant`] (32 KiB).
pub const MAX_AI_PROMPT_BYTES: usize = 32 * 1024;
/// Hard maximum HTTP response body size read from an AI endpoint (2 MiB).
pub const MAX_AI_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

const AI_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const AI_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_ERROR_BODY_SNIPPET_BYTES: usize = 512;

/// Supported AI inference provider wire protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AiProviderKind {
    Ollama,
    OpenAiCompatible,
}

/// Endpoint configuration for local (Ollama / LM Studio) or BYOK OpenAI-compatible inference.
///
/// `api_key` is redacted in [`fmt::Debug`] and skipped during serialization so secrets are never
/// logged or written to disk.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiEndpointConfig {
    pub provider: AiProviderKind,
    pub base_url: String,
    pub model: String,
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "deserialize_optional_zeroizing_string"
    )]
    pub api_key: Option<Zeroizing<String>>,
}

impl fmt::Debug for AiEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiEndpointConfig")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

fn deserialize_optional_zeroizing_string<'de, D>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw.map(Zeroizing::new))
}

/// Metadata summary for a single file included in [`AiContextPreview`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiContextFileSummary {
    pub path: String,
    pub bytes: usize,
    pub line_count: usize,
}

/// Pre-send transparency summary showing every file and byte count before any AI HTTP call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiContextPreview {
    pub repo_name: String,
    pub files: Vec<AiContextFileSummary>,
    pub include_diff: bool,
    pub diff_bytes: usize,
    pub total_bytes: usize,
}

/// Supported read-only and drafting modes for [`AiAssistant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AiTaskMode {
    AskQuestion,
    CodeReview,
    DraftCommitAndPing,
}

/// Structured AI response paired with the exact [`AiContextPreview`] sent to the model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiResponse {
    pub reply: String,
    pub model: String,
    pub preview: AiContextPreview,
}

struct PreparedAiContext {
    preview: AiContextPreview,
    files: Vec<(String, String)>,
    diff: Option<String>,
}

/// Strictly read-only & drafting AI assistant client operating solely in-process inside Rust.
pub struct AiAssistant;

impl AiAssistant {
    /// Validate every user-selected path through `ng-vcs` (rejecting `.git`, `.netground`, `..`,
    /// symlinks, non-regular files, and binary files), deduplicate normalized paths, optionally
    /// compute the repository diff, and enforce the [`MAX_AI_CONTEXT_BYTES`] (256 KiB) cap.
    pub fn build_context_preview(
        repo_path: &Path,
        repo_name: &str,
        selected_paths: &[String],
        include_diff: bool,
    ) -> Result<AiContextPreview, DesktopBackendError> {
        Ok(build_prepared_context(repo_path, repo_name, selected_paths, include_diff)?.preview)
    }

    /// Execute a read-only question, code review, or commit+ping draft against Ollama or an
    /// OpenAI-compatible endpoint.
    ///
    /// Context paths, binary checks, the 256 KiB cap, prompt bounds, model, and endpoint URL are
    /// validated strictly BEFORE any outbound HTTP request is attempted.
    pub async fn run_assistant(
        config: &AiEndpointConfig,
        repo_path: &Path,
        repo_name: &str,
        selected_paths: &[String],
        include_diff: bool,
        mode: AiTaskMode,
        prompt: &str,
    ) -> Result<AiResponse, DesktopBackendError> {
        let prepared = build_prepared_context(repo_path, repo_name, selected_paths, include_diff)?;
        let validated_prompt = validate_prompt(prompt)?;
        let validated_model = validate_model(&config.model)?;
        let endpoint_url = build_endpoint_url(config.provider, &config.base_url)?;
        let bearer_key = validate_api_key(config.api_key.as_ref())?;

        let system_prompt = system_prompt_for_mode(mode);
        let user_prompt = render_user_prompt(&prepared, validated_prompt);

        let client = reqwest::Client::builder()
            .connect_timeout(AI_CONNECT_TIMEOUT)
            .timeout(AI_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| DesktopBackendError::AiEndpoint(e.to_string()))?;

        let payload = json!({
            "model": validated_model,
            "stream": false,
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_prompt }
            ]
        });

        let mut req = client.post(&endpoint_url).json(&payload);
        if config.provider == AiProviderKind::OpenAiCompatible {
            if let Some(key) = bearer_key {
                req = req.bearer_auth(key.as_str());
            }
        }

        let resp = req
            .send()
            .await
            .map_err(|e| DesktopBackendError::AiEndpoint(e.to_string()))?;
        let status = resp.status();
        let body = read_bounded_response(resp).await?;

        if !status.is_success() {
            let snippet = format_error_snippet(&body);
            return Err(DesktopBackendError::AiEndpoint(format!(
                "HTTP {}: {}",
                status.as_u16(),
                snippet
            )));
        }

        let (reply, response_model) = parse_provider_response(config.provider, &body)?;
        Ok(AiResponse {
            reply,
            model: response_model.unwrap_or_else(|| validated_model.to_owned()),
            preview: prepared.preview,
        })
    }
}

fn build_prepared_context(
    repo_path: &Path,
    repo_name: &str,
    selected_paths: &[String],
    include_diff: bool,
) -> Result<PreparedAiContext, DesktopBackendError> {
    let trimmed_repo_name = repo_name.trim();
    if trimmed_repo_name.is_empty() {
        return Err(DesktopBackendError::InvalidArgument(
            "repo_name must not be empty".to_owned(),
        ));
    }

    let mut seen_paths = HashSet::new();
    let mut file_summaries = Vec::new();
    let mut file_contents = Vec::new();
    let mut total_bytes: usize = 0;

    for raw_path in selected_paths {
        let view = read_file_content(repo_path, raw_path, None)?;
        if view.is_binary {
            return Err(DesktopBackendError::InvalidArgument(format!(
                "cannot include binary file in AI context: {}",
                view.path
            )));
        }
        if view.truncated {
            return Err(DesktopBackendError::InvalidArgument(
                "AI context exceeds 256 KiB limit".to_owned(),
            ));
        }
        let content = view.content.ok_or_else(|| {
            DesktopBackendError::InvalidArgument(format!(
                "file content unavailable for AI context: {}",
                view.path
            ))
        })?;

        if !seen_paths.insert(view.path.clone()) {
            continue;
        }

        let bytes = content.len();
        total_bytes = total_bytes.checked_add(bytes).ok_or_else(|| {
            DesktopBackendError::InvalidArgument("AI context exceeds 256 KiB limit".to_owned())
        })?;
        if total_bytes > MAX_AI_CONTEXT_BYTES {
            return Err(DesktopBackendError::InvalidArgument(
                "AI context exceeds 256 KiB limit".to_owned(),
            ));
        }

        file_summaries.push(AiContextFileSummary {
            path: view.path.clone(),
            bytes,
            line_count: view.line_count,
        });
        file_contents.push((view.path, content));
    }

    let (diff_text, diff_bytes) = if include_diff {
        let diff = compute_repo_diff(repo_path, None, None)?;
        let len = diff.len();
        total_bytes = total_bytes.checked_add(len).ok_or_else(|| {
            DesktopBackendError::InvalidArgument("AI context exceeds 256 KiB limit".to_owned())
        })?;
        if total_bytes > MAX_AI_CONTEXT_BYTES {
            return Err(DesktopBackendError::InvalidArgument(
                "AI context exceeds 256 KiB limit".to_owned(),
            ));
        }
        (Some(diff), len)
    } else {
        (None, 0)
    };

    Ok(PreparedAiContext {
        preview: AiContextPreview {
            repo_name: trimmed_repo_name.to_owned(),
            files: file_summaries,
            include_diff,
            diff_bytes,
            total_bytes,
        },
        files: file_contents,
        diff: diff_text,
    })
}

fn validate_prompt(prompt: &str) -> Result<&str, DesktopBackendError> {
    if prompt.len() > MAX_AI_PROMPT_BYTES {
        return Err(DesktopBackendError::InvalidArgument(
            "AI prompt exceeds 32 KiB limit".to_owned(),
        ));
    }
    let trimmed = prompt.trim();
    if trimmed.is_empty() {
        return Err(DesktopBackendError::InvalidArgument(
            "AI prompt must not be empty".to_owned(),
        ));
    }
    Ok(trimmed)
}

fn validate_model(model: &str) -> Result<&str, DesktopBackendError> {
    let trimmed = model.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(DesktopBackendError::InvalidArgument(
            "AI model must be a non-empty string without control characters".to_owned(),
        ));
    }
    Ok(trimmed)
}

fn validate_api_key(
    api_key: Option<&Zeroizing<String>>,
) -> Result<Option<&Zeroizing<String>>, DesktopBackendError> {
    let Some(key) = api_key else {
        return Ok(None);
    };
    if key.trim().is_empty() || key.chars().any(|c| c.is_control()) {
        return Err(DesktopBackendError::InvalidArgument(
            "AI API key must not be empty or contain control characters".to_owned(),
        ));
    }
    Ok(Some(key))
}

fn build_endpoint_url(
    provider: AiProviderKind,
    raw_base_url: &str,
) -> Result<String, DesktopBackendError> {
    let trimmed = raw_base_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DesktopBackendError::InvalidServerUrl(
            raw_base_url.to_owned(),
        ));
    }

    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| DesktopBackendError::InvalidServerUrl(raw_base_url.to_owned()))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(DesktopBackendError::InvalidServerUrl(
            raw_base_url.to_owned(),
        ));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(DesktopBackendError::InvalidServerUrl(
            raw_base_url.to_owned(),
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| DesktopBackendError::InvalidServerUrl(raw_base_url.to_owned()))?;
    if scheme == "http" && !is_loopback_host(host) {
        return Err(DesktopBackendError::InvalidServerUrl(format!(
            "{trimmed} (plaintext http:// is restricted to loopback; use https:// for remote endpoints)"
        )));
    }

    let base = parsed.as_str().trim_end_matches('/');
    let endpoint = match provider {
        AiProviderKind::Ollama => format!("{base}/api/chat"),
        AiProviderKind::OpenAiCompatible => {
            if base.ends_with("/v1") {
                format!("{base}/chat/completions")
            } else {
                format!("{base}/v1/chat/completions")
            }
        }
    };
    Ok(endpoint)
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn system_prompt_for_mode(mode: AiTaskMode) -> &'static str {
    match mode {
        AiTaskMode::AskQuestion => {
            "You are a read-only Netground code assistant. Answer strictly using the explicitly provided repository files and diff. Never claim to modify files, run commands, commit, or push."
        }
        AiTaskMode::CodeReview => {
            "You are a read-only Netground security and code reviewer. Review only the explicitly provided repository files and diff for bugs, security risks, and edge cases. Never claim to modify files or execute commands."
        }
        AiTaskMode::DraftCommitAndPing => {
            "You are a read-only Netground drafting assistant. Based only on the explicitly provided files and diff, draft a clear commit message and a concise team ping message for the user to review manually. Never claim to commit or push."
        }
    }
}

fn render_user_prompt(prepared: &PreparedAiContext, prompt: &str) -> String {
    let mut out = String::new();
    out.push_str("Repository: ");
    out.push_str(&prepared.preview.repo_name);
    out.push('\n');

    for (path, content) in &prepared.files {
        out.push_str("\n--- File: ");
        out.push_str(path);
        out.push_str(" ---\n");
        out.push_str(content);
        if !content.ends_with('\n') {
            out.push('\n');
        }
    }

    if let Some(ref diff) = prepared.diff {
        out.push_str("\n--- Working Tree Diff ---\n");
        if diff.is_empty() {
            out.push_str("(no uncommitted changes)\n");
        } else {
            out.push_str(diff);
            if !diff.ends_with('\n') {
                out.push('\n');
            }
        }
    }

    out.push_str("\n--- User Request ---\n");
    out.push_str(prompt);
    out
}

async fn read_bounded_response(
    mut resp: reqwest::Response,
) -> Result<Vec<u8>, DesktopBackendError> {
    if let Some(len) = resp.content_length() {
        if len > MAX_AI_RESPONSE_BYTES as u64 {
            return Err(DesktopBackendError::AiEndpoint(format!(
                "AI response exceeds {MAX_AI_RESPONSE_BYTES} byte limit"
            )));
        }
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| DesktopBackendError::AiEndpoint(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_AI_RESPONSE_BYTES {
            return Err(DesktopBackendError::AiEndpoint(format!(
                "AI response exceeds {MAX_AI_RESPONSE_BYTES} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn format_error_snippet(body: &[u8]) -> String {
    let slice = if body.len() > MAX_ERROR_BODY_SNIPPET_BYTES {
        &body[..MAX_ERROR_BODY_SNIPPET_BYTES]
    } else {
        body
    };
    let text = String::from_utf8_lossy(slice);
    let collapsed = text.trim();
    if collapsed.is_empty() {
        "empty error response".to_owned()
    } else {
        collapsed.to_owned()
    }
}

#[derive(Deserialize)]
struct OllamaChatResponse {
    model: Option<String>,
    message: Option<OllamaMessage>,
}

#[derive(Deserialize)]
struct OllamaMessage {
    content: Option<String>,
}

#[derive(Deserialize)]
struct OpenAiChatResponse {
    model: Option<String>,
    choices: Option<Vec<OpenAiChoice>>,
}

#[derive(Deserialize)]
struct OpenAiChoice {
    message: Option<OpenAiMessage>,
}

#[derive(Deserialize)]
struct OpenAiMessage {
    content: Option<String>,
}

fn parse_provider_response(
    provider: AiProviderKind,
    body: &[u8],
) -> Result<(String, Option<String>), DesktopBackendError> {
    match provider {
        AiProviderKind::Ollama => {
            let parsed: OllamaChatResponse = serde_json::from_slice(body)?;
            let content = parsed.message.and_then(|m| m.content).ok_or_else(|| {
                DesktopBackendError::AiEndpoint(
                    "Ollama response missing message.content".to_owned(),
                )
            })?;
            if content.trim().is_empty() {
                return Err(DesktopBackendError::AiEndpoint(
                    "Ollama response returned empty content".to_owned(),
                ));
            }
            Ok((content, parsed.model))
        }
        AiProviderKind::OpenAiCompatible => {
            let parsed: OpenAiChatResponse = serde_json::from_slice(body)?;
            let content = parsed
                .choices
                .and_then(|mut choices| choices.drain(..).next())
                .and_then(|choice| choice.message)
                .and_then(|msg| msg.content)
                .ok_or_else(|| {
                    DesktopBackendError::AiEndpoint(
                        "OpenAI-compatible response missing choices[0].message.content".to_owned(),
                    )
                })?;
            if content.trim().is_empty() {
                return Err(DesktopBackendError::AiEndpoint(
                    "OpenAI-compatible response returned empty content".to_owned(),
                ));
            }
            Ok((content, parsed.model))
        }
    }
}
