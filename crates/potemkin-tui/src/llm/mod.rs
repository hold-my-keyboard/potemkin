//! Pluggable streaming LLM client abstraction across OpenAI, Anthropic, local OpenAI-compatible
//! endpoints, and deterministic mock turns (`P7.1`).

pub mod anthropic;
pub mod mock;
pub mod openai;

use std::sync::Arc;

use potemkin::ToolDefinition;
use thiserror::Error;
use tokio::sync::mpsc::UnboundedSender;

pub use mock::MockLlmClient;

/// Errors produced by LLM configuration, HTTP transport, SSE parsing, or vault unlocking.
#[derive(Debug, Error)]
pub enum LlmError {
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("LLM API returned HTTP {status}: {body}")]
    ApiStatus { status: u16, body: String },
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("SSE stream parse error: {0}")]
    StreamParse(String),
    #[error("invalid LLM configuration: {0}")]
    Config(String),
    #[error("vault error: {0}")]
    Vault(#[from] potemkin::VaultError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("LLM stream receiver closed")]
    ChannelClosed,
    #[error("LLM provider error: {0}")]
    Provider(String),
}

/// Supported LLM provider backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LlmProviderKind {
    OpenAi,
    Anthropic,
    LocalOpenAi,
    Mock,
}

/// Resolved host-side LLM client configuration.
///
/// `api_key` is read strictly in the host `potemkin-tui` process and never forwarded into guest
/// sandbox environments.
#[derive(Clone, PartialEq, Eq)]
pub struct LlmConfig {
    pub kind: LlmProviderKind,
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
}

impl std::fmt::Debug for LlmConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmConfig")
            .field("kind", &self.kind)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field(
                "has_api_key",
                &self.api_key.as_ref().is_some_and(|k| !k.is_empty()),
            )
            .finish()
    }
}

/// Conversation message role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatRole {
    System,
    User,
    Assistant,
    Tool,
}

/// Parsed tool invocation requested by an assistant turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolCallRequest {
    pub id: String,
    pub name: String,
    pub arguments: serde_json::Value,
}

/// Single turn in an agent conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: String,
    pub tool_calls: Vec<ToolCallRequest>,
    pub tool_call_id: Option<String>,
}

impl ChatMessage {
    /// Construct a system prompt message.
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::System,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
        }
    }

    /// Construct a user message.
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::User,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
        }
    }

    /// Construct a plain assistant text message.
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::Assistant,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
        }
    }

    /// Construct an assistant message requesting one or more tool calls.
    pub fn assistant_tool_calls(
        content: impl Into<String>,
        tool_calls: Vec<ToolCallRequest>,
    ) -> Self {
        Self {
            role: ChatRole::Assistant,
            content: content.into(),
            tool_calls,
            tool_call_id: None,
        }
    }

    /// Construct a tool result message responding to `tool_call_id`.
    pub fn tool_result(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::Tool,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: Some(tool_call_id.into()),
        }
    }
}

/// Incremental chunk emitted during [`LlmClient::stream_chat`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LlmStreamChunk {
    TextDelta(String),
    ToolCall(ToolCallRequest),
    Done,
    Error(String),
}

/// Pluggable streaming chat + tool-calling client contract.
#[async_trait::async_trait]
pub trait LlmClient: Send + Sync {
    async fn stream_chat(
        &self,
        messages: &[ChatMessage],
        tools: &[ToolDefinition],
        tx: UnboundedSender<LlmStreamChunk>,
    ) -> Result<(), LlmError>;
}

/// HTTP SSE streaming client supporting OpenAI, local OpenAI-compatible servers, and Anthropic.
#[derive(Clone, Debug)]
pub struct HttpLlmClient {
    config: LlmConfig,
    client: reqwest::Client,
}

impl HttpLlmClient {
    /// Construct an [`HttpLlmClient`] with a default `reqwest::Client`.
    pub fn new(config: LlmConfig) -> Result<Self, LlmError> {
        let client = reqwest::Client::builder().build()?;
        Ok(Self { config, client })
    }
}

#[async_trait::async_trait]
impl LlmClient for HttpLlmClient {
    async fn stream_chat(
        &self,
        messages: &[ChatMessage],
        tools: &[ToolDefinition],
        tx: UnboundedSender<LlmStreamChunk>,
    ) -> Result<(), LlmError> {
        match self.config.kind {
            LlmProviderKind::OpenAi | LlmProviderKind::LocalOpenAi => {
                openai::stream_openai_chat(&self.client, &self.config, messages, tools, &tx).await
            }
            LlmProviderKind::Anthropic => {
                anthropic::stream_anthropic_chat(&self.client, &self.config, messages, tools, &tx)
                    .await
            }
            LlmProviderKind::Mock => Err(LlmError::Config(
                "Mock provider requires MockLlmClient rather than HttpLlmClient".to_owned(),
            )),
        }
    }
}

/// Construct an [`LlmClient`] trait object from a resolved [`LlmConfig`].
pub fn build_llm_client(config: LlmConfig) -> Result<Arc<dyn LlmClient>, LlmError> {
    match config.kind {
        LlmProviderKind::Mock => Ok(Arc::new(MockLlmClient::default_demo())),
        LlmProviderKind::OpenAi | LlmProviderKind::LocalOpenAi | LlmProviderKind::Anthropic => {
            Ok(Arc::new(HttpLlmClient::new(config)?))
        }
    }
}

pub(crate) const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_SSE_EVENT_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_TOOL_ARGS_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_PENDING_TOOLS: usize = 64;
pub(crate) const MAX_HTTP_ERROR_BODY_BYTES: usize = 64 * 1024;

pub(crate) fn send_chunk(
    tx: &UnboundedSender<LlmStreamChunk>,
    chunk: LlmStreamChunk,
) -> Result<(), LlmError> {
    tx.send(chunk).map_err(|_| LlmError::ChannelClosed)
}

pub(crate) async fn read_bounded_error_body(resp: reqwest::Response) -> String {
    use futures::StreamExt as _;
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    let mut truncated = false;
    while let Some(item) = stream.next().await {
        let Ok(chunk) = item else {
            break;
        };
        let rem = MAX_HTTP_ERROR_BODY_BYTES.saturating_sub(buf.len());
        if rem == 0 {
            truncated = true;
            break;
        }
        if chunk.len() > rem {
            buf.extend_from_slice(&chunk[..rem]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        text.push_str("... [truncated]");
    }
    text
}

#[derive(Default)]
pub(crate) struct SseLineSplitter {
    line_buf: Vec<u8>,
}

impl SseLineSplitter {
    pub(crate) fn feed_lines<F>(
        &mut self,
        chunk: &[u8],
        tx: &UnboundedSender<LlmStreamChunk>,
        mut on_line: F,
    ) -> Result<bool, LlmError>
    where
        F: FnMut(&str) -> Result<bool, LlmError>,
    {
        let mut pos = 0usize;
        while pos < chunk.len() {
            if let Some(rel_nl) = chunk[pos..].iter().position(|&b| b == b'\n') {
                let seg = &chunk[pos..pos + rel_nl];
                if self.line_buf.len().saturating_add(seg.len()) > MAX_SSE_LINE_BYTES {
                    self.line_buf.clear();
                    let msg = format!("SSE line exceeded {MAX_SSE_LINE_BYTES} byte limit");
                    let _ = tx.send(LlmStreamChunk::Error(msg.clone()));
                    return Err(LlmError::StreamParse(msg));
                }
                let stop = if self.line_buf.is_empty() {
                    let trimmed = seg.strip_suffix(b"\r").unwrap_or(seg);
                    let line = String::from_utf8_lossy(trimmed);
                    on_line(line.as_ref())?
                } else {
                    self.line_buf.extend_from_slice(seg);
                    let trimmed = self.line_buf.strip_suffix(b"\r").unwrap_or(&self.line_buf);
                    let line = String::from_utf8_lossy(trimmed);
                    let stop = on_line(line.as_ref())?;
                    self.line_buf.clear();
                    stop
                };
                pos += rel_nl + 1;
                if stop {
                    self.line_buf.clear();
                    return Ok(true);
                }
            } else {
                let rem = &chunk[pos..];
                if self.line_buf.len().saturating_add(rem.len()) > MAX_SSE_LINE_BYTES {
                    self.line_buf.clear();
                    let msg = format!("SSE line exceeded {MAX_SSE_LINE_BYTES} byte limit");
                    let _ = tx.send(LlmStreamChunk::Error(msg.clone()));
                    return Err(LlmError::StreamParse(msg));
                }
                self.line_buf.extend_from_slice(rem);
                break;
            }
        }
        Ok(false)
    }

    pub(crate) fn flush_tail<F>(&mut self, mut on_line: F) -> Result<(), LlmError>
    where
        F: FnMut(&str) -> Result<(), LlmError>,
    {
        if self.line_buf.is_empty() {
            return Ok(());
        }
        let mut raw = std::mem::take(&mut self.line_buf);
        if raw.last() == Some(&b'\r') {
            raw.pop();
        }
        let line = String::from_utf8_lossy(&raw);
        on_line(line.as_ref())
    }

    pub(crate) fn clear(&mut self) {
        self.line_buf.clear();
    }
}
