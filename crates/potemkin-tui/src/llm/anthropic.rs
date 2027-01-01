//! Anthropic Messages API SSE streaming client (`P7.1`).

use std::collections::BTreeMap;

use bytes::Bytes;
use futures::StreamExt as _;
use potemkin::ToolDefinition;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedSender;

use super::{
    ChatMessage, ChatRole, LlmConfig, LlmError, LlmStreamChunk, MAX_PENDING_TOOLS,
    MAX_SSE_EVENT_BYTES, MAX_TOOL_ARGS_BYTES, SseLineSplitter, ToolCallRequest,
    read_bounded_error_body, send_chunk,
};

const ANTHROPIC_VERSION: &str = "2023-06-01";
const DEFAULT_MAX_TOKENS: u32 = 4096;

#[derive(Serialize)]
struct AnthropicRequest<'a> {
    model: &'a str,
    max_tokens: u32,
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    system: Option<String>,
    messages: Vec<AnthropicMessage>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tools: Vec<AnthropicTool<'a>>,
}

#[derive(Serialize)]
struct AnthropicMessage {
    role: &'static str,
    content: Vec<AnthropicContentBlockOut>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AnthropicContentBlockOut {
    Text {
        text: String,
    },
    ToolUse {
        id: String,
        name: String,
        input: serde_json::Value,
    },
    ToolResult {
        tool_use_id: String,
        content: String,
    },
}

#[derive(Serialize)]
struct AnthropicTool<'a> {
    name: &'a str,
    description: &'a str,
    input_schema: &'a serde_json::Value,
}

#[derive(Deserialize)]
struct AnthropicEventPayload {
    #[serde(rename = "type", default)]
    event_type: Option<String>,
    #[serde(default)]
    index: Option<usize>,
    #[serde(default)]
    content_block: Option<AnthropicContentBlockIn>,
    #[serde(default)]
    delta: Option<AnthropicDeltaIn>,
    #[serde(default)]
    error: Option<AnthropicErrorIn>,
}

#[derive(Deserialize)]
struct AnthropicContentBlockIn {
    #[serde(rename = "type", default)]
    block_type: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    input: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct AnthropicDeltaIn {
    #[serde(rename = "type", default)]
    delta_type: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    partial_json: Option<String>,
}

#[derive(Deserialize)]
struct AnthropicErrorIn {
    #[serde(default)]
    message: Option<String>,
}

struct PendingToolUse {
    id: String,
    name: String,
    partial_json: String,
    initial_input: Option<serde_json::Value>,
}

#[derive(Default)]
struct AnthropicParserState {
    current_event_name: Option<String>,
    event_data_lines: Vec<String>,
    event_data_bytes: usize,
    pending_tools: BTreeMap<usize, PendingToolUse>,
    finished: bool,
}

/// Incremental SSE parser for Anthropic `/v1/messages` streams.
#[derive(Default)]
pub struct AnthropicStreamParser {
    splitter: SseLineSplitter,
    state: AnthropicParserState,
}

impl AnthropicStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed an arbitrary byte chunk from an Anthropic SSE response body.
    pub fn feed(
        &mut self,
        chunk: &[u8],
        tx: &UnboundedSender<LlmStreamChunk>,
    ) -> Result<(), LlmError> {
        if self.state.finished {
            return Ok(());
        }
        let state = &mut self.state;
        match self
            .splitter
            .feed_lines(chunk, tx, |line| state.process_line(line, tx))
        {
            Ok(_) => Ok(()),
            Err(err) => {
                self.state.finished = true;
                self.splitter.clear();
                Err(err)
            }
        }
    }

    /// Flush any pending buffered event when the HTTP stream reaches EOF.
    pub fn finish(&mut self, tx: &UnboundedSender<LlmStreamChunk>) -> Result<(), LlmError> {
        if self.state.finished {
            return Ok(());
        }
        let state = &mut self.state;
        if let Err(err) = self
            .splitter
            .flush_tail(|line| state.process_line(line, tx).map(|_| ()))
        {
            self.state.finished = true;
            return Err(err);
        }
        if !self.state.finished {
            self.state.dispatch_event(tx)?;
        }
        if !self.state.finished {
            self.state.flush_all_pending_tools(tx)?;
            self.state.finished = true;
            send_chunk(tx, LlmStreamChunk::Done)?;
        }
        Ok(())
    }
}

impl AnthropicParserState {
    fn fail_parse(&mut self, tx: &UnboundedSender<LlmStreamChunk>, msg: String) -> LlmError {
        self.finished = true;
        self.current_event_name = None;
        self.event_data_lines.clear();
        self.event_data_bytes = 0;
        let _ = tx.send(LlmStreamChunk::Error(msg.clone()));
        LlmError::StreamParse(msg)
    }

    fn process_line(
        &mut self,
        line: &str,
        tx: &UnboundedSender<LlmStreamChunk>,
    ) -> Result<bool, LlmError> {
        if line.is_empty() {
            self.dispatch_event(tx)?;
            return Ok(self.finished);
        }
        if line.starts_with(':') {
            return Ok(false);
        }
        if let Some(rest) = line.strip_prefix("event:") {
            self.current_event_name = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("data:") {
            let data = rest.strip_prefix(' ').unwrap_or(rest);
            let next_bytes = self
                .event_data_bytes
                .saturating_add(data.len())
                .saturating_add(1);
            if next_bytes > MAX_SSE_EVENT_BYTES {
                return Err(self.fail_parse(
                    tx,
                    format!("Anthropic SSE event exceeded {MAX_SSE_EVENT_BYTES} byte limit"),
                ));
            }
            self.event_data_bytes = next_bytes;
            self.event_data_lines.push(data.to_owned());
        }
        Ok(false)
    }

    fn dispatch_event(&mut self, tx: &UnboundedSender<LlmStreamChunk>) -> Result<(), LlmError> {
        let event_name = self.current_event_name.take();
        if self.event_data_lines.is_empty() {
            return Ok(());
        }
        let payload = self.event_data_lines.join("\n");
        self.event_data_lines.clear();
        self.event_data_bytes = 0;

        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return Ok(());
        }

        let parsed: AnthropicEventPayload = match serde_json::from_str(trimmed) {
            Ok(ev) => ev,
            Err(e) => {
                return Err(self.fail_parse(tx, format!("invalid Anthropic SSE JSON chunk: {e}")));
            }
        };

        let effective_type = parsed
            .event_type
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(event_name.as_deref())
            .unwrap_or("");

        match effective_type {
            "ping" | "message_start" | "message_delta" => {}
            "content_block_start" => {
                let idx = parsed.index.unwrap_or(0);
                if let Some(block) = parsed.content_block {
                    match block.block_type.as_deref().unwrap_or("") {
                        "text" => {
                            if let Some(text) = block.text
                                && !text.is_empty()
                            {
                                send_chunk(tx, LlmStreamChunk::TextDelta(text))?;
                            }
                        }
                        "tool_use" => {
                            if !self.pending_tools.contains_key(&idx)
                                && self.pending_tools.len() >= MAX_PENDING_TOOLS
                            {
                                return Err(self.fail_parse(
                                    tx,
                                    format!(
                                        "Anthropic stream exceeded maximum {MAX_PENDING_TOOLS} pending tool calls"
                                    ),
                                ));
                            }
                            let id = block.id.unwrap_or_else(|| format!("toolu_{idx}"));
                            let name = block.name.unwrap_or_default();
                            if name.is_empty() {
                                return Err(self.fail_parse(
                                    tx,
                                    format!(
                                        "Anthropic tool_use block at index {idx} missing tool name"
                                    ),
                                ));
                            }
                            self.pending_tools.insert(
                                idx,
                                PendingToolUse {
                                    id,
                                    name,
                                    partial_json: String::new(),
                                    initial_input: block.input,
                                },
                            );
                        }
                        _ => {}
                    }
                }
            }
            "content_block_delta" => {
                let idx = parsed.index.unwrap_or(0);
                if let Some(delta) = parsed.delta {
                    match delta.delta_type.as_deref().unwrap_or("") {
                        "text_delta" => {
                            if let Some(text) = delta.text
                                && !text.is_empty()
                            {
                                send_chunk(tx, LlmStreamChunk::TextDelta(text))?;
                            }
                        }
                        "input_json_delta" => {
                            if let Some(partial) = delta.partial_json {
                                let too_big = self.pending_tools.get(&idx).is_some_and(|tool| {
                                    tool.partial_json.len().saturating_add(partial.len())
                                        > MAX_TOOL_ARGS_BYTES
                                });
                                if too_big {
                                    return Err(self.fail_parse(
                                        tx,
                                        format!(
                                            "Anthropic tool arguments exceeded {MAX_TOOL_ARGS_BYTES} byte limit"
                                        ),
                                    ));
                                }
                                if let Some(tool) = self.pending_tools.get_mut(&idx) {
                                    tool.partial_json.push_str(&partial);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "content_block_stop" => {
                let idx = parsed.index.unwrap_or(0);
                if let Some(tool) = self.pending_tools.remove(&idx)
                    && let Err(err) = emit_tool_use(tool, tx)
                {
                    self.finished = true;
                    return Err(err);
                }
            }
            "message_stop" => {
                self.flush_all_pending_tools(tx)?;
                if !self.finished {
                    self.finished = true;
                    send_chunk(tx, LlmStreamChunk::Done)?;
                }
            }
            "error" => {
                let msg = parsed
                    .error
                    .and_then(|e| e.message)
                    .unwrap_or_else(|| String::from("Anthropic stream error"));
                let _ = tx.send(LlmStreamChunk::Error(msg.clone()));
                self.finished = true;
                return Err(LlmError::Provider(msg));
            }
            _ => {}
        }
        Ok(())
    }

    fn flush_all_pending_tools(
        &mut self,
        tx: &UnboundedSender<LlmStreamChunk>,
    ) -> Result<(), LlmError> {
        let pending = std::mem::take(&mut self.pending_tools);
        for (_, tool) in pending {
            if let Err(err) = emit_tool_use(tool, tx) {
                self.finished = true;
                return Err(err);
            }
        }
        Ok(())
    }
}

fn emit_tool_use(
    tool: PendingToolUse,
    tx: &UnboundedSender<LlmStreamChunk>,
) -> Result<(), LlmError> {
    let trimmed = tool.partial_json.trim();
    let arguments = if !trimmed.is_empty() {
        serde_json::from_str(trimmed).map_err(|e| {
            let msg = format!(
                "invalid JSON arguments for Anthropic tool '{}': {e}",
                tool.name
            );
            let _ = tx.send(LlmStreamChunk::Error(msg.clone()));
            LlmError::StreamParse(msg)
        })?
    } else if let Some(initial) = tool.initial_input.filter(|v| !v.is_null()) {
        initial
    } else {
        serde_json::json!({})
    };

    send_chunk(
        tx,
        LlmStreamChunk::ToolCall(ToolCallRequest {
            id: tool.id,
            name: tool.name,
            arguments,
        }),
    )
}

pub(crate) fn anthropic_messages_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/messages") {
        trimmed.to_owned()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/messages")
    } else {
        format!("{trimmed}/v1/messages")
    }
}

pub(crate) fn build_anthropic_request_body<'a>(
    config: &'a LlmConfig,
    messages: &'a [ChatMessage],
    tools: &'a [ToolDefinition],
) -> serde_json::Value {
    let mut system_parts = Vec::new();
    let mut out_msgs: Vec<AnthropicMessage> = Vec::new();

    for msg in messages {
        match msg.role {
            ChatRole::System => {
                if !msg.content.is_empty() {
                    system_parts.push(msg.content.clone());
                }
            }
            ChatRole::User => {
                out_msgs.push(AnthropicMessage {
                    role: "user",
                    content: vec![AnthropicContentBlockOut::Text {
                        text: msg.content.clone(),
                    }],
                });
            }
            ChatRole::Assistant => {
                let mut blocks = Vec::new();
                if !msg.content.is_empty() {
                    blocks.push(AnthropicContentBlockOut::Text {
                        text: msg.content.clone(),
                    });
                }
                for tc in &msg.tool_calls {
                    blocks.push(AnthropicContentBlockOut::ToolUse {
                        id: tc.id.clone(),
                        name: tc.name.clone(),
                        input: tc.arguments.clone(),
                    });
                }
                if blocks.is_empty() {
                    blocks.push(AnthropicContentBlockOut::Text {
                        text: String::new(),
                    });
                }
                out_msgs.push(AnthropicMessage {
                    role: "assistant",
                    content: blocks,
                });
            }
            ChatRole::Tool => {
                let block = AnthropicContentBlockOut::ToolResult {
                    tool_use_id: msg.tool_call_id.clone().unwrap_or_default(),
                    content: msg.content.clone(),
                };
                // Coalesce consecutive tool results into a single user message per Anthropic rules.
                if let Some(last) = out_msgs.last_mut()
                    && last.role == "user"
                    && last
                        .content
                        .iter()
                        .all(|b| matches!(b, AnthropicContentBlockOut::ToolResult { .. }))
                {
                    last.content.push(block);
                } else {
                    out_msgs.push(AnthropicMessage {
                        role: "user",
                        content: vec![block],
                    });
                }
            }
        }
    }

    let system = if system_parts.is_empty() {
        None
    } else {
        Some(system_parts.join("\n\n"))
    };

    let mapped_tools = tools
        .iter()
        .map(|t| AnthropicTool {
            name: &t.name,
            description: &t.description,
            input_schema: &t.parameters_schema,
        })
        .collect();

    let req = AnthropicRequest {
        model: &config.model,
        max_tokens: DEFAULT_MAX_TOKENS,
        stream: true,
        system,
        messages: out_msgs,
        tools: mapped_tools,
    };
    serde_json::to_value(req).unwrap_or_else(|_| serde_json::json!({}))
}

pub(crate) async fn stream_anthropic_chat(
    client: &reqwest::Client,
    config: &LlmConfig,
    messages: &[ChatMessage],
    tools: &[ToolDefinition],
    tx: &UnboundedSender<LlmStreamChunk>,
) -> Result<(), LlmError> {
    if config.api_key.as_deref().is_none_or(str::is_empty)
        && config.base_url.contains("api.anthropic.com")
    {
        return Err(LlmError::Config(
            "ANTHROPIC_API_KEY not set (set ANTHROPIC_API_KEY or pass --api-key-env)".to_owned(),
        ));
    }

    let url = anthropic_messages_url(&config.base_url);
    let body = build_anthropic_request_body(config, messages, tools);
    let mut req = client
        .post(url)
        .header("anthropic-version", ANTHROPIC_VERSION)
        .json(&body);

    if let Some(key) = config.api_key.as_deref().filter(|k| !k.is_empty()) {
        req = req.header("x-api-key", key);
    }

    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        let err_body = read_bounded_error_body(resp).await;
        let _ = tx.send(LlmStreamChunk::Error(format!(
            "HTTP {}: {}",
            status.as_u16(),
            err_body
        )));
        return Err(LlmError::ApiStatus {
            status: status.as_u16(),
            body: err_body,
        });
    }

    let mut parser = AnthropicStreamParser::new();
    let mut stream = resp.bytes_stream();
    while let Some(item) = stream.next().await {
        let bytes: Bytes = item?;
        parser.feed(&bytes, tx)?;
    }
    parser.finish(tx)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use tokio::sync::mpsc;

    use super::*;
    use crate::llm::LlmProviderKind;

    #[test]
    fn anthropic_sse_parses_text_and_tool_use_json_delta() {
        let sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\"}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Checking \"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"workspace...\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_99\",\"name\":\"python\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"code\\\": \"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"print(42)\\\"}\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut parser = AnthropicStreamParser::new();
        for chunk in sse.as_bytes().chunks(11) {
            parser.feed(chunk, &tx).unwrap();
        }
        parser.finish(&tx).unwrap();

        let mut received = Vec::new();
        while let Ok(item) = rx.try_recv() {
            received.push(item);
        }

        assert_eq!(
            received,
            vec![
                LlmStreamChunk::TextDelta("Checking ".to_owned()),
                LlmStreamChunk::TextDelta("workspace...".to_owned()),
                LlmStreamChunk::ToolCall(ToolCallRequest {
                    id: "toolu_99".to_owned(),
                    name: "python".to_owned(),
                    arguments: serde_json::json!({"code": "print(42)"}),
                }),
                LlmStreamChunk::Done,
            ]
        );
    }

    #[test]
    fn anthropic_request_coalesces_tool_results_and_system_prompt() {
        let config = LlmConfig {
            kind: LlmProviderKind::Anthropic,
            base_url: "https://api.anthropic.com".to_owned(),
            model: "claude-sonnet-4-20250514".to_owned(),
            api_key: Some("host-secret-key".to_owned()),
        };
        assert_eq!(
            anthropic_messages_url(&config.base_url),
            "https://api.anthropic.com/v1/messages"
        );
        assert_eq!(
            anthropic_messages_url("https://proxy.local/v1/"),
            "https://proxy.local/v1/messages"
        );

        let msgs = vec![
            ChatMessage::system("System rule 1."),
            ChatMessage::user("Inspect files"),
            ChatMessage::assistant_tool_calls(
                "",
                vec![
                    ToolCallRequest {
                        id: "t1".to_owned(),
                        name: "read_file".to_owned(),
                        arguments: serde_json::json!({"path": "/a"}),
                    },
                    ToolCallRequest {
                        id: "t2".to_owned(),
                        name: "read_file".to_owned(),
                        arguments: serde_json::json!({"path": "/b"}),
                    },
                ],
            ),
            ChatMessage::tool_result("t1", "alpha"),
            ChatMessage::tool_result("t2", "beta"),
        ];

        let body = build_anthropic_request_body(&config, &msgs, &[]);
        assert_eq!(body["system"], "System rule 1.");
        assert_eq!(body["messages"].as_array().unwrap().len(), 3);
        assert_eq!(body["messages"][2]["role"], "user");
        assert_eq!(body["messages"][2]["content"].as_array().unwrap().len(), 2);
        assert_eq!(body["messages"][2]["content"][0]["type"], "tool_result");
        assert_eq!(body["messages"][2]["content"][1]["tool_use_id"], "t2");
    }

    #[test]
    fn anthropic_sse_handles_explicit_json_null_fields() {
        let sse = concat!(
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":null,\"content_block\":null}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":null}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":null}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_n\",\"name\":\"bash\",\"input\":null}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":null}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut parser = AnthropicStreamParser::new();
        parser.feed(sse.as_bytes(), &tx).unwrap();
        parser.finish(&tx).unwrap();

        let mut received = Vec::new();
        while let Ok(item) = rx.try_recv() {
            received.push(item);
        }
        assert_eq!(
            received,
            vec![
                LlmStreamChunk::TextDelta("ok".to_owned()),
                LlmStreamChunk::ToolCall(ToolCallRequest {
                    id: "toolu_n".to_owned(),
                    name: "bash".to_owned(),
                    arguments: serde_json::json!({}),
                }),
                LlmStreamChunk::Done,
            ]
        );
    }

    #[test]
    fn anthropic_sse_malformed_json_and_oversized_payloads_set_finished() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut parser = AnthropicStreamParser::new();
        assert!(matches!(
            parser.feed(b"data: {bad-json\n\n", &tx).unwrap_err(),
            LlmError::StreamParse(_)
        ));
        parser
            .feed(
                b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
                &tx,
            )
            .unwrap();
        parser.finish(&tx).unwrap();
        let mut chunks = Vec::new();
        while let Ok(c) = rx.try_recv() {
            chunks.push(c);
        }
        assert_eq!(chunks.len(), 1);
        assert!(matches!(chunks[0], LlmStreamChunk::Error(_)));

        let (tx2, _rx2) = mpsc::unbounded_channel();
        let mut parser2 = AnthropicStreamParser::new();
        let huge_line = vec![b'z'; super::super::MAX_SSE_LINE_BYTES + 16];
        assert!(matches!(
            parser2.feed(&huge_line, &tx2).unwrap_err(),
            LlmError::StreamParse(_)
        ));

        let (tx3, _rx3) = mpsc::unbounded_channel();
        let mut parser3 = AnthropicStreamParser::new();
        parser3
            .feed(
                b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"bash\"}}\n\n",
                &tx3,
            )
            .unwrap();
        let half = "a".repeat(super::super::MAX_TOOL_ARGS_BYTES / 2 + 100);
        let d1 = format!(
            "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"{half}\"}}}}\n\n"
        );
        parser3.feed(d1.as_bytes(), &tx3).unwrap();
        assert!(matches!(
            parser3.feed(d1.as_bytes(), &tx3).unwrap_err(),
            LlmError::StreamParse(_)
        ));
        assert!(parser3.finish(&tx3).is_ok());
    }
}
