//! OpenAI and local OpenAI-compatible SSE streaming client (`P7.1`).

use std::collections::BTreeMap;

use bytes::Bytes;
use futures::StreamExt as _;
use potemkin::ToolDefinition;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedSender;

use super::{
    ChatMessage, ChatRole, LlmConfig, LlmError, LlmProviderKind, LlmStreamChunk, MAX_PENDING_TOOLS,
    MAX_SSE_EVENT_BYTES, MAX_TOOL_ARGS_BYTES, SseLineSplitter, ToolCallRequest,
    read_bounded_error_body, send_chunk,
};

#[derive(Serialize)]
struct OpenAiChatRequest<'a> {
    model: &'a str,
    messages: Vec<OpenAiMessage>,
    stream: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tools: Vec<OpenAiTool<'a>>,
}

#[derive(Serialize)]
struct OpenAiMessage {
    role: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_calls: Vec<OpenAiToolCallOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<String>,
}

#[derive(Serialize)]
struct OpenAiToolCallOut {
    id: String,
    #[serde(rename = "type")]
    kind: &'static str,
    function: OpenAiFunctionCallOut,
}

#[derive(Serialize)]
struct OpenAiFunctionCallOut {
    name: String,
    arguments: String,
}

#[derive(Serialize)]
struct OpenAiTool<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    function: OpenAiFunctionDef<'a>,
}

#[derive(Serialize)]
struct OpenAiFunctionDef<'a> {
    name: &'a str,
    description: &'a str,
    parameters: &'a serde_json::Value,
}

#[derive(Deserialize)]
struct OpenAiStreamEvent {
    #[serde(default)]
    choices: Option<Vec<OpenAiChoice>>,
    #[serde(default)]
    error: Option<OpenAiApiError>,
}

#[derive(Deserialize)]
struct OpenAiApiError {
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct OpenAiChoice {
    #[serde(default)]
    delta: Option<OpenAiDelta>,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Default, Deserialize)]
struct OpenAiDelta {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<OpenAiToolCallDelta>>,
}

#[derive(Deserialize)]
struct OpenAiToolCallDelta {
    #[serde(default)]
    index: Option<usize>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    function: Option<OpenAiFunctionDelta>,
}

#[derive(Deserialize)]
struct OpenAiFunctionDelta {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arguments: Option<String>,
}

#[derive(Default)]
struct PendingToolCall {
    id: String,
    name: String,
    arguments_buf: String,
}

#[derive(Default)]
struct OpenAiParserState {
    event_data_lines: Vec<String>,
    event_data_bytes: usize,
    pending_tools: BTreeMap<usize, PendingToolCall>,
    finished: bool,
}

/// Incremental SSE parser for OpenAI and local OpenAI-compatible `/chat/completions` streams.
#[derive(Default)]
pub struct OpenAiStreamParser {
    splitter: SseLineSplitter,
    state: OpenAiParserState,
}

impl OpenAiStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed an arbitrary byte chunk from an HTTP SSE response body.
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

    /// Flush any remaining buffered line/event when the HTTP stream reaches EOF.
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
            self.state.flush_pending_tools(tx)?;
            self.state.finished = true;
            send_chunk(tx, LlmStreamChunk::Done)?;
        }
        Ok(())
    }
}

impl OpenAiParserState {
    fn fail_parse(&mut self, tx: &UnboundedSender<LlmStreamChunk>, msg: String) -> LlmError {
        self.finished = true;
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
        if let Some(rest) = line.strip_prefix("data:") {
            let data = rest.strip_prefix(' ').unwrap_or(rest);
            let next_bytes = self
                .event_data_bytes
                .saturating_add(data.len())
                .saturating_add(1);
            if next_bytes > MAX_SSE_EVENT_BYTES {
                return Err(self.fail_parse(
                    tx,
                    format!("OpenAI SSE event exceeded {MAX_SSE_EVENT_BYTES} byte limit"),
                ));
            }
            self.event_data_bytes = next_bytes;
            self.event_data_lines.push(data.to_owned());
        }
        Ok(false)
    }

    fn dispatch_event(&mut self, tx: &UnboundedSender<LlmStreamChunk>) -> Result<(), LlmError> {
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
        if trimmed == "[DONE]" {
            self.flush_pending_tools(tx)?;
            if !self.finished {
                self.finished = true;
                send_chunk(tx, LlmStreamChunk::Done)?;
            }
            return Ok(());
        }

        let parsed: OpenAiStreamEvent = match serde_json::from_str(trimmed) {
            Ok(ev) => ev,
            Err(e) => {
                return Err(self.fail_parse(tx, format!("invalid OpenAI SSE JSON chunk: {e}")));
            }
        };

        if let Some(err) = parsed.error {
            let msg = err
                .message
                .unwrap_or_else(|| String::from("OpenAI stream error"));
            let _ = tx.send(LlmStreamChunk::Error(msg.clone()));
            self.finished = true;
            return Err(LlmError::Provider(msg));
        }

        for choice in parsed.choices.unwrap_or_default() {
            if let Some(delta) = choice.delta {
                if let Some(content) = delta.content
                    && !content.is_empty()
                {
                    send_chunk(tx, LlmStreamChunk::TextDelta(content))?;
                }

                for tc in delta.tool_calls.unwrap_or_default() {
                    let index = tc.index.unwrap_or(0);
                    if !self.pending_tools.contains_key(&index)
                        && self.pending_tools.len() >= MAX_PENDING_TOOLS
                    {
                        return Err(self.fail_parse(
                            tx,
                            format!(
                                "OpenAI stream exceeded maximum {MAX_PENDING_TOOLS} pending tool calls"
                            ),
                        ));
                    }
                    let entry = self.pending_tools.entry(index).or_default();
                    if let Some(id) = tc.id
                        && !id.is_empty()
                    {
                        entry.id = id;
                    }
                    if let Some(func) = tc.function {
                        if let Some(name) = func.name
                            && !name.is_empty()
                        {
                            entry.name.push_str(&name);
                        }
                        if let Some(args) = func.arguments {
                            if entry.arguments_buf.len().saturating_add(args.len())
                                > MAX_TOOL_ARGS_BYTES
                            {
                                return Err(self.fail_parse(
                                    tx,
                                    format!(
                                        "OpenAI tool arguments exceeded {MAX_TOOL_ARGS_BYTES} byte limit"
                                    ),
                                ));
                            }
                            entry.arguments_buf.push_str(&args);
                        }
                    }
                }
            }

            if choice.finish_reason.is_some() {
                self.flush_pending_tools(tx)?;
            }
        }
        Ok(())
    }

    fn flush_pending_tools(
        &mut self,
        tx: &UnboundedSender<LlmStreamChunk>,
    ) -> Result<(), LlmError> {
        let pending = std::mem::take(&mut self.pending_tools);
        for (idx, tc) in pending {
            let id = if tc.id.is_empty() {
                format!("call_{idx}")
            } else {
                tc.id
            };
            if tc.name.is_empty() {
                return Err(self.fail_parse(
                    tx,
                    format!("OpenAI tool call at index {idx} missing function name"),
                ));
            }
            let raw_args = tc.arguments_buf.trim();
            let arguments = if raw_args.is_empty() {
                serde_json::json!({})
            } else {
                match serde_json::from_str(raw_args) {
                    Ok(v) => v,
                    Err(e) => {
                        return Err(self.fail_parse(
                            tx,
                            format!("invalid JSON arguments for tool '{}': {e}", tc.name),
                        ));
                    }
                }
            };

            send_chunk(
                tx,
                LlmStreamChunk::ToolCall(ToolCallRequest {
                    id,
                    name: tc.name,
                    arguments,
                }),
            )?;
        }
        Ok(())
    }
}

pub(crate) fn chat_completions_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/chat/completions")
    }
}

pub(crate) fn build_openai_request_body<'a>(
    config: &'a LlmConfig,
    messages: &'a [ChatMessage],
    tools: &'a [ToolDefinition],
) -> serde_json::Value {
    let mapped_msgs = messages
        .iter()
        .map(|m| match m.role {
            ChatRole::System => OpenAiMessage {
                role: "system",
                content: Some(m.content.clone()),
                tool_calls: Vec::new(),
                tool_call_id: None,
            },
            ChatRole::User => OpenAiMessage {
                role: "user",
                content: Some(m.content.clone()),
                tool_calls: Vec::new(),
                tool_call_id: None,
            },
            ChatRole::Assistant => {
                let tool_calls = m
                    .tool_calls
                    .iter()
                    .map(|tc| OpenAiToolCallOut {
                        id: tc.id.clone(),
                        kind: "function",
                        function: OpenAiFunctionCallOut {
                            name: tc.name.clone(),
                            arguments: tc.arguments.to_string(),
                        },
                    })
                    .collect::<Vec<_>>();
                let content = if m.content.is_empty() && !tool_calls.is_empty() {
                    None
                } else {
                    Some(m.content.clone())
                };
                OpenAiMessage {
                    role: "assistant",
                    content,
                    tool_calls,
                    tool_call_id: None,
                }
            }
            ChatRole::Tool => OpenAiMessage {
                role: "tool",
                content: Some(m.content.clone()),
                tool_calls: Vec::new(),
                tool_call_id: Some(m.tool_call_id.clone().unwrap_or_default()),
            },
        })
        .collect();

    let mapped_tools = tools
        .iter()
        .map(|t| OpenAiTool {
            kind: "function",
            function: OpenAiFunctionDef {
                name: &t.name,
                description: &t.description,
                parameters: &t.parameters_schema,
            },
        })
        .collect();

    let req = OpenAiChatRequest {
        model: &config.model,
        messages: mapped_msgs,
        stream: true,
        tools: mapped_tools,
    };
    serde_json::to_value(req).unwrap_or_else(|_| serde_json::json!({}))
}

pub(crate) async fn stream_openai_chat(
    client: &reqwest::Client,
    config: &LlmConfig,
    messages: &[ChatMessage],
    tools: &[ToolDefinition],
    tx: &UnboundedSender<LlmStreamChunk>,
) -> Result<(), LlmError> {
    if config.kind == LlmProviderKind::OpenAi
        && config.api_key.as_deref().is_none_or(str::is_empty)
        && config.base_url.contains("api.openai.com")
    {
        return Err(LlmError::Config(
            "OPENAI_API_KEY not set (set OPENAI_API_KEY or pass --api-key-env / --provider local)"
                .to_owned(),
        ));
    }

    let url = chat_completions_url(&config.base_url);
    let body = build_openai_request_body(config, messages, tools);
    let mut req = client.post(url).json(&body);
    if let Some(key) = config.api_key.as_deref().filter(|k| !k.is_empty()) {
        req = req.bearer_auth(key);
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

    let mut parser = OpenAiStreamParser::new();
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

    #[test]
    fn openai_sse_parses_text_and_split_tool_calls() {
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"world!\"},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"script\\\"\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\": \\\"ls -la\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut parser = OpenAiStreamParser::new();
        // Feed in small irregular byte slices (including mid-UTF8/line splits).
        for chunk in sse.as_bytes().chunks(7) {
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
                LlmStreamChunk::TextDelta("Hello ".to_owned()),
                LlmStreamChunk::TextDelta("world!".to_owned()),
                LlmStreamChunk::ToolCall(ToolCallRequest {
                    id: "call_1".to_owned(),
                    name: "bash".to_owned(),
                    arguments: serde_json::json!({"script": "ls -la"}),
                }),
                LlmStreamChunk::Done,
            ]
        );
    }

    #[test]
    fn local_openai_config_builds_request_without_api_key() {
        let config = LlmConfig {
            kind: LlmProviderKind::LocalOpenAi,
            base_url: "http://localhost:11434/v1/".to_owned(),
            model: "llama3.2".to_owned(),
            api_key: None,
        };
        assert_eq!(
            chat_completions_url(&config.base_url),
            "http://localhost:11434/v1/chat/completions"
        );
        let messages = vec![
            ChatMessage::system("Be concise."),
            ChatMessage::user("Check files."),
            ChatMessage::assistant_tool_calls(
                "",
                vec![ToolCallRequest {
                    id: "call_0".to_owned(),
                    name: "list_files".to_owned(),
                    arguments: serde_json::json!({"path": "/workspace"}),
                }],
            ),
            ChatMessage::tool_result("call_0", "{\"entries\":[]}"),
        ];
        let body = build_openai_request_body(&config, &messages, &[]);
        assert_eq!(body["model"], "llama3.2");
        assert_eq!(body["stream"], true);
        assert!(body.get("tools").is_none());
        assert_eq!(
            body["messages"][2]["tool_calls"][0]["function"]["name"],
            "list_files"
        );
        assert_eq!(body["messages"][3]["tool_call_id"], "call_0");
    }

    #[test]
    fn openai_sse_interleaved_multiple_tool_calls() {
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c0\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\"}},{\"index\":1,\"id\":\"c1\",\"function\":{\"name\":\"list_files\",\"arguments\":\"{}\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"/a\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut parser = OpenAiStreamParser::new();
        parser.feed(sse.as_bytes(), &tx).unwrap();
        parser.finish(&tx).unwrap();

        let mut received = Vec::new();
        while let Ok(item) = rx.try_recv() {
            received.push(item);
        }

        assert_eq!(
            received,
            vec![
                LlmStreamChunk::ToolCall(ToolCallRequest {
                    id: "c0".to_owned(),
                    name: "read_file".to_owned(),
                    arguments: serde_json::json!({"path": "/a"}),
                }),
                LlmStreamChunk::ToolCall(ToolCallRequest {
                    id: "c1".to_owned(),
                    name: "list_files".to_owned(),
                    arguments: serde_json::json!({}),
                }),
                LlmStreamChunk::Done,
            ]
        );
    }

    #[tokio::test]
    async fn local_openai_does_not_fail_on_missing_api_key_before_http() {
        // Bind an ephemeral listener that returns a single valid SSE chunk without checking auth.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let req_str = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                assert!(!req_str.contains("authorization:"));

                let body = "data: {\"choices\":[{\"delta\":{\"content\":\"local ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let config = LlmConfig {
            kind: LlmProviderKind::LocalOpenAi,
            base_url: format!("http://{addr}/v1"),
            model: "local-test".to_owned(),
            api_key: None,
        };
        let client = super::super::HttpLlmClient::new(config).unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        super::super::LlmClient::stream_chat(&client, &[ChatMessage::user("hi")], &[], tx)
            .await
            .unwrap();
        server.await.unwrap();

        let mut chunks = Vec::new();
        while let Ok(c) = rx.try_recv() {
            chunks.push(c);
        }
        assert_eq!(
            chunks,
            vec![
                LlmStreamChunk::TextDelta("local ok".to_owned()),
                LlmStreamChunk::Done
            ]
        );
    }

    #[test]
    fn openai_sse_handles_explicit_json_null_fields() {
        let sse = concat!(
            "data: {\"choices\":null,\"error\":null}\n\n",
            "data: {\"choices\":[{\"delta\":null,\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":null,\"tool_calls\":null},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"ok\",\"tool_calls\":[{\"index\":null,\"id\":null,\"function\":{\"name\":\"bash\",\"arguments\":null}}]},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut parser = OpenAiStreamParser::new();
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
                    id: "call_0".to_owned(),
                    name: "bash".to_owned(),
                    arguments: serde_json::json!({}),
                }),
                LlmStreamChunk::Done,
            ]
        );
    }

    #[test]
    fn openai_sse_malformed_json_sets_finished_and_rejects_subsequent_done() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut parser = OpenAiStreamParser::new();
        let err = parser.feed(b"data: {not-valid-json\n\n", &tx).unwrap_err();
        assert!(matches!(err, LlmError::StreamParse(_)));
        // Subsequent feed/finish must be no-ops and must NOT emit Done.
        parser.feed(b"data: [DONE]\n\n", &tx).unwrap();
        parser.finish(&tx).unwrap();

        let mut received = Vec::new();
        while let Ok(item) = rx.try_recv() {
            received.push(item);
        }
        assert_eq!(received.len(), 1);
        assert!(matches!(received[0], LlmStreamChunk::Error(_)));
    }

    #[test]
    fn openai_sse_rejects_oversized_line_event_and_tool_args() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut parser = OpenAiStreamParser::new();
        let huge_line = vec![b'a'; super::super::MAX_SSE_LINE_BYTES + 16];
        assert!(matches!(
            parser.feed(&huge_line, &tx).unwrap_err(),
            LlmError::StreamParse(_)
        ));
        assert!(parser.finish(&tx).is_ok());

        let (tx2, _rx2) = mpsc::unbounded_channel();
        let mut parser2 = OpenAiStreamParser::new();
        let big_data = format!(
            "data: {}\n",
            "x".repeat(super::super::MAX_SSE_LINE_BYTES / 2)
        );
        for _ in 0..9 {
            if let Err(err) = parser2.feed(big_data.as_bytes(), &tx2) {
                assert!(matches!(err, LlmError::StreamParse(_)));
                break;
            }
        }

        let (tx3, _rx3) = mpsc::unbounded_channel();
        let mut parser3 = OpenAiStreamParser::new();
        let half = "a".repeat(super::super::MAX_TOOL_ARGS_BYTES / 2 + 100);
        let c1 = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"c0\",\"function\":{{\"name\":\"bash\",\"arguments\":\"{half}\"}}}}]}}}}]}}\n\n"
        );
        let c2 = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"function\":{{\"arguments\":\"{half}\"}}}}]}}}}]}}\n\n"
        );
        parser3.feed(c1.as_bytes(), &tx3).unwrap();
        assert!(matches!(
            parser3.feed(c2.as_bytes(), &tx3).unwrap_err(),
            LlmError::StreamParse(_)
        ));
    }

    #[tokio::test]
    async fn openai_error_body_is_bounded_on_large_http_errors() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = "E".repeat(super::super::MAX_HTTP_ERROR_BODY_BYTES + 2048);
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let config = LlmConfig {
            kind: LlmProviderKind::LocalOpenAi,
            base_url: format!("http://{addr}/v1"),
            model: "local-test".to_owned(),
            api_key: None,
        };
        let client = super::super::HttpLlmClient::new(config).unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        let err =
            super::super::LlmClient::stream_chat(&client, &[ChatMessage::user("hi")], &[], tx)
                .await
                .unwrap_err();
        server.await.unwrap();

        match err {
            LlmError::ApiStatus { status, body } => {
                assert_eq!(status, 500);
                assert!(body.ends_with("... [truncated]"));
                assert!(body.len() <= super::super::MAX_HTTP_ERROR_BODY_BYTES + 32);
            }
            other => panic!("expected ApiStatus, got {other:?}"),
        }
    }
}
