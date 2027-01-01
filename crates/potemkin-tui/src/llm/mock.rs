//! Scripted multi-turn mock LLM client for offline & TUI visual tests (`P7.1`).

use std::collections::VecDeque;
use std::sync::Mutex;

use potemkin::ToolDefinition;
use tokio::sync::mpsc::UnboundedSender;

use super::{ChatMessage, ChatRole, LlmClient, LlmError, LlmStreamChunk, send_chunk};

/// Deterministic [`LlmClient`] replaying scripted multi-turn streaming responses and tool calls.
#[derive(Debug, Default)]
pub struct MockLlmClient {
    turns: Mutex<VecDeque<Vec<LlmStreamChunk>>>,
    requests: Mutex<Vec<Vec<ChatMessage>>>,
}

impl MockLlmClient {
    /// Create a mock client that replays `turns` in FIFO order, one per [`LlmClient::stream_chat`]
    /// invocation.
    pub fn new(turns: Vec<Vec<LlmStreamChunk>>) -> Self {
        Self {
            turns: Mutex::new(VecDeque::from(turns)),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Create an empty demo mock client that replies deterministically when no live provider is
    /// configured.
    pub fn default_demo() -> Self {
        Self::new(Vec::new())
    }

    /// Enqueue an additional scripted response turn.
    #[cfg(test)]
    pub fn push_turn(&self, chunks: Vec<LlmStreamChunk>) {
        if let Ok(mut guard) = self.turns.lock() {
            guard.push_back(chunks);
        }
    }

    /// Return all conversation snapshots passed to [`LlmClient::stream_chat`].
    #[allow(dead_code)]
    pub fn recorded_requests(&self) -> Vec<Vec<ChatMessage>> {
        self.requests
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

#[async_trait::async_trait]
impl LlmClient for MockLlmClient {
    async fn stream_chat(
        &self,
        messages: &[ChatMessage],
        _tools: &[ToolDefinition],
        tx: UnboundedSender<LlmStreamChunk>,
    ) -> Result<(), LlmError> {
        if let Ok(mut reqs) = self.requests.lock() {
            reqs.push(messages.to_vec());
        }

        let scripted = self
            .turns
            .lock()
            .ok()
            .and_then(|mut guard| guard.pop_front());

        if let Some(chunks) = scripted {
            let mut saw_terminal = false;
            for chunk in chunks {
                if matches!(chunk, LlmStreamChunk::Done | LlmStreamChunk::Error(_)) {
                    saw_terminal = true;
                }
                send_chunk(&tx, chunk)?;
            }
            if !saw_terminal {
                send_chunk(&tx, LlmStreamChunk::Done)?;
            }
            return Ok(());
        }

        let fallback = match messages.last() {
            Some(msg) if msg.role == ChatRole::Tool => {
                String::from("[mock] Tool output received and processed.")
            }
            Some(msg) => format!(
                "[mock] Received prompt ({} chars). Configure --provider openai|anthropic|local for a live model.",
                msg.content.len()
            ),
            None => String::from("[mock] Ready."),
        };
        send_chunk(&tx, LlmStreamChunk::TextDelta(fallback))?;
        send_chunk(&tx, LlmStreamChunk::Done)?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use tokio::sync::mpsc;

    use super::*;
    use crate::llm::ToolCallRequest;

    #[tokio::test]
    async fn mock_client_replays_multi_turn_tool_calls_and_records_requests() {
        let client = MockLlmClient::new(vec![
            vec![
                LlmStreamChunk::TextDelta("Running ls...".to_owned()),
                LlmStreamChunk::ToolCall(ToolCallRequest {
                    id: "call_1".to_owned(),
                    name: "bash".to_owned(),
                    arguments: serde_json::json!({"script": "ls"}),
                }),
            ],
            vec![
                LlmStreamChunk::TextDelta("Done listing files.".to_owned()),
                LlmStreamChunk::Done,
            ],
        ]);

        let (tx1, mut rx1) = mpsc::unbounded_channel();
        let turn1 = vec![ChatMessage::user("List workspace")];
        client.stream_chat(&turn1, &[], tx1).await.unwrap();

        let mut out1 = Vec::new();
        while let Ok(c) = rx1.try_recv() {
            out1.push(c);
        }
        assert_eq!(out1.len(), 3);
        assert_eq!(out1[2], LlmStreamChunk::Done);

        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let turn2 = vec![
            ChatMessage::user("List workspace"),
            ChatMessage::assistant_tool_calls(
                "Running ls...",
                vec![ToolCallRequest {
                    id: "call_1".to_owned(),
                    name: "bash".to_owned(),
                    arguments: serde_json::json!({"script": "ls"}),
                }],
            ),
            ChatMessage::tool_result("call_1", "README.md"),
        ];
        client.stream_chat(&turn2, &[], tx2).await.unwrap();

        let mut out2 = Vec::new();
        while let Ok(c) = rx2.try_recv() {
            out2.push(c);
        }
        assert_eq!(
            out2,
            vec![
                LlmStreamChunk::TextDelta("Done listing files.".to_owned()),
                LlmStreamChunk::Done,
            ]
        );
        assert_eq!(client.recorded_requests().len(), 2);

        client.push_turn(vec![LlmStreamChunk::TextDelta("Turn 3".to_owned())]);
        let (tx3, mut rx3) = mpsc::unbounded_channel();
        client
            .stream_chat(&[ChatMessage::user("Continue")], &[], tx3)
            .await
            .unwrap();
        assert_eq!(
            rx3.try_recv().unwrap(),
            LlmStreamChunk::TextDelta("Turn 3".to_owned())
        );
        assert_eq!(rx3.try_recv().unwrap(), LlmStreamChunk::Done);
        assert_eq!(client.recorded_requests().len(), 3);
    }
}
