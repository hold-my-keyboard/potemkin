//! Bounded guest stdin/stdout/stderr streams with streaming delta callbacks and `FdTable` routing.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use wasmtime_wasi::cli::{IsTerminal, StdinStream, StdoutStream};
use wasmtime_wasi::p2::{InputStream, OutputStream, Pollable, StreamError, StreamResult};

use crate::proc::VirtualFd;

/// Which standard stream produced a streaming output chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputChannel {
    Stdout,
    Stderr,
}

/// Optional live streaming callback invoked as guest stdout/stderr bytes are produced.
pub type OutputDeltaCallback = Arc<dyn Fn(OutputChannel, &[u8]) + Send + Sync>;

/// Shared bounded capture buffer enforcing `ExecLimits::max_output_bytes`.
#[derive(Clone)]
pub(crate) struct BoundedCapture {
    inner: Arc<Mutex<CaptureState>>,
    delta_cb: Option<OutputDeltaCallback>,
}

struct CaptureState {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    max_bytes: Option<usize>,
    truncated: bool,
}

impl BoundedCapture {
    pub(crate) fn new(max_bytes: Option<usize>, delta_cb: Option<OutputDeltaCallback>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CaptureState {
                stdout: Vec::new(),
                stderr: Vec::new(),
                max_bytes,
                truncated: false,
            })),
            delta_cb,
        }
    }

    pub(crate) fn push(&self, channel: OutputChannel, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut emitted_slice: Option<Vec<u8>> = None;
        if let Ok(mut guard) = self.inner.lock() {
            let take = match guard.max_bytes {
                Some(cap) => {
                    let current_total = guard.stdout.len().saturating_add(guard.stderr.len());
                    let remaining = cap.saturating_sub(current_total);
                    if remaining == 0 {
                        guard.truncated = true;
                        0
                    } else {
                        let t = data.len().min(remaining);
                        if t < data.len() {
                            guard.truncated = true;
                        }
                        t
                    }
                }
                None => data.len(),
            };
            if take > 0 {
                let slice = &data[..take];
                match channel {
                    OutputChannel::Stdout => guard.stdout.extend_from_slice(slice),
                    OutputChannel::Stderr => guard.stderr.extend_from_slice(slice),
                }
                if self.delta_cb.is_some() {
                    emitted_slice = Some(slice.to_vec());
                }
            }
        }
        if let (Some(cb), Some(slice)) = (&self.delta_cb, emitted_slice) {
            cb(channel, &slice);
        }
    }

    pub(crate) fn finish(&self) -> (Vec<u8>, Vec<u8>, bool) {
        self.inner
            .lock()
            .map(|g| (g.stdout.clone(), g.stderr.clone(), g.truncated))
            .unwrap_or_default()
    }
}

/// Sink writing to [`BoundedCapture`] and optionally forwarding to a redirected [`VirtualFd`].
#[derive(Clone)]
pub(crate) struct GuestOutputSink {
    channel: OutputChannel,
    capture: BoundedCapture,
    fd: VirtualFd,
}

impl GuestOutputSink {
    pub(crate) fn new(channel: OutputChannel, capture: BoundedCapture, fd: VirtualFd) -> Self {
        Self {
            channel,
            capture,
            fd,
        }
    }

    pub(crate) async fn write_bytes(&self, data: &[u8]) -> Result<(), std::io::Error> {
        match &self.fd {
            VirtualFd::Stdout | VirtualFd::Stderr | VirtualFd::Stdin => {
                self.capture.push(self.channel, data);
                Ok(())
            }
            VirtualFd::DevNull => Ok(()),
            VirtualFd::DevZero => Ok(()),
            VirtualFd::VfsFile(file) => {
                let mut guard = file
                    .lock()
                    .map_err(|_| io::Error::other("VFS file lock poisoned"))?;
                let mut offset = 0;
                while offset < data.len() {
                    let n = guard
                        .write(&data[offset..])
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "VFS file write returned 0",
                        ));
                    }
                    offset += n;
                }
                Ok(())
            }
            VirtualFd::PipeWriter(writer) => writer
                .write(data)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())),
            VirtualFd::PipeReader(_) => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "not writable"))
            }
        }
    }

    pub(crate) fn write_blocking(&self, data: &[u8]) -> Result<(), std::io::Error> {
        match &self.fd {
            VirtualFd::Stdout | VirtualFd::Stderr | VirtualFd::Stdin => {
                self.capture.push(self.channel, data);
                Ok(())
            }
            VirtualFd::DevNull | VirtualFd::DevZero => Ok(()),
            VirtualFd::VfsFile(file) => {
                let mut guard = file
                    .lock()
                    .map_err(|_| io::Error::other("VFS file lock poisoned"))?;
                let mut offset = 0;
                while offset < data.len() {
                    let n = guard
                        .write(&data[offset..])
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "VFS file write returned 0",
                        ));
                    }
                    offset += n;
                }
                Ok(())
            }
            VirtualFd::PipeWriter(writer) => {
                let writer = writer.clone();
                let owned = data.to_vec();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(writer.write(&owned))
                })
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
            }
            VirtualFd::PipeReader(_) => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "not writable"))
            }
        }
    }
}

impl IsTerminal for GuestOutputSink {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl StdoutStream for GuestOutputSink {
    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
        Box::new(SinkAsyncWrite {
            sink: self.clone(),
            pending: None,
        })
    }

    fn p2_stream(&self) -> Box<dyn OutputStream> {
        Box::new(GuestP2OutputStream {
            sink: self.clone(),
            closed: false,
        })
    }
}

struct GuestP2OutputStream {
    sink: GuestOutputSink,
    closed: bool,
}

#[async_trait::async_trait]
impl OutputStream for GuestP2OutputStream {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        self.sink.write_blocking(&bytes).map_err(|e| {
            if e.kind() == io::ErrorKind::BrokenPipe {
                self.closed = true;
                StreamError::Closed
            } else {
                StreamError::LastOperationFailed(e.into())
            }
        })
    }

    async fn blocking_write_and_flush(&mut self, bytes: Bytes) -> StreamResult<()> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        self.sink.write_bytes(&bytes).await.map_err(|e| {
            if e.kind() == io::ErrorKind::BrokenPipe {
                self.closed = true;
                StreamError::Closed
            } else {
                StreamError::LastOperationFailed(e.into())
            }
        })
    }

    fn flush(&mut self) -> StreamResult<()> {
        if self.closed {
            Err(StreamError::Closed)
        } else {
            Ok(())
        }
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        if self.closed {
            Err(StreamError::Closed)
        } else {
            Ok(64 * 1024)
        }
    }
}

#[async_trait::async_trait]
impl Pollable for GuestP2OutputStream {
    async fn ready(&mut self) {}
}

type WriteFuture = Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + Sync>>;

struct SinkAsyncWrite {
    sink: GuestOutputSink,
    pending: Option<WriteFuture>,
}

impl AsyncWrite for SinkAsyncWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending.is_none() {
            let sink = self.sink.clone();
            let data = buf.to_vec();
            let len = data.len();
            self.pending = Some(Box::pin(async move {
                sink.write_bytes(&data).await?;
                Ok(len)
            }));
        }
        if let Some(fut) = self.pending.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(res) => {
                    self.pending = None;
                    Poll::Ready(res)
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(Ok(0))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Shared virtual standard input source backed by [`VirtualFd`].
#[derive(Clone)]
pub(crate) struct GuestInputSource {
    fd: VirtualFd,
    fallback_buf: Arc<Mutex<(Vec<u8>, usize)>>,
}

impl GuestInputSource {
    pub(crate) fn new(fd: VirtualFd, stdin_bytes: Vec<u8>) -> Self {
        Self {
            fd,
            fallback_buf: Arc::new(Mutex::new((stdin_bytes, 0))),
        }
    }

    pub(crate) async fn read_bytes(&self, max_len: usize) -> io::Result<Vec<u8>> {
        if max_len == 0 {
            return Ok(Vec::new());
        }
        match &self.fd {
            VirtualFd::Stdin => {
                let mut guard = self
                    .fallback_buf
                    .lock()
                    .map_err(|_| io::Error::other("stdin lock poisoned"))?;
                let (data, pos) = &*guard;
                if *pos >= data.len() {
                    return Ok(Vec::new());
                }
                let end = (*pos).saturating_add(max_len).min(data.len());
                let slice = data[*pos..end].to_vec();
                guard.1 = end;
                Ok(slice)
            }
            VirtualFd::DevNull => Ok(Vec::new()),
            VirtualFd::DevZero => Ok(vec![0u8; max_len.min(64 * 1024)]),
            VirtualFd::VfsFile(file) => {
                let mut guard = file
                    .lock()
                    .map_err(|_| io::Error::other("VFS file lock poisoned"))?;
                let mut buf = vec![0u8; max_len.min(64 * 1024)];
                let n = guard
                    .read(&mut buf)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                buf.truncate(n);
                Ok(buf)
            }
            VirtualFd::PipeReader(reader) => {
                {
                    let mut guard = self
                        .fallback_buf
                        .lock()
                        .map_err(|_| io::Error::other("stdin lock poisoned"))?;
                    let (data, pos) = &*guard;
                    if *pos < data.len() {
                        let end = (*pos).saturating_add(max_len).min(data.len());
                        let slice = data[*pos..end].to_vec();
                        guard.1 = end;
                        return Ok(slice);
                    }
                }
                let Some(chunk) = reader.read().await else {
                    return Ok(Vec::new());
                };
                if chunk.len() <= max_len {
                    Ok(chunk.to_vec())
                } else {
                    let mut guard = self
                        .fallback_buf
                        .lock()
                        .map_err(|_| io::Error::other("stdin lock poisoned"))?;
                    guard.0 = chunk[max_len..].to_vec();
                    guard.1 = 0;
                    Ok(chunk[..max_len].to_vec())
                }
            }
            VirtualFd::Stdout | VirtualFd::Stderr | VirtualFd::PipeWriter(_) => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "not readable"))
            }
        }
    }
}

impl IsTerminal for GuestInputSource {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl StdinStream for GuestInputSource {
    fn async_stream(&self) -> Box<dyn AsyncRead + Send + Sync> {
        Box::new(SourceAsyncRead {
            source: self.clone(),
            pending: None,
        })
    }

    fn p2_stream(&self) -> Box<dyn InputStream> {
        Box::new(GuestP2InputStream {
            source: self.clone(),
            closed: false,
        })
    }
}

struct GuestP2InputStream {
    source: GuestInputSource,
    closed: bool,
}

#[async_trait::async_trait]
impl InputStream for GuestP2InputStream {
    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if size == 0 {
            return Ok(Bytes::new());
        }
        let source = self.source.clone();
        let data = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(source.read_bytes(size))
        })
        .map_err(|e| StreamError::LastOperationFailed(e.into()))?;
        if data.is_empty() {
            self.closed = true;
            return Err(StreamError::Closed);
        }
        Ok(Bytes::from(data))
    }

    async fn blocking_read(&mut self, size: usize) -> StreamResult<Bytes> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if size == 0 {
            return Ok(Bytes::new());
        }
        let data = self
            .source
            .read_bytes(size)
            .await
            .map_err(|e| StreamError::LastOperationFailed(e.into()))?;
        if data.is_empty() {
            self.closed = true;
            return Err(StreamError::Closed);
        }
        Ok(Bytes::from(data))
    }
}

#[async_trait::async_trait]
impl Pollable for GuestP2InputStream {
    async fn ready(&mut self) {}
}

type ReadFuture = Pin<Box<dyn std::future::Future<Output = io::Result<Vec<u8>>> + Send + Sync>>;

struct SourceAsyncRead {
    source: GuestInputSource,
    pending: Option<ReadFuture>,
}

impl AsyncRead for SourceAsyncRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending.is_none() {
            let source = self.source.clone();
            let cap = buf.remaining();
            self.pending = Some(Box::pin(async move { source.read_bytes(cap).await }));
        }
        if let Some(fut) = self.pending.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(bytes)) => {
                    self.pending = None;
                    let n = bytes.len().min(buf.remaining());
                    buf.put_slice(&bytes[..n]);
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => {
                    self.pending = None;
                    Poll::Ready(Err(e))
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(Ok(()))
        }
    }
}
