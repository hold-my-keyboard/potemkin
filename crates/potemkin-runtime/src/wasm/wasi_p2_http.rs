//! Custom `wasi:http/outgoing-handler` hooks routing all guest HTTP/HTTPS requests through `potemkin_net::HttpClient`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use potemkin_net::{HttpClient, NetErrno, NetError, NetworkPolicy};
use potemkin_vault::SandboxVault;
use wasmtime_wasi_http::{Error as HttpError, RequestOptions, WasiBody, WasiHttpHooks};

use crate::VaultSecretResolver;

/// [`WasiHttpHooks`] implementation mediating every outgoing WASI HTTP request via [`HttpClient`].
pub(crate) struct PotemkinHttpHooks {
    client: Arc<HttpClient>,
}

impl PotemkinHttpHooks {
    pub(crate) fn new(policy: Arc<dyn NetworkPolicy>, vault: Arc<SandboxVault>) -> Self {
        let resolver = Arc::new(VaultSecretResolver::new(vault));
        let client = Arc::new(HttpClient::new(policy).with_secret_resolver(resolver));
        Self { client }
    }
}

fn map_net_error(err: NetError) -> HttpError {
    match err {
        NetError::Denied { errno, .. } => match errno {
            NetErrno::Econnrefused => HttpError::ConnectionRefused,
            NetErrno::Ehostunreach => HttpError::DestinationIpProhibited,
            NetErrno::Eacces => HttpError::HttpRequestDenied,
            NetErrno::Etimedout => HttpError::ConnectionTimeout,
            NetErrno::Enobufs => HttpError::ConnectionLimitReached,
        },
        NetError::SsrfBlocked(_) => HttpError::DestinationIpProhibited,
        NetError::InvalidUrl(_) => HttpError::HttpRequestUriInvalid,
        NetError::DnsResolution(msg) => HttpError::DnsError {
            rcode: Some(msg),
            info_code: None,
        },
        NetError::Timeout => HttpError::ConnectionTimeout,
        NetError::QuotaExceeded(msg) => HttpError::InternalError(Some(msg)),
        NetError::RateLimited => HttpError::ConnectionLimitReached,
        NetError::Tls(_) => HttpError::TlsProtocolError,
        NetError::Http(msg) => HttpError::InternalError(Some(msg)),
        NetError::Io(e) => HttpError::Connect(e),
        NetError::TooManyRedirects => HttpError::LoopDetected,
        NetError::SecretResolution(msg) => HttpError::InternalError(Some(msg)),
        NetError::Unsupported(msg) => HttpError::InternalError(Some(msg)),
    }
}

impl WasiHttpHooks for PotemkinHttpHooks {
    fn send_request(
        &mut self,
        request: http::Request<WasiBody>,
        _options: Option<RequestOptions>,
        fut: Box<dyn Future<Output = Result<(), HttpError>> + Send>,
    ) -> Box<
        dyn Future<
                Output = Result<
                    (
                        http::Response<WasiBody>,
                        Box<dyn Future<Output = Result<(), HttpError>> + Send>,
                    ),
                    HttpError,
                >,
            > + Send,
    > {
        let client = Arc::clone(&self.client);
        let max_tx = client.policy().policy_limits().connection.max_tx_bytes as usize;
        Box::new(async move {
            let _ = Pin::from(fut).await;
            let (parts, body) = request.into_parts();
            let collected = body.collect().await?;
            let body_bytes = collected.to_bytes();
            if body_bytes.len() > max_tx {
                return Err(HttpError::HttpRequestBodySize(
                    Some(body_bytes.len() as u64),
                ));
            }

            let mut builder = http::Request::builder().method(parts.method).uri(parts.uri);
            for (name, value) in &parts.headers {
                builder = builder.header(name, value);
            }
            let net_req = builder
                .body(Full::new(body_bytes))
                .map_err(|e| HttpError::InternalError(Some(e.to_string())))?;

            let net_resp = client.send(net_req).await.map_err(map_net_error)?;

            let mut resp_builder = http::Response::builder().status(net_resp.status);
            for (k, v) in net_resp.headers {
                resp_builder = resp_builder.header(k, v);
            }
            let resp_body: WasiBody = Full::<Bytes>::new(net_resp.body)
                .map_err(|infallible| match infallible {})
                .boxed_unsync();
            let http_resp = resp_builder
                .body(resp_body)
                .map_err(|e| HttpError::InternalError(Some(e.to_string())))?;

            let io_fut: Box<dyn Future<Output = Result<(), HttpError>> + Send> =
                Box::new(async { Ok(()) });
            Ok((http_resp, io_fut))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;

    use potemkin_net::{AllowlistPolicy, NetworkPolicy, RecordingAuditSink};
    use potemkin_vault::{SandboxVault, SecretVisibility};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wasmtime::component::ResourceTable;
    use wasmtime_wasi::p2::Pollable as _;
    use wasmtime_wasi_http::p2::bindings::http::outgoing_handler::Host as _;
    use wasmtime_wasi_http::p2::bindings::http::types::{
        HostFields, HostFutureIncomingResponse, HostIncomingBody as _, HostIncomingResponse as _,
        HostOutgoingRequest, Method, Scheme,
    };
    use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpView};

    use super::PotemkinHttpHooks;
    use crate::WasmEngine;

    struct HttpTestState {
        ctx: WasiHttpCtx,
        table: ResourceTable,
        hooks: PotemkinHttpHooks,
    }

    impl WasiHttpView for HttpTestState {
        fn http(&mut self) -> WasiHttpCtxView<'_> {
            WasiHttpCtxView {
                ctx: &mut self.ctx,
                table: &mut self.table,
                hooks: &mut self.hooks,
            }
        }
    }

    async fn invoke_wasi_http_outgoing(
        engine: &WasmEngine,
        policy: Arc<dyn NetworkPolicy>,
        vault: Arc<SandboxVault>,
        port: u16,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut store = wasmtime::Store::new(
            engine.engine(),
            HttpTestState {
                ctx: WasiHttpCtx::new(),
                table: ResourceTable::new(),
                hooks: PotemkinHttpHooks::new(policy, vault),
            },
        );

        let mut view = store.data_mut().http();
        let fields = HostFields::from_list(
            &mut view,
            vec![(
                "x-api-key".to_owned(),
                b"{{POTEMKIN_SECRET:API_KEY}}".to_vec(),
            )],
        )
        .map_err(|e| format!("{e:?}"))?;
        let req = HostOutgoingRequest::new(&mut view, fields).map_err(|e| format!("{e:?}"))?;
        let req_rep = req.rep();
        HostOutgoingRequest::set_method(
            &mut view,
            wasmtime::component::Resource::new_borrow(req_rep),
            Method::Get,
        )
        .map_err(|e| format!("{e:?}"))?
        .map_err(|()| "set_method failed".to_owned())?;
        HostOutgoingRequest::set_scheme(
            &mut view,
            wasmtime::component::Resource::new_borrow(req_rep),
            Some(Scheme::Http),
        )
        .map_err(|e| format!("{e:?}"))?
        .map_err(|()| "set_scheme failed".to_owned())?;
        HostOutgoingRequest::set_authority(
            &mut view,
            wasmtime::component::Resource::new_borrow(req_rep),
            Some(format!("127.0.0.1:{port}")),
        )
        .map_err(|e| format!("{e:?}"))?
        .map_err(|()| "set_authority failed".to_owned())?;
        HostOutgoingRequest::set_path_with_query(
            &mut view,
            wasmtime::component::Resource::new_borrow(req_rep),
            Some("/test".to_owned()),
        )
        .map_err(|e| format!("{e:?}"))?
        .map_err(|()| "set_path failed".to_owned())?;

        let future_resp = view.handle(req, None).map_err(|e| format!("{e:?}"))?;
        let entry = view
            .table
            .get_mut(&future_resp)
            .map_err(|e| format!("{e:?}"))?;
        entry.ready().await;

        let incoming_res = HostFutureIncomingResponse::get(&mut view, future_resp)
            .map_err(|e| format!("{e:?}"))?
            .ok_or_else(|| "response not ready".to_owned())?
            .map_err(|()| "response already consumed".to_owned())?
            .map_err(|e| format!("{e:?}"))?;
        let status = view
            .status(wasmtime::component::Resource::new_borrow(
                incoming_res.rep(),
            ))
            .map_err(|e| format!("{e:?}"))?;
        let body = view
            .consume(incoming_res)
            .map_err(|e| format!("{e:?}"))?
            .map_err(|()| "body consumed".to_owned())?;
        let stream = view
            .stream(body)
            .map_err(|e| format!("{e:?}"))?
            .map_err(|()| "stream consumed".to_owned())?;

        let mut out = Vec::new();
        loop {
            let s = view.table.get_mut(&stream).map_err(|e| format!("{e:?}"))?;
            match s.blocking_read(4096).await {
                Ok(chunk) => out.extend_from_slice(&chunk),
                Err(wasmtime_wasi::p2::StreamError::Closed) => break,
                Err(e) => return Err(format!("{e:?}")),
            }
        }
        Ok((status, out))
    }

    #[tokio::test]
    async fn wasi_http_outgoing_handler_enforces_ssrf_and_secret_injection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = vec![0u8; 2048];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&req_buf[..n]).into_owned();
                let body = if req_text.contains("x-api-key: super-secret-999") {
                    "authed-ok"
                } else {
                    "missing-secret"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let engine = WasmEngine::new().unwrap();
        let vault = Arc::new(SandboxVault::new());
        vault
            .set(
                "API_KEY",
                "super-secret-999",
                SecretVisibility::ProtectedSecret {
                    description: None,
                    allowed_hosts: vec!["127.0.0.1".to_owned()],
                    allowed_bridges: vec![],
                },
            )
            .unwrap();

        let ssrf_audit = Arc::new(RecordingAuditSink::new());
        let ssrf_policy: Arc<dyn NetworkPolicy> = Arc::new(
            AllowlistPolicy::new()
                .allow_cidr("127.0.0.1/32".parse().unwrap())
                .with_audit_sink(ssrf_audit),
        );
        let err =
            invoke_wasi_http_outgoing(&engine, ssrf_policy, Arc::clone(&vault), addr.port()).await;
        assert!(err.is_err(), "SSRF policy must block 127.0.0.1");

        let allow_audit = Arc::new(RecordingAuditSink::new());
        let allow_policy: Arc<dyn NetworkPolicy> = Arc::new(
            AllowlistPolicy::new()
                .allow_cidr("127.0.0.1/32".parse().unwrap())
                .allow_private_ips(true)
                .with_audit_sink(allow_audit.clone()),
        );
        let (status, body) =
            invoke_wasi_http_outgoing(&engine, allow_policy, Arc::clone(&vault), addr.port())
                .await
                .expect("allowed HTTP request must succeed");
        assert_eq!(status, 200);
        assert_eq!(body, b"authed-ok");
        assert!(!allow_audit.events().is_empty());

        let _ = server_task.await;
    }
}
