//! Custom WASI Preview 2 `wasi:sockets/*` host adapters routed through `potemkin_net::NetworkPolicy`.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use potemkin_net::{
    ConnectRequest, ConnectionLimits, NetAuditEvent, NetAuditOutcome, NetDecision, NetErrno,
    NetworkPolicy, Protocol,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex;
use wasmtime::component::{HasData, Resource, ResourceTable};
use wasmtime_wasi::TrappableError;
use wasmtime_wasi::p2::{
    DynInputStream, DynOutputStream, DynPollable, InputStream, OutputStream, Pollable, StreamError,
    StreamResult, subscribe,
};

use super::bindings::wasi::sockets::{
    instance_network, ip_name_lookup, network, tcp, tcp_create_socket, udp, udp_create_socket,
};

pub type PotemkinSocketError = TrappableError<network::ErrorCode>;
pub(crate) type PotemkinSocketResult<T> = Result<T, PotemkinSocketError>;

/// `HasData` marker for Potemkin's custom `wasi:sockets` implementation.
pub(crate) struct PotemkinNet;

impl HasData for PotemkinNet {
    type Data<'a> = PotemkinNetView<'a>;
}

/// View into `NetworkPolicy`, `ResourceTable`, and DNS->host correlation cache.
pub(crate) struct PotemkinNetView<'a> {
    pub(crate) policy: &'a Arc<dyn NetworkPolicy>,
    pub(crate) table: &'a mut ResourceTable,
    pub(crate) dns_cache: &'a mut HashMap<IpAddr, String>,
    pub(crate) max_io_size: usize,
}

/// Capability handle for `wasi:sockets/network.network`.
pub struct PotemkinNetwork;

/// Concrete resource for `wasi:sockets/ip-name-lookup.resolve-address-stream`.
pub struct PotemkinResolveAddressStream {
    addrs: VecDeque<IpAddr>,
}

#[async_trait::async_trait]
impl Pollable for PotemkinResolveAddressStream {
    async fn ready(&mut self) {}
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingOp {
    Bind,
    Connect,
    Listen,
}

/// Concrete resource for `wasi:sockets/tcp.tcp-socket`.
pub struct PotemkinTcpSocket {
    family: network::IpAddressFamily,
    bound_addr: Option<SocketAddr>,
    listener: Option<tokio::net::TcpListener>,
    connect_result: Option<Result<(tokio::net::TcpStream, ConnectionLimits), network::ErrorCode>>,
    peer_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    pending: Option<PendingOp>,
    closed: bool,
    keep_alive: bool,
    hop_limit: u8,
    recv_buf_size: u64,
    send_buf_size: u64,
    keep_alive_idle: u64,
    keep_alive_interval: u64,
    keep_alive_count: u32,
    listen_backlog: u64,
    _permit: Option<Arc<dyn Send + Sync>>,
}

impl PotemkinTcpSocket {
    fn new(family: network::IpAddressFamily) -> Self {
        Self {
            family,
            bound_addr: None,
            listener: None,
            connect_result: None,
            peer_addr: None,
            local_addr: None,
            pending: None,
            closed: false,
            keep_alive: false,
            hop_limit: 64,
            recv_buf_size: 65_536,
            send_buf_size: 65_536,
            keep_alive_idle: 7_200_000_000_000,
            keep_alive_interval: 75_000_000_000,
            keep_alive_count: 9,
            listen_backlog: 128,
            _permit: None,
        }
    }
}

#[async_trait::async_trait]
impl Pollable for PotemkinTcpSocket {
    async fn ready(&mut self) {}
}

/// Concrete resource for `wasi:sockets/udp.udp-socket`.
pub struct PotemkinUdpSocket {
    family: network::IpAddressFamily,
    bound_addr: Option<SocketAddr>,
    remote_addr: Option<SocketAddr>,
    inner: Option<Arc<tokio::net::UdpSocket>>,
    pending_bind: bool,
    unicast_hop_limit: u8,
    recv_buf_size: u64,
    send_buf_size: u64,
    _permit: Option<Arc<dyn Send + Sync>>,
}

impl PotemkinUdpSocket {
    fn new(family: network::IpAddressFamily) -> Self {
        Self {
            family,
            bound_addr: None,
            remote_addr: None,
            inner: None,
            pending_bind: false,
            unicast_hop_limit: 64,
            recv_buf_size: 65_536,
            send_buf_size: 65_536,
            _permit: None,
        }
    }
}

#[async_trait::async_trait]
impl Pollable for PotemkinUdpSocket {
    async fn ready(&mut self) {}
}

/// Concrete resource for `wasi:sockets/udp.incoming-datagram-stream`.
pub struct PotemkinIncomingDatagramStream {
    socket: Arc<tokio::net::UdpSocket>,
    connected_remote: Option<SocketAddr>,
    limits: ConnectionLimits,
    rx_bytes: Arc<AtomicU64>,
    policy: Arc<dyn NetworkPolicy>,
    max_io_size: usize,
    _permit: Option<Arc<dyn Send + Sync>>,
}

#[async_trait::async_trait]
impl Pollable for PotemkinIncomingDatagramStream {
    async fn ready(&mut self) {
        let _ = self.socket.readable().await;
    }
}

/// Concrete resource for `wasi:sockets/udp.outgoing-datagram-stream`.
pub struct PotemkinOutgoingDatagramStream {
    socket: Arc<tokio::net::UdpSocket>,
    connected_remote: Option<SocketAddr>,
    limits: ConnectionLimits,
    tx_bytes: Arc<AtomicU64>,
    policy: Arc<dyn NetworkPolicy>,
    dns_cache: HashMap<IpAddr, String>,
    _permit: Option<Arc<dyn Send + Sync>>,
}

#[async_trait::async_trait]
impl Pollable for PotemkinOutgoingDatagramStream {
    async fn ready(&mut self) {
        let _ = self.socket.writable().await;
    }
}

fn now_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn map_net_errno(errno: NetErrno) -> network::ErrorCode {
    match errno {
        NetErrno::Econnrefused => network::ErrorCode::ConnectionRefused,
        NetErrno::Ehostunreach => network::ErrorCode::RemoteUnreachable,
        NetErrno::Eacces => network::ErrorCode::AccessDenied,
        NetErrno::Etimedout => network::ErrorCode::Timeout,
        NetErrno::Enobufs => network::ErrorCode::OutOfMemory,
    }
}

fn map_net_err(err: potemkin_net::NetError) -> network::ErrorCode {
    match err {
        potemkin_net::NetError::Denied { errno, .. } => map_net_errno(errno),
        potemkin_net::NetError::QuotaExceeded(_) | potemkin_net::NetError::RateLimited => {
            network::ErrorCode::OutOfMemory
        }
        potemkin_net::NetError::Timeout => network::ErrorCode::Timeout,
        potemkin_net::NetError::InvalidUrl(_) | potemkin_net::NetError::Unsupported(_) => {
            network::ErrorCode::InvalidArgument
        }
        _ => network::ErrorCode::AccessDenied,
    }
}

fn map_io_err(err: &io::Error) -> network::ErrorCode {
    match err.kind() {
        io::ErrorKind::AddrInUse => network::ErrorCode::AddressInUse,
        io::ErrorKind::AddrNotAvailable => network::ErrorCode::AddressNotBindable,
        io::ErrorKind::ConnectionAborted => network::ErrorCode::ConnectionAborted,
        io::ErrorKind::ConnectionRefused => network::ErrorCode::ConnectionRefused,
        io::ErrorKind::ConnectionReset => network::ErrorCode::ConnectionReset,
        io::ErrorKind::InvalidInput => network::ErrorCode::InvalidArgument,
        io::ErrorKind::NotConnected => network::ErrorCode::InvalidState,
        io::ErrorKind::OutOfMemory => network::ErrorCode::OutOfMemory,
        io::ErrorKind::PermissionDenied => network::ErrorCode::AccessDenied,
        io::ErrorKind::TimedOut => network::ErrorCode::Timeout,
        io::ErrorKind::Unsupported => network::ErrorCode::NotSupported,
        io::ErrorKind::WouldBlock => network::ErrorCode::WouldBlock,
        _ => network::ErrorCode::Unknown,
    }
}

fn to_socket_addr(addr: network::IpSocketAddress) -> SocketAddr {
    match addr {
        network::IpSocketAddress::Ipv4(v4) => {
            let ip = Ipv4Addr::new(v4.address.0, v4.address.1, v4.address.2, v4.address.3);
            SocketAddr::new(IpAddr::V4(ip), v4.port)
        }
        network::IpSocketAddress::Ipv6(v6) => {
            let ip = Ipv6Addr::new(
                v6.address.0,
                v6.address.1,
                v6.address.2,
                v6.address.3,
                v6.address.4,
                v6.address.5,
                v6.address.6,
                v6.address.7,
            );
            SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                v6.port,
                v6.flow_info,
                v6.scope_id,
            ))
        }
    }
}

fn from_socket_addr(addr: SocketAddr) -> network::IpSocketAddress {
    match addr {
        SocketAddr::V4(v4) => {
            let o = v4.ip().octets();
            network::IpSocketAddress::Ipv4(network::Ipv4SocketAddress {
                port: v4.port(),
                address: (o[0], o[1], o[2], o[3]),
            })
        }
        SocketAddr::V6(v6) => {
            let s = v6.ip().segments();
            network::IpSocketAddress::Ipv6(network::Ipv6SocketAddress {
                port: v6.port(),
                flow_info: v6.flowinfo(),
                address: (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]),
                scope_id: v6.scope_id(),
            })
        }
    }
}

fn from_ip_addr(ip: IpAddr) -> network::IpAddress {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            network::IpAddress::Ipv4((o[0], o[1], o[2], o[3]))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            network::IpAddress::Ipv6((s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]))
        }
    }
}

fn family_matches(family: network::IpAddressFamily, addr: &SocketAddr) -> bool {
    matches!(
        (family, addr),
        (network::IpAddressFamily::Ipv4, SocketAddr::V4(_))
            | (network::IpAddressFamily::Ipv6, SocketAddr::V6(_))
    )
}

#[derive(Debug)]
struct SocketStreamError(network::ErrorCode);

impl std::fmt::Display for SocketStreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl std::error::Error for SocketStreamError {}

impl instance_network::Host for PotemkinNetView<'_> {
    fn instance_network(&mut self) -> wasmtime::Result<Resource<PotemkinNetwork>> {
        let net = self.table.push(PotemkinNetwork)?;
        Ok(net)
    }
}

impl network::Host for PotemkinNetView<'_> {
    fn convert_error_code(
        &mut self,
        err: PotemkinSocketError,
    ) -> wasmtime::Result<network::ErrorCode> {
        err.downcast()
    }

    fn network_error_code(
        &mut self,
        err: Resource<wasmtime::Error>,
    ) -> wasmtime::Result<Option<network::ErrorCode>> {
        let err = self.table.get(&err)?;
        if let Some(code_err) = err.downcast_ref::<SocketStreamError>() {
            return Ok(Some(code_err.0));
        }
        if let Some(io_err) = err.downcast_ref::<io::Error>() {
            return Ok(Some(map_io_err(io_err)));
        }
        Ok(None)
    }
}

impl network::HostNetwork for PotemkinNetView<'_> {
    fn drop(&mut self, rep: Resource<PotemkinNetwork>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

impl ip_name_lookup::Host for PotemkinNetView<'_> {
    async fn resolve_addresses(
        &mut self,
        net: Resource<PotemkinNetwork>,
        name: String,
    ) -> PotemkinSocketResult<Resource<PotemkinResolveAddressStream>> {
        let _ = self.table.get(&net).map_err(PotemkinSocketError::trap)?;
        if name.is_empty() {
            return Err(network::ErrorCode::InvalidArgument.into());
        }

        // If `name` is already a literal IP address, parse without DNS lookup.
        if let Ok(ip) = name.parse::<IpAddr>() {
            let mut addrs = VecDeque::new();
            let normalized = match ip {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            };
            addrs.push_back(normalized);
            let res = self
                .table
                .push(PotemkinResolveAddressStream { addrs })
                .map_err(PotemkinSocketError::trap)?;
            return Ok(res);
        }

        match self.policy.evaluate_dns(&name).await {
            NetDecision::Deny {
                reason,
                posix_errno,
            } => {
                self.policy.on_audit(NetAuditEvent {
                    timestamp_ms: now_ms(),
                    kind: "dns".to_owned(),
                    target: name,
                    port: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    outcome: NetAuditOutcome::Denied { reason },
                });
                Err(map_net_errno(posix_errno).into())
            }
            NetDecision::Allow { .. } => {
                let resolved = tokio::net::lookup_host((name.as_str(), 0))
                    .await
                    .map_err(|_| network::ErrorCode::NameUnresolvable)?;
                let mut addrs = VecDeque::new();
                for sa in resolved {
                    let ip = match sa.ip() {
                        IpAddr::V6(v6) => v6
                            .to_ipv4_mapped()
                            .map(IpAddr::V4)
                            .unwrap_or(IpAddr::V6(v6)),
                        v4 => v4,
                    };
                    if !addrs.contains(&ip) {
                        self.dns_cache.insert(ip, name.clone());
                        addrs.push_back(ip);
                    }
                }
                self.policy.on_audit(NetAuditEvent {
                    timestamp_ms: now_ms(),
                    kind: "dns".to_owned(),
                    target: name,
                    port: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    outcome: NetAuditOutcome::Allowed,
                });
                let res = self
                    .table
                    .push(PotemkinResolveAddressStream { addrs })
                    .map_err(PotemkinSocketError::trap)?;
                Ok(res)
            }
        }
    }
}

impl ip_name_lookup::HostResolveAddressStream for PotemkinNetView<'_> {
    fn resolve_next_address(
        &mut self,
        self_: Resource<PotemkinResolveAddressStream>,
    ) -> PotemkinSocketResult<Option<network::IpAddress>> {
        let stream = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        Ok(stream.addrs.pop_front().map(from_ip_addr))
    }

    fn subscribe(
        &mut self,
        self_: Resource<PotemkinResolveAddressStream>,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        subscribe(self.table, self_)
    }

    async fn drop(&mut self, rep: Resource<PotemkinResolveAddressStream>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

impl tcp_create_socket::Host for PotemkinNetView<'_> {
    fn create_tcp_socket(
        &mut self,
        address_family: network::IpAddressFamily,
    ) -> PotemkinSocketResult<Resource<PotemkinTcpSocket>> {
        let sock = self
            .table
            .push(PotemkinTcpSocket::new(address_family))
            .map_err(PotemkinSocketError::trap)?;
        Ok(sock)
    }
}

impl tcp::Host for PotemkinNetView<'_> {}

impl tcp::HostTcpSocket for PotemkinNetView<'_> {
    async fn start_bind(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        net: Resource<PotemkinNetwork>,
        local_address: network::IpSocketAddress,
    ) -> PotemkinSocketResult<()> {
        let _ = self.table.get(&net).map_err(PotemkinSocketError::trap)?;
        let addr = to_socket_addr(local_address);
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if sock.closed || sock.bound_addr.is_some() || sock.peer_addr.is_some() {
            return Err(network::ErrorCode::InvalidState.into());
        }
        if sock.pending.is_some() {
            return Err(network::ErrorCode::ConcurrencyConflict.into());
        }
        if !family_matches(sock.family, &addr) {
            return Err(network::ErrorCode::InvalidArgument.into());
        }
        // Ephemeral client bind (`0.0.0.0:0` / `[::]:0`) is validated at connect/listen;
        // explicit non-ephemeral bind is checked against NetworkPolicy immediately.
        if !(addr.ip().is_unspecified() && addr.port() == 0) {
            let req = ConnectRequest {
                host: None,
                ip: addr.ip(),
                port: addr.port(),
                protocol: Protocol::Tcp,
            };
            if let NetDecision::Deny {
                reason,
                posix_errno,
            } = self.policy.evaluate_connect(&req).await
            {
                self.policy.on_audit(NetAuditEvent {
                    timestamp_ms: now_ms(),
                    kind: "tcp_bind".to_owned(),
                    target: addr.ip().to_string(),
                    port: Some(addr.port()),
                    tx_bytes: 0,
                    rx_bytes: 0,
                    outcome: NetAuditOutcome::Denied { reason },
                });
                return Err(map_net_errno(posix_errno).into());
            }
        }
        sock.bound_addr = Some(addr);
        sock.pending = Some(PendingOp::Bind);
        Ok(())
    }

    fn finish_bind(&mut self, self_: Resource<PotemkinTcpSocket>) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if sock.pending != Some(PendingOp::Bind) {
            return Err(network::ErrorCode::NotInProgress.into());
        }
        sock.pending = None;
        Ok(())
    }

    async fn start_connect(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        net: Resource<PotemkinNetwork>,
        remote_address: network::IpSocketAddress,
    ) -> PotemkinSocketResult<()> {
        let _ = self.table.get(&net).map_err(PotemkinSocketError::trap)?;
        let addr = to_socket_addr(remote_address);
        let family = {
            let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
            if sock.closed || sock.peer_addr.is_some() || sock.listener.is_some() {
                return Err(network::ErrorCode::InvalidState.into());
            }
            if sock.pending.is_some() {
                return Err(network::ErrorCode::ConcurrencyConflict.into());
            }
            sock.family
        };
        if !family_matches(family, &addr) || addr.port() == 0 || addr.ip().is_unspecified() {
            return Err(network::ErrorCode::InvalidArgument.into());
        }

        let host = self.dns_cache.get(&addr.ip()).cloned();
        let req = ConnectRequest {
            host,
            ip: addr.ip(),
            port: addr.port(),
            protocol: Protocol::Tcp,
        };
        match self.policy.evaluate_connect(&req).await {
            NetDecision::Deny {
                reason,
                posix_errno,
            } => {
                self.policy.on_audit(NetAuditEvent {
                    timestamp_ms: now_ms(),
                    kind: "tcp_connect".to_owned(),
                    target: addr.ip().to_string(),
                    port: Some(addr.port()),
                    tx_bytes: 0,
                    rx_bytes: 0,
                    outcome: NetAuditOutcome::Denied { reason },
                });
                Err(map_net_errno(posix_errno).into())
            }
            NetDecision::Allow { limits, .. } => {
                let permit = self
                    .policy
                    .try_acquire_socket_permit()
                    .map_err(map_net_err)?
                    .map(Arc::<dyn Send + Sync>::from);
                let connect_res = tokio::time::timeout(
                    limits.connect_timeout,
                    tokio::net::TcpStream::connect(addr),
                )
                .await;
                let result = match connect_res {
                    Ok(Ok(stream)) => {
                        self.policy.on_audit(NetAuditEvent {
                            timestamp_ms: now_ms(),
                            kind: "tcp_connect".to_owned(),
                            target: addr.ip().to_string(),
                            port: Some(addr.port()),
                            tx_bytes: 0,
                            rx_bytes: 0,
                            outcome: NetAuditOutcome::Allowed,
                        });
                        Ok((stream, limits))
                    }
                    Ok(Err(e)) => Err(map_io_err(&e)),
                    Err(_) => Err(network::ErrorCode::Timeout),
                };
                let sock = self
                    .table
                    .get_mut(&self_)
                    .map_err(PotemkinSocketError::trap)?;
                if result.is_ok() {
                    sock._permit = permit;
                }
                sock.connect_result = Some(result);
                sock.pending = Some(PendingOp::Connect);
                Ok(())
            }
        }
    }

    fn finish_connect(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<(Resource<DynInputStream>, Resource<DynOutputStream>)> {
        let max_io_size = self.max_io_size;
        let policy = Arc::clone(self.policy);
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if sock.pending != Some(PendingOp::Connect) {
            return Err(network::ErrorCode::NotInProgress.into());
        }
        sock.pending = None;
        let res = sock
            .connect_result
            .take()
            .ok_or(network::ErrorCode::InvalidState)?;
        let (stream, limits) = res?;
        sock.local_addr = stream.local_addr().ok();
        sock.peer_addr = stream.peer_addr().ok();
        let target = sock
            .peer_addr
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let port = sock.peer_addr.map(|a| a.port());
        let permit = sock._permit.clone();
        let (read_half, write_half) = stream.into_split();
        let rx_stream: DynInputStream = Box::new(TcpPolicyInputStream {
            reader: Arc::new(Mutex::new(read_half)),
            limits: limits.clone(),
            rx_bytes: Arc::new(AtomicU64::new(0)),
            policy: Arc::clone(&policy),
            target: target.clone(),
            port,
            max_io_size,
            closed: false,
            _permit: permit.clone(),
        });
        let tx_stream: DynOutputStream = Box::new(TcpPolicyOutputStream {
            writer: Arc::new(Mutex::new(write_half)),
            limits,
            tx_bytes: Arc::new(AtomicU64::new(0)),
            policy,
            target,
            port,
            closed: false,
            _permit: permit,
        });
        let rx_res = self
            .table
            .push_child(rx_stream, &self_)
            .map_err(PotemkinSocketError::trap)?;
        let tx_res = self
            .table
            .push_child(tx_stream, &self_)
            .map_err(PotemkinSocketError::trap)?;
        Ok((rx_res, tx_res))
    }

    async fn start_listen(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<()> {
        let addr = {
            let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
            if sock.closed || sock.peer_addr.is_some() || sock.listener.is_some() {
                return Err(network::ErrorCode::InvalidState.into());
            }
            if sock.pending.is_some() {
                return Err(network::ErrorCode::ConcurrencyConflict.into());
            }
            sock.bound_addr.ok_or(network::ErrorCode::InvalidState)?
        };
        let req = ConnectRequest {
            host: None,
            ip: addr.ip(),
            port: addr.port(),
            protocol: Protocol::Tcp,
        };
        if let NetDecision::Deny {
            reason,
            posix_errno,
        } = self.policy.evaluate_connect(&req).await
        {
            self.policy.on_audit(NetAuditEvent {
                timestamp_ms: now_ms(),
                kind: "tcp_listen".to_owned(),
                target: addr.ip().to_string(),
                port: Some(addr.port()),
                tx_bytes: 0,
                rx_bytes: 0,
                outcome: NetAuditOutcome::Denied { reason },
            });
            return Err(map_net_errno(posix_errno).into());
        }
        let permit = self
            .policy
            .try_acquire_socket_permit()
            .map_err(map_net_err)?
            .map(Arc::<dyn Send + Sync>::from);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| map_io_err(&e))?;
        let local_addr = listener.local_addr().ok();
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        sock.local_addr = local_addr;
        sock.listener = Some(listener);
        sock.pending = Some(PendingOp::Listen);
        sock._permit = permit;
        Ok(())
    }

    fn finish_listen(&mut self, self_: Resource<PotemkinTcpSocket>) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if sock.pending != Some(PendingOp::Listen) {
            return Err(network::ErrorCode::NotInProgress.into());
        }
        sock.pending = None;
        Ok(())
    }

    fn accept(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<(
        Resource<PotemkinTcpSocket>,
        Resource<DynInputStream>,
        Resource<DynOutputStream>,
    )> {
        let max_io_size = self.max_io_size;
        let policy = Arc::clone(self.policy);
        let permit = self
            .policy
            .try_acquire_socket_permit()
            .map_err(map_net_err)?
            .map(Arc::<dyn Send + Sync>::from);
        let (stream, peer, family) = {
            let sock = self
                .table
                .get_mut(&self_)
                .map_err(PotemkinSocketError::trap)?;
            let Some(listener) = &sock.listener else {
                return Err(network::ErrorCode::InvalidState.into());
            };
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            match listener.poll_accept(&mut cx) {
                std::task::Poll::Ready(Ok((s, p))) => (s, p, sock.family),
                std::task::Poll::Ready(Err(e)) => return Err(map_io_err(&e).into()),
                std::task::Poll::Pending => return Err(network::ErrorCode::WouldBlock.into()),
            }
        };
        let mut child = PotemkinTcpSocket::new(family);
        child.local_addr = stream.local_addr().ok();
        child.peer_addr = Some(peer);
        child._permit = permit.clone();
        let child_res = self.table.push(child).map_err(PotemkinSocketError::trap)?;
        let (read_half, write_half) = stream.into_split();
        let limits = policy.policy_limits().connection;
        let rx_stream: DynInputStream = Box::new(TcpPolicyInputStream {
            reader: Arc::new(Mutex::new(read_half)),
            limits: limits.clone(),
            rx_bytes: Arc::new(AtomicU64::new(0)),
            policy: Arc::clone(&policy),
            target: peer.ip().to_string(),
            port: Some(peer.port()),
            max_io_size,
            closed: false,
            _permit: permit.clone(),
        });
        let tx_stream: DynOutputStream = Box::new(TcpPolicyOutputStream {
            writer: Arc::new(Mutex::new(write_half)),
            limits,
            tx_bytes: Arc::new(AtomicU64::new(0)),
            policy,
            target: peer.ip().to_string(),
            port: Some(peer.port()),
            closed: false,
            _permit: permit,
        });
        let rx_res = self
            .table
            .push_child(rx_stream, &child_res)
            .map_err(PotemkinSocketError::trap)?;
        let tx_res = self
            .table
            .push_child(tx_stream, &child_res)
            .map_err(PotemkinSocketError::trap)?;
        Ok((child_res, rx_res, tx_res))
    }

    fn local_address(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<network::IpSocketAddress> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        sock.local_addr
            .or(sock.bound_addr)
            .map(from_socket_addr)
            .ok_or_else(|| network::ErrorCode::InvalidState.into())
    }

    fn remote_address(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<network::IpSocketAddress> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        sock.peer_addr
            .map(from_socket_addr)
            .ok_or_else(|| network::ErrorCode::InvalidState.into())
    }

    fn is_listening(&mut self, self_: Resource<PotemkinTcpSocket>) -> wasmtime::Result<bool> {
        let sock = self.table.get(&self_)?;
        Ok(sock.listener.is_some())
    }

    fn address_family(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> wasmtime::Result<network::IpAddressFamily> {
        let sock = self.table.get(&self_)?;
        Ok(sock.family)
    }

    fn set_listen_backlog_size(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        value: u64,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if value == 0 {
            return Err(network::ErrorCode::InvalidArgument.into());
        }
        sock.listen_backlog = value;
        Ok(())
    }

    fn keep_alive_enabled(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<bool> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(sock.keep_alive)
    }

    fn set_keep_alive_enabled(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        value: bool,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        sock.keep_alive = value;
        Ok(())
    }

    fn keep_alive_idle_time(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<u64> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(sock.keep_alive_idle)
    }

    fn set_keep_alive_idle_time(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        value: u64,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        sock.keep_alive_idle = value;
        Ok(())
    }

    fn keep_alive_interval(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<u64> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(sock.keep_alive_interval)
    }

    fn set_keep_alive_interval(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        value: u64,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        sock.keep_alive_interval = value;
        Ok(())
    }

    fn keep_alive_count(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<u32> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(sock.keep_alive_count)
    }

    fn set_keep_alive_count(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        value: u32,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        sock.keep_alive_count = value;
        Ok(())
    }

    fn hop_limit(&mut self, self_: Resource<PotemkinTcpSocket>) -> PotemkinSocketResult<u8> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(sock.hop_limit)
    }

    fn set_hop_limit(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        value: u8,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if value == 0 {
            return Err(network::ErrorCode::InvalidArgument.into());
        }
        sock.hop_limit = value;
        Ok(())
    }

    fn receive_buffer_size(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<u64> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(sock.recv_buf_size)
    }

    fn set_receive_buffer_size(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        value: u64,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if value == 0 {
            return Err(network::ErrorCode::InvalidArgument.into());
        }
        sock.recv_buf_size = value;
        Ok(())
    }

    fn send_buffer_size(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> PotemkinSocketResult<u64> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(sock.send_buf_size)
    }

    fn set_send_buffer_size(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        value: u64,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if value == 0 {
            return Err(network::ErrorCode::InvalidArgument.into());
        }
        sock.send_buf_size = value;
        Ok(())
    }

    fn subscribe(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        subscribe(self.table, self_)
    }

    fn shutdown(
        &mut self,
        self_: Resource<PotemkinTcpSocket>,
        _shutdown_type: tcp::ShutdownType,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if sock.peer_addr.is_none() {
            return Err(network::ErrorCode::InvalidState.into());
        }
        sock.closed = true;
        Ok(())
    }

    fn drop(&mut self, rep: Resource<PotemkinTcpSocket>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

impl udp_create_socket::Host for PotemkinNetView<'_> {
    async fn create_udp_socket(
        &mut self,
        address_family: network::IpAddressFamily,
    ) -> PotemkinSocketResult<Resource<PotemkinUdpSocket>> {
        let sock = self
            .table
            .push(PotemkinUdpSocket::new(address_family))
            .map_err(PotemkinSocketError::trap)?;
        Ok(sock)
    }
}

impl udp::Host for PotemkinNetView<'_> {}

impl udp::HostUdpSocket for PotemkinNetView<'_> {
    async fn start_bind(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
        net: Resource<PotemkinNetwork>,
        local_address: network::IpSocketAddress,
    ) -> PotemkinSocketResult<()> {
        let _ = self.table.get(&net).map_err(PotemkinSocketError::trap)?;
        let addr = to_socket_addr(local_address);
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        if sock.bound_addr.is_some() || sock.pending_bind {
            return Err(network::ErrorCode::InvalidState.into());
        }
        if !family_matches(sock.family, &addr) {
            return Err(network::ErrorCode::InvalidArgument.into());
        }
        if !(addr.ip().is_unspecified() && addr.port() == 0) {
            let req = ConnectRequest {
                host: None,
                ip: addr.ip(),
                port: addr.port(),
                protocol: Protocol::Udp,
            };
            if let NetDecision::Deny {
                reason,
                posix_errno,
            } = self.policy.evaluate_connect(&req).await
            {
                self.policy.on_audit(NetAuditEvent {
                    timestamp_ms: now_ms(),
                    kind: "udp_bind".to_owned(),
                    target: addr.ip().to_string(),
                    port: Some(addr.port()),
                    tx_bytes: 0,
                    rx_bytes: 0,
                    outcome: NetAuditOutcome::Denied { reason },
                });
                return Err(map_net_errno(posix_errno).into());
            }
            let permit = self
                .policy
                .try_acquire_socket_permit()
                .map_err(map_net_err)?
                .map(Arc::<dyn Send + Sync>::from);
            let bound = tokio::net::UdpSocket::bind(addr)
                .await
                .map_err(|e| map_io_err(&e))?;
            let local = bound.local_addr().ok();
            let sock = self
                .table
                .get_mut(&self_)
                .map_err(PotemkinSocketError::trap)?;
            sock.bound_addr = local;
            sock.inner = Some(Arc::new(bound));
            sock.pending_bind = true;
            sock._permit = permit;
        } else {
            // Ephemeral client bind (`0.0.0.0:0` / `[::]:0`): do not bind a host OS socket yet;
            // policy evaluation & host socket binding happen in `stream()` so `DefaultDenyPolicy`
            // never opens a host socket.
            let sock = self
                .table
                .get_mut(&self_)
                .map_err(PotemkinSocketError::trap)?;
            sock.bound_addr = Some(addr);
            sock.pending_bind = true;
        }
        Ok(())
    }

    fn finish_bind(&mut self, self_: Resource<PotemkinUdpSocket>) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if !sock.pending_bind {
            return Err(network::ErrorCode::NotInProgress.into());
        }
        sock.pending_bind = false;
        Ok(())
    }

    async fn stream(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
        remote_address: Option<network::IpSocketAddress>,
    ) -> PotemkinSocketResult<(
        Resource<PotemkinIncomingDatagramStream>,
        Resource<PotemkinOutgoingDatagramStream>,
    )> {
        let (mut bound_addr, mut inner, family, mut permit) = {
            let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
            if sock.pending_bind || sock.bound_addr.is_none() {
                return Err(network::ErrorCode::InvalidState.into());
            }
            (
                sock.bound_addr,
                sock.inner.clone(),
                sock.family,
                sock._permit.clone(),
            )
        };

        let mut limits = self.policy.policy_limits().connection;
        let connected_remote = if let Some(remote) = remote_address {
            let addr = to_socket_addr(remote);
            if !family_matches(family, &addr) || addr.port() == 0 || addr.ip().is_unspecified() {
                return Err(network::ErrorCode::InvalidArgument.into());
            }
            let host = self.dns_cache.get(&addr.ip()).cloned();
            let req = ConnectRequest {
                host,
                ip: addr.ip(),
                port: addr.port(),
                protocol: Protocol::Udp,
            };
            match self.policy.evaluate_connect(&req).await {
                NetDecision::Deny {
                    reason,
                    posix_errno,
                } => {
                    self.policy.on_audit(NetAuditEvent {
                        timestamp_ms: now_ms(),
                        kind: "udp_connect".to_owned(),
                        target: addr.ip().to_string(),
                        port: Some(addr.port()),
                        tx_bytes: 0,
                        rx_bytes: 0,
                        outcome: NetAuditOutcome::Denied { reason },
                    });
                    return Err(map_net_errno(posix_errno).into());
                }
                NetDecision::Allow { limits: l, .. } => {
                    limits = l;
                    if permit.is_none() {
                        permit = self
                            .policy
                            .try_acquire_socket_permit()
                            .map_err(map_net_err)?
                            .map(Arc::<dyn Send + Sync>::from);
                    }
                    let sock_arc = match inner.take() {
                        Some(s) => s,
                        None => {
                            let bind_at = bound_addr.ok_or(network::ErrorCode::InvalidState)?;
                            let b = tokio::net::UdpSocket::bind(bind_at)
                                .await
                                .map_err(|e| map_io_err(&e))?;
                            bound_addr = b.local_addr().ok();
                            Arc::new(b)
                        }
                    };
                    sock_arc.connect(addr).await.map_err(|e| map_io_err(&e))?;
                    inner = Some(sock_arc);
                    self.policy.on_audit(NetAuditEvent {
                        timestamp_ms: now_ms(),
                        kind: "udp_connect".to_owned(),
                        target: addr.ip().to_string(),
                        port: Some(addr.port()),
                        tx_bytes: 0,
                        rx_bytes: 0,
                        outcome: NetAuditOutcome::Allowed,
                    });
                    Some(addr)
                }
            }
        } else {
            if inner.is_none() {
                let bind_at = bound_addr.ok_or(network::ErrorCode::InvalidState)?;
                let req = ConnectRequest {
                    host: None,
                    ip: bind_at.ip(),
                    port: bind_at.port(),
                    protocol: Protocol::Udp,
                };
                match self.policy.evaluate_connect(&req).await {
                    NetDecision::Deny {
                        reason,
                        posix_errno,
                    } => {
                        self.policy.on_audit(NetAuditEvent {
                            timestamp_ms: now_ms(),
                            kind: "udp_bind".to_owned(),
                            target: bind_at.ip().to_string(),
                            port: Some(bind_at.port()),
                            tx_bytes: 0,
                            rx_bytes: 0,
                            outcome: NetAuditOutcome::Denied { reason },
                        });
                        return Err(map_net_errno(posix_errno).into());
                    }
                    NetDecision::Allow { limits: l, .. } => {
                        limits = l;
                    }
                }
                if permit.is_none() {
                    permit = self
                        .policy
                        .try_acquire_socket_permit()
                        .map_err(map_net_err)?
                        .map(Arc::<dyn Send + Sync>::from);
                }
                let b = tokio::net::UdpSocket::bind(bind_at)
                    .await
                    .map_err(|e| map_io_err(&e))?;
                bound_addr = b.local_addr().ok();
                inner = Some(Arc::new(b));
            }
            None
        };

        let sock_arc = inner.ok_or(network::ErrorCode::InvalidState)?;
        {
            let sock = self
                .table
                .get_mut(&self_)
                .map_err(PotemkinSocketError::trap)?;
            sock.bound_addr = bound_addr;
            sock.remote_addr = connected_remote;
            sock.inner = Some(Arc::clone(&sock_arc));
            sock._permit = permit.clone();
        }

        let rx = PotemkinIncomingDatagramStream {
            socket: Arc::clone(&sock_arc),
            connected_remote,
            limits: limits.clone(),
            rx_bytes: Arc::new(AtomicU64::new(0)),
            policy: Arc::clone(self.policy),
            max_io_size: self.max_io_size,
            _permit: permit.clone(),
        };
        let tx = PotemkinOutgoingDatagramStream {
            socket: sock_arc,
            connected_remote,
            limits,
            tx_bytes: Arc::new(AtomicU64::new(0)),
            policy: Arc::clone(self.policy),
            dns_cache: self.dns_cache.clone(),
            _permit: permit,
        };
        let rx_res = self
            .table
            .push_child(rx, &self_)
            .map_err(PotemkinSocketError::trap)?;
        let tx_res = self
            .table
            .push_child(tx, &self_)
            .map_err(PotemkinSocketError::trap)?;
        Ok((rx_res, tx_res))
    }

    fn local_address(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
    ) -> PotemkinSocketResult<network::IpSocketAddress> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        sock.bound_addr
            .map(from_socket_addr)
            .ok_or_else(|| network::ErrorCode::InvalidState.into())
    }

    fn remote_address(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
    ) -> PotemkinSocketResult<network::IpSocketAddress> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        sock.remote_addr
            .map(from_socket_addr)
            .ok_or_else(|| network::ErrorCode::InvalidState.into())
    }

    fn address_family(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
    ) -> wasmtime::Result<network::IpAddressFamily> {
        let sock = self.table.get(&self_)?;
        Ok(sock.family)
    }

    fn unicast_hop_limit(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
    ) -> PotemkinSocketResult<u8> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(sock.unicast_hop_limit)
    }

    fn set_unicast_hop_limit(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
        value: u8,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if value == 0 {
            return Err(network::ErrorCode::InvalidArgument.into());
        }
        sock.unicast_hop_limit = value;
        Ok(())
    }

    fn receive_buffer_size(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
    ) -> PotemkinSocketResult<u64> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(sock.recv_buf_size)
    }

    fn set_receive_buffer_size(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
        value: u64,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if value == 0 {
            return Err(network::ErrorCode::InvalidArgument.into());
        }
        sock.recv_buf_size = value;
        Ok(())
    }

    fn send_buffer_size(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
    ) -> PotemkinSocketResult<u64> {
        let sock = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(sock.send_buf_size)
    }

    fn set_send_buffer_size(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
        value: u64,
    ) -> PotemkinSocketResult<()> {
        let sock = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        if value == 0 {
            return Err(network::ErrorCode::InvalidArgument.into());
        }
        sock.send_buf_size = value;
        Ok(())
    }

    fn subscribe(
        &mut self,
        self_: Resource<PotemkinUdpSocket>,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        subscribe(self.table, self_)
    }

    fn drop(&mut self, rep: Resource<PotemkinUdpSocket>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

impl udp::HostIncomingDatagramStream for PotemkinNetView<'_> {
    fn receive(
        &mut self,
        self_: Resource<PotemkinIncomingDatagramStream>,
        max_results: u64,
    ) -> PotemkinSocketResult<Vec<udp::IncomingDatagram>> {
        let stream = self
            .table
            .get_mut(&self_)
            .map_err(PotemkinSocketError::trap)?;
        let cap = usize::try_from(max_results).unwrap_or(usize::MAX).min(16);
        let mut out = Vec::new();
        let mut buf = vec![0u8; stream.max_io_size.min(65_536)];
        for _ in 0..cap {
            let res = if stream.connected_remote.is_some() {
                stream.socket.try_recv(&mut buf).map(|n| {
                    (
                        n,
                        stream.connected_remote.unwrap_or_else(|| {
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                        }),
                    )
                })
            } else {
                stream.socket.try_recv_from(&mut buf)
            };
            match res {
                Ok((n, addr)) => {
                    let prev = stream.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    if prev.saturating_add(n as u64) > stream.limits.max_rx_bytes
                        || stream.policy.try_reserve_rx_bytes(n as u64).is_err()
                    {
                        stream.policy.on_audit(NetAuditEvent {
                            timestamp_ms: now_ms(),
                            kind: "udp_rx".to_owned(),
                            target: addr.ip().to_string(),
                            port: Some(addr.port()),
                            tx_bytes: 0,
                            rx_bytes: prev.saturating_add(n as u64),
                            outcome: NetAuditOutcome::QuotaExceeded,
                        });
                        return Err(network::ErrorCode::OutOfMemory.into());
                    }
                    out.push(udp::IncomingDatagram {
                        data: buf[..n].to_vec(),
                        remote_address: from_socket_addr(addr),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(map_io_err(&e).into()),
            }
        }
        Ok(out)
    }

    fn subscribe(
        &mut self,
        self_: Resource<PotemkinIncomingDatagramStream>,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        subscribe(self.table, self_)
    }

    async fn drop(
        &mut self,
        rep: Resource<PotemkinIncomingDatagramStream>,
    ) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

impl udp::HostOutgoingDatagramStream for PotemkinNetView<'_> {
    fn check_send(
        &mut self,
        self_: Resource<PotemkinOutgoingDatagramStream>,
    ) -> PotemkinSocketResult<u64> {
        let _ = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
        Ok(16)
    }

    async fn send(
        &mut self,
        self_: Resource<PotemkinOutgoingDatagramStream>,
        datagrams: Vec<udp::OutgoingDatagram>,
    ) -> PotemkinSocketResult<u64> {
        let (socket, connected_remote, limits, tx_bytes, policy, dns_cache) = {
            let s = self.table.get(&self_).map_err(PotemkinSocketError::trap)?;
            (
                Arc::clone(&s.socket),
                s.connected_remote,
                s.limits.clone(),
                Arc::clone(&s.tx_bytes),
                Arc::clone(&s.policy),
                s.dns_cache.clone(),
            )
        };
        let mut sent = 0u64;
        for d in datagrams {
            let target_addr = match (connected_remote, d.remote_address) {
                (Some(c), None) => c,
                (Some(c), Some(r)) if to_socket_addr(r) == c => c,
                (Some(_), Some(_)) => return Err(network::ErrorCode::InvalidArgument.into()),
                (None, Some(r)) => to_socket_addr(r),
                (None, None) => return Err(network::ErrorCode::InvalidArgument.into()),
            };
            let host = dns_cache.get(&target_addr.ip()).cloned();
            let req = ConnectRequest {
                host,
                ip: target_addr.ip(),
                port: target_addr.port(),
                protocol: Protocol::Udp,
            };
            if let NetDecision::Deny {
                reason,
                posix_errno,
            } = policy.evaluate_connect(&req).await
            {
                policy.on_audit(NetAuditEvent {
                    timestamp_ms: now_ms(),
                    kind: "udp_send".to_owned(),
                    target: target_addr.ip().to_string(),
                    port: Some(target_addr.port()),
                    tx_bytes: 0,
                    rx_bytes: 0,
                    outcome: NetAuditOutcome::Denied { reason },
                });
                return Err(map_net_errno(posix_errno).into());
            }
            let len = d.data.len() as u64;
            let prev = tx_bytes.fetch_add(len, Ordering::Relaxed);
            if prev.saturating_add(len) > limits.max_tx_bytes
                || policy.try_reserve_tx_bytes(len).is_err()
            {
                policy.on_audit(NetAuditEvent {
                    timestamp_ms: now_ms(),
                    kind: "udp_tx".to_owned(),
                    target: target_addr.ip().to_string(),
                    port: Some(target_addr.port()),
                    tx_bytes: prev.saturating_add(len),
                    rx_bytes: 0,
                    outcome: NetAuditOutcome::QuotaExceeded,
                });
                return Err(network::ErrorCode::OutOfMemory.into());
            }
            if connected_remote.is_some() {
                socket.send(&d.data).await.map_err(|e| map_io_err(&e))?;
            } else {
                socket
                    .send_to(&d.data, target_addr)
                    .await
                    .map_err(|e| map_io_err(&e))?;
            }
            sent += 1;
        }
        Ok(sent)
    }

    fn subscribe(
        &mut self,
        self_: Resource<PotemkinOutgoingDatagramStream>,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        subscribe(self.table, self_)
    }

    async fn drop(
        &mut self,
        rep: Resource<PotemkinOutgoingDatagramStream>,
    ) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

struct TcpPolicyInputStream {
    reader: Arc<Mutex<OwnedReadHalf>>,
    limits: ConnectionLimits,
    rx_bytes: Arc<AtomicU64>,
    policy: Arc<dyn NetworkPolicy>,
    target: String,
    port: Option<u16>,
    max_io_size: usize,
    closed: bool,
    _permit: Option<Arc<dyn Send + Sync>>,
}

#[async_trait::async_trait]
impl InputStream for TcpPolicyInputStream {
    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if size == 0 {
            return Ok(Bytes::new());
        }
        let Ok(guard) = self.reader.try_lock() else {
            return Ok(Bytes::new());
        };
        let mut buf = vec![0u8; size.min(self.max_io_size)];
        match guard.try_read(&mut buf) {
            Ok(0) => {
                self.closed = true;
                Err(StreamError::Closed)
            }
            Ok(n) => {
                let prev = self.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                if prev.saturating_add(n as u64) > self.limits.max_rx_bytes
                    || self.policy.try_reserve_rx_bytes(n as u64).is_err()
                {
                    self.closed = true;
                    self.policy.on_audit(NetAuditEvent {
                        timestamp_ms: now_ms(),
                        kind: "tcp_rx".to_owned(),
                        target: self.target.clone(),
                        port: self.port,
                        tx_bytes: 0,
                        rx_bytes: prev.saturating_add(n as u64),
                        outcome: NetAuditOutcome::QuotaExceeded,
                    });
                    return Err(StreamError::LastOperationFailed(wasmtime::Error::new(
                        SocketStreamError(network::ErrorCode::OutOfMemory),
                    )));
                }
                buf.truncate(n);
                Ok(Bytes::from(buf))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Bytes::new()),
            Err(e) => {
                self.closed = true;
                Err(StreamError::LastOperationFailed(wasmtime::Error::new(
                    SocketStreamError(map_io_err(&e)),
                )))
            }
        }
    }

    async fn blocking_read(&mut self, size: usize) -> StreamResult<Bytes> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if size == 0 {
            return Ok(Bytes::new());
        }
        let mut guard = self.reader.lock().await;
        let mut buf = vec![0u8; size.min(self.max_io_size)];
        let read_fut = guard.read(&mut buf);
        match tokio::time::timeout(self.limits.idle_timeout, read_fut).await {
            Ok(Ok(0)) => {
                self.closed = true;
                Err(StreamError::Closed)
            }
            Ok(Ok(n)) => {
                let prev = self.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                if prev.saturating_add(n as u64) > self.limits.max_rx_bytes
                    || self.policy.try_reserve_rx_bytes(n as u64).is_err()
                {
                    self.closed = true;
                    self.policy.on_audit(NetAuditEvent {
                        timestamp_ms: now_ms(),
                        kind: "tcp_rx".to_owned(),
                        target: self.target.clone(),
                        port: self.port,
                        tx_bytes: 0,
                        rx_bytes: prev.saturating_add(n as u64),
                        outcome: NetAuditOutcome::QuotaExceeded,
                    });
                    return Err(StreamError::LastOperationFailed(wasmtime::Error::new(
                        SocketStreamError(network::ErrorCode::OutOfMemory),
                    )));
                }
                buf.truncate(n);
                Ok(Bytes::from(buf))
            }
            Ok(Err(e)) => {
                self.closed = true;
                Err(StreamError::LastOperationFailed(wasmtime::Error::new(
                    SocketStreamError(map_io_err(&e)),
                )))
            }
            Err(_) => {
                self.closed = true;
                Err(StreamError::LastOperationFailed(wasmtime::Error::new(
                    SocketStreamError(network::ErrorCode::Timeout),
                )))
            }
        }
    }
}

#[async_trait::async_trait]
impl Pollable for TcpPolicyInputStream {
    async fn ready(&mut self) {
        let guard = self.reader.lock().await;
        let _ = guard.readable().await;
    }
}

struct TcpPolicyOutputStream {
    writer: Arc<Mutex<OwnedWriteHalf>>,
    limits: ConnectionLimits,
    tx_bytes: Arc<AtomicU64>,
    policy: Arc<dyn NetworkPolicy>,
    target: String,
    port: Option<u16>,
    closed: bool,
    _permit: Option<Arc<dyn Send + Sync>>,
}

#[async_trait::async_trait]
impl OutputStream for TcpPolicyOutputStream {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        let len = bytes.len() as u64;
        let prev = self.tx_bytes.fetch_add(len, Ordering::Relaxed);
        if prev.saturating_add(len) > self.limits.max_tx_bytes
            || self.policy.try_reserve_tx_bytes(len).is_err()
        {
            self.closed = true;
            self.policy.on_audit(NetAuditEvent {
                timestamp_ms: now_ms(),
                kind: "tcp_tx".to_owned(),
                target: self.target.clone(),
                port: self.port,
                tx_bytes: prev.saturating_add(len),
                rx_bytes: 0,
                outcome: NetAuditOutcome::QuotaExceeded,
            });
            return Err(StreamError::LastOperationFailed(wasmtime::Error::new(
                SocketStreamError(network::ErrorCode::OutOfMemory),
            )));
        }
        let Ok(guard) = self.writer.try_lock() else {
            return Err(StreamError::LastOperationFailed(wasmtime::Error::new(
                SocketStreamError(network::ErrorCode::WouldBlock),
            )));
        };
        match guard.try_write(&bytes) {
            Ok(n) if n == bytes.len() => Ok(()),
            Ok(n) => {
                // Fallback blocking flush for partial write inside tokio runtime
                let rest = bytes[n..].to_vec();
                drop(guard);
                let writer = Arc::clone(&self.writer);
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async move {
                        let mut g = writer.lock().await;
                        g.write_all(&rest).await
                    })
                })
                .map_err(|e| {
                    self.closed = true;
                    StreamError::LastOperationFailed(wasmtime::Error::new(SocketStreamError(
                        map_io_err(&e),
                    )))
                })
            }
            Err(e) => {
                self.closed = true;
                Err(StreamError::LastOperationFailed(wasmtime::Error::new(
                    SocketStreamError(map_io_err(&e)),
                )))
            }
        }
    }

    async fn blocking_write_and_flush(&mut self, bytes: Bytes) -> StreamResult<()> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        let len = bytes.len() as u64;
        let prev = self.tx_bytes.fetch_add(len, Ordering::Relaxed);
        if prev.saturating_add(len) > self.limits.max_tx_bytes
            || self.policy.try_reserve_tx_bytes(len).is_err()
        {
            self.closed = true;
            self.policy.on_audit(NetAuditEvent {
                timestamp_ms: now_ms(),
                kind: "tcp_tx".to_owned(),
                target: self.target.clone(),
                port: self.port,
                tx_bytes: prev.saturating_add(len),
                rx_bytes: 0,
                outcome: NetAuditOutcome::QuotaExceeded,
            });
            return Err(StreamError::LastOperationFailed(wasmtime::Error::new(
                SocketStreamError(network::ErrorCode::OutOfMemory),
            )));
        }
        let mut guard = self.writer.lock().await;
        tokio::time::timeout(self.limits.idle_timeout, guard.write_all(&bytes))
            .await
            .map_err(|_| {
                self.closed = true;
                StreamError::LastOperationFailed(wasmtime::Error::new(SocketStreamError(
                    network::ErrorCode::Timeout,
                )))
            })?
            .map_err(|e| {
                self.closed = true;
                StreamError::LastOperationFailed(wasmtime::Error::new(SocketStreamError(
                    map_io_err(&e),
                )))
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
impl Pollable for TcpPolicyOutputStream {
    async fn ready(&mut self) {
        let guard = self.writer.lock().await;
        let _ = guard.writable().await;
    }
}
