//! Traffic governance: session TX/RX quotas, token-bucket rate limiter, and socket permits (Phase 1 `P1.9`).

#[cfg(feature = "native-http")]
use std::sync::Arc;
#[cfg(feature = "native-http")]
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "native-http")]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(feature = "native-http")]
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{NetError, NetLimits};

/// Returns the current wall-clock Unix timestamp in milliseconds.
#[cfg(feature = "native-http")]
pub(crate) fn now_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(not(feature = "native-http"))]
pub(crate) fn now_timestamp_ms() -> u64 {
    0
}

#[cfg(feature = "native-http")]
#[derive(Debug)]
struct TokenBucketState {
    tokens: f64,
    last_refill: Instant,
}

#[cfg(feature = "native-http")]
#[derive(Debug)]
struct TokenBucket {
    requests_per_sec: u32,
    capacity: f64,
    state: Mutex<TokenBucketState>,
}

#[cfg(feature = "native-http")]
impl TokenBucket {
    fn new(requests_per_sec: u32, burst: u32) -> Self {
        let capacity = f64::from(burst);
        Self {
            requests_per_sec,
            capacity,
            state: Mutex::new(TokenBucketState {
                tokens: capacity,
                last_refill: Instant::now(),
            }),
        }
    }

    fn try_acquire(&self) -> Result<(), NetError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(guard.last_refill)
            .as_secs_f64();
        guard.last_refill = now;
        guard.tokens =
            (guard.tokens + elapsed * f64::from(self.requests_per_sec)).min(self.capacity);
        if guard.tokens >= 1.0 {
            guard.tokens -= 1.0;
            Ok(())
        } else {
            Err(NetError::RateLimited)
        }
    }
}

/// Shared traffic governance state enforcing byte quotas, rate limits, and socket concurrency.
#[cfg(feature = "native-http")]
#[derive(Debug)]
pub(crate) struct TrafficGovernance {
    limits: NetLimits,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    rate_limiter: TokenBucket,
    socket_semaphore: Arc<Semaphore>,
}

#[cfg(not(feature = "native-http"))]
#[derive(Debug)]
pub(crate) struct TrafficGovernance {
    limits: NetLimits,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

impl TrafficGovernance {
    #[cfg(feature = "native-http")]
    pub(crate) fn new(limits: NetLimits) -> Self {
        let rate_limiter = TokenBucket::new(limits.requests_per_sec, limits.burst);
        let socket_semaphore = Arc::new(Semaphore::new(limits.max_concurrent_sockets));
        Self {
            limits,
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            rate_limiter,
            socket_semaphore,
        }
    }

    #[cfg(not(feature = "native-http"))]
    pub(crate) fn new(limits: NetLimits) -> Self {
        Self {
            limits,
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
        }
    }

    #[cfg(feature = "native-http")]
    pub(crate) fn try_acquire_rate_limit(&self) -> Result<(), NetError> {
        self.rate_limiter.try_acquire()
    }

    #[cfg(not(feature = "native-http"))]
    pub(crate) fn try_acquire_rate_limit(&self) -> Result<(), NetError> {
        Ok(())
    }

    #[cfg(not(feature = "native-http"))]
    pub(crate) fn try_acquire_socket(&self) -> Result<(), NetError> {
        Ok(())
    }

    #[cfg(feature = "native-http")]
    pub(crate) fn try_acquire_socket(&self) -> Result<OwnedSemaphorePermit, NetError> {
        Arc::clone(&self.socket_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                NetError::QuotaExceeded(format!(
                    "max concurrent sockets ({}) exceeded",
                    self.limits.max_concurrent_sockets
                ))
            })
    }

    pub(crate) fn check_tx_available(&self, bytes: u64) -> Result<(), NetError> {
        if bytes > self.limits.connection.max_tx_bytes {
            return Err(NetError::QuotaExceeded(format!(
                "connection TX byte limit ({}) exceeded",
                self.limits.connection.max_tx_bytes
            )));
        }
        let curr = self.tx_bytes.load(Ordering::SeqCst);
        match curr.checked_add(bytes) {
            Some(next) if next <= self.limits.session_tx_bytes => Ok(()),
            _ => Err(NetError::QuotaExceeded(format!(
                "session TX byte quota ({}) exceeded",
                self.limits.session_tx_bytes
            ))),
        }
    }

    pub(crate) fn try_reserve_tx(&self, bytes: u64) -> Result<(), NetError> {
        if bytes > self.limits.connection.max_tx_bytes {
            return Err(NetError::QuotaExceeded(format!(
                "connection TX byte limit ({}) exceeded",
                self.limits.connection.max_tx_bytes
            )));
        }
        if bytes == 0 {
            return Ok(());
        }
        let limit = self.limits.session_tx_bytes;
        self.tx_bytes
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |curr| {
                curr.checked_add(bytes).filter(|&next| next <= limit)
            })
            .map(|_| ())
            .map_err(|_| {
                NetError::QuotaExceeded(format!("session TX byte quota ({limit}) exceeded"))
            })
    }

    pub(crate) fn try_reserve_rx(&self, bytes: u64) -> Result<(), NetError> {
        if bytes == 0 {
            return Ok(());
        }
        let limit = self.limits.session_rx_bytes;
        self.rx_bytes
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |curr| {
                curr.checked_add(bytes).filter(|&next| next <= limit)
            })
            .map(|_| ())
            .map_err(|_| {
                NetError::QuotaExceeded(format!("session RX byte quota ({limit}) exceeded"))
            })
    }

    pub(crate) fn tx_bytes_used(&self) -> u64 {
        self.tx_bytes.load(Ordering::SeqCst)
    }

    pub(crate) fn rx_bytes_used(&self) -> u64 {
        self.rx_bytes.load(Ordering::SeqCst)
    }
}
