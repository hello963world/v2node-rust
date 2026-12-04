//! Traffic limiter — Phase 2.
//!
//! Token-bucket limiter, per user and per node. Zero-copy friendly:
//! the bucket is a single atomic counter pair, checked on each
//! read/write chunk without locking the hot path.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Monotonic clock origin for lock-free timestamping.
static START: OnceLock<Instant> = OnceLock::new();

fn now_ms() -> u64 {
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// Token bucket: `capacity` tokens, refilled at `rate_per_sec`.
/// Lock-free: tokens are an atomic counter and the last-refill
/// timestamp is an atomic millisecond counter claimed with
/// compare-exchange, so the hot path never takes a lock.
#[derive(Debug)]
pub struct TokenBucket {
    capacity: u64,
    tokens: AtomicU64,
    rate_per_sec: u64,
    last_refill_ms: AtomicU64,
}

impl TokenBucket {
    pub fn new(rate_per_sec: u64, capacity: u64) -> Self {
        Self {
            capacity,
            tokens: AtomicU64::new(capacity),
            rate_per_sec,
            last_refill_ms: AtomicU64::new(now_ms()),
        }
    }

    fn refill(&self) {
        if self.rate_per_sec == 0 {
            return;
        }
        let now = now_ms();
        let last = self.last_refill_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 10 {
            return;
        }
        // Only one caller wins the refill slot per window.
        if self
            .last_refill_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let add = ((now - last) as f64 / 1000.0 * self.rate_per_sec as f64) as u64;
        if add > 0 {
            let _ = self
                .tokens
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |t| {
                    Some(t.saturating_add(add).min(self.capacity))
                });
        }
    }

    /// Try to consume `n` tokens. `true` if allowed.
    pub fn try_consume(&self, n: u64) -> bool {
        if self.rate_per_sec == 0 {
            return true; // unlimited
        }
        self.refill();
        self.tokens
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |t| {
                if t >= n {
                    Some(t - n)
                } else {
                    None
                }
            })
            .is_ok()
    }

    /// Milliseconds to wait until `n` tokens are available
    /// (0 when the bucket already holds them). Lets the relay sleep
    /// exactly the needed time instead of polling on a fixed tick.
    pub fn wait_ms(&self, n: u64) -> u64 {
        if self.rate_per_sec == 0 {
            return 0;
        }
        self.refill();
        let have = self.tokens.load(Ordering::Relaxed);
        if have >= n {
            0
        } else {
            (n - have) * 1000 / self.rate_per_sec + 1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_when_rate_zero() {
        let b = TokenBucket::new(0, 0);
        assert!(b.try_consume(u64::MAX));
    }

    #[test]
    fn bucket_caps_at_capacity() {
        let b = TokenBucket::new(100, 100);
        assert!(b.try_consume(100));
        assert!(!b.try_consume(1));
    }

    #[test]
    fn determine_speed_limit_is_min_nonzero() {
        assert_eq!(determine_speed_limit(0, 0), 0);
        assert_eq!(determine_speed_limit(0, 10), 10);
        assert_eq!(determine_speed_limit(10, 0), 10);
        assert_eq!(determine_speed_limit(10, 5), 5);
    }

    #[test]
    fn wait_ms_is_zero_when_tokens_available() {
        let b = TokenBucket::new(1_000_000, 1_000_000);
        assert_eq!(b.wait_ms(100), 0);
        assert!(b.wait_ms(2_000_000) > 0);
    }

    #[test]
    fn mbps_conversion() {
        // 10 Mbps = 10_000_000 bits/s / 8 = 1_250_000 bytes/s.
        assert_eq!(mbps_to_bytes_per_sec(10), 1_250_000);
    }

    /// The blocking throttle sleeps roughly until the bucket refills:
    /// a 1000 B/s bucket holding 0 tokens needs ~500 ms for 500 B.
    #[tokio::test]
    async fn wait_for_tokens_blocks_until_refill() {
        let bucket = Arc::new(TokenBucket::new(1000, 1000));
        assert!(bucket.try_consume(1000)); // drain it
        let start = Instant::now();
        wait_for_tokens(&Some(Arc::clone(&bucket)), 500).await;
        assert!(start.elapsed() >= Duration::from_millis(450));
    }

    #[tokio::test]
    async fn wait_for_tokens_is_noop_when_unlimited() {
        let start = Instant::now();
        wait_for_tokens(&None, u64::MAX).await;
        assert!(start.elapsed() < Duration::from_millis(50));
    }
}

/// Block until `n` tokens are available in `bucket` (Go's
/// `ratelimit.Bucket.Wait` semantics: sleep exactly until the bucket
/// holds this chunk, instead of polling on a fixed tick). No-op when
/// `bucket` is `None` (unlimited). Shared by the TCP relay
/// (`proxy::copy_counted`) and the UDP relay (`udp::UdpSession`) so
/// both directions of every protocol throttle on the same per-user
/// bucket, like Go's dispatcher.
pub async fn wait_for_tokens(bucket: &Option<Arc<TokenBucket>>, n: u64) {
    if let Some(b) = bucket {
        while !b.try_consume(n) {
            let wait = b.wait_ms(n).max(1);
            tokio::time::sleep(Duration::from_millis(wait)).await;
        }
    }
}

/// Go `limiter/dynamic.go`: minimum of the non-zero values; 0 if
/// both are 0 (0 = unlimited, a single non-zero value wins).
pub fn determine_speed_limit(limit1: i64, limit2: i64) -> i64 {
    match (limit1, limit2) {
        (0, 0) => 0,
        (0, b) => b,
        (a, 0) => a,
        (a, b) => a.min(b),
    }
}

/// Mbps -> bytes/s, as Go does: `Mbps * 1_000_000 / 8`.
pub fn mbps_to_bytes_per_sec(mbps: i64) -> u64 {
    if mbps <= 0 {
        0
    } else {
        (mbps as u64) * 1_000_000 / 8
    }
}

/// Per-user limit state (Go `UserLimitInfo` + `Limiter` per node tag).
#[derive(Debug)]
pub struct UserLimiter {
    /// Panel UID.
    pub uid: i64,
    /// Static speed limit in Mbps (0 = unlimited).
    pub speed_limit: i64,
    /// Max concurrent devices/IPs (0 = unlimited).
    pub device_limit: i64,
    /// Dynamic (temporary) speed limit in Mbps, 0 = none.
    pub dynamic_speed_limit: i64,
    /// Unix time when the dynamic limit expires, 0 = never.
    pub expire_time: i64,
    /// Token bucket shared by up+down for this user (None = unlimited).
    pub bucket: std::sync::Mutex<Option<std::sync::Arc<TokenBucket>>>,
    /// IPs seen for this user in the current reporting window.
    pub online_ips: std::sync::Mutex<std::collections::HashSet<String>>,
}

impl UserLimiter {
    pub fn new(uid: i64, speed_limit: i64, device_limit: i64) -> Self {
        let bucket = if speed_limit > 0 {
            let rate = mbps_to_bytes_per_sec(speed_limit);
            Some(std::sync::Arc::new(TokenBucket::new(rate, rate)))
        } else {
            None
        };
        Self {
            uid,
            speed_limit,
            device_limit,
            dynamic_speed_limit: 0,
            expire_time: 0,
            bucket: std::sync::Mutex::new(bucket),
            online_ips: std::sync::Mutex::new(std::collections::HashSet::new()),
        }
    }

    /// Effective speed limit in Mbps, honouring an unexpired dynamic
    /// limit (Go `CheckLimit` step 3).
    pub fn effective_limit_mbps(&self, now_unix: i64) -> i64 {
        if self.expire_time != 0 && self.expire_time < now_unix {
            return self.speed_limit;
        }
        determine_speed_limit(self.speed_limit, self.dynamic_speed_limit)
    }

    /// Record a new connection from `ip` (TCP, or any Hysteria2/TUIC
    /// connection). Returns `false` when the device limit rejects it:
    /// Go rejects when `device_limit > 0 && device_limit <= alive_ip`,
    /// where `alive_ip` is the panel-reported alive count for the user.
    pub fn check_device(&self, ip: &str, alive_ip: i64) -> bool {
        let ip = ip.strip_prefix("::ffff:").unwrap_or(ip);
        let mut ips = self.online_ips.lock().unwrap();
        if ips.contains(ip) {
            return true;
        }
        if self.device_limit > 0 && self.device_limit <= alive_ip {
            return false;
        }
        ips.insert(ip.to_string());
        true
    }

    /// Drain the online IPs seen in this window (Go `GetOnlineDevice`).
    pub fn drain_online_ips(&self) -> Vec<String> {
        let mut ips = self.online_ips.lock().unwrap();
        ips.drain().collect()
    }
}
