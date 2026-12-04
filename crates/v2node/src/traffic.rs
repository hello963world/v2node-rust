//! Per-user traffic accounting.
//!
//! Mirrors Go `common/counter/traffic.go`: one counter pair per user
//! key (`<tag>|<uuid>`), atomics so the relay hot path never locks.
//! `Up` = bytes client -> server, `Down` = bytes server -> client.
//! Counters are reset only for users reported in a window whose
//! total exceeds the panel's `node_report_min_traffic` (KB); below
//! threshold they keep accumulating.

use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Debug, Default)]
pub struct TrafficStorage {
    pub up: AtomicU64,
    pub down: AtomicU64,
}

/// Sharded concurrent map: each user key lives in its own shard,
/// so counting a packet never takes a global lock. Counters are
/// `Arc` so the reporting pass can snapshot without holding a shard.
#[derive(Debug, Default)]
pub struct TrafficCounter {
    counters: DashMap<String, Arc<TrafficStorage>>,
}

impl TrafficCounter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `n` bytes to the download counter (server -> client).
    pub fn rx(&self, key: &str, n: u64) {
        self.add(key, 0, n);
    }

    /// Add `n` bytes to the upload counter (client -> server).
    pub fn tx(&self, key: &str, n: u64) {
        self.add(key, n, 0);
    }

    fn add(&self, key: &str, up: u64, down: u64) {
        let s = self
            .counters
            .entry(key.to_string())
            .or_default()
            .clone();
        if up > 0 {
            s.up.fetch_add(up, Ordering::Relaxed);
        }
        if down > 0 {
            s.down.fetch_add(down, Ordering::Relaxed);
        }
    }

    pub fn delete(&self, key: &str) {
        self.counters.remove(key);
    }

    pub fn len(&self) -> usize {
        self.counters.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Snapshot users whose `up + down > min_traffic_kb * 1000` bytes,
    /// resetting their counters to 0 (Go `GetUserTrafficSlice`).
    /// `uid_of` maps a user key to its panel UID; keys with UID 0 are
    /// dropped instead of reported. Returns `(uid, upload, download)`.
    pub fn take_reportable<F>(&self, min_traffic_kb: i64, mut uid_of: F) -> Vec<(i64, i64, i64)>
    where
        F: FnMut(&str) -> i64,
    {
        let threshold = (min_traffic_kb.max(0) as u64) * 1000;
        let mut out = Vec::new();
        for entry in self.counters.iter() {
            let (key, s) = (entry.key(), entry.value());
            let up = s.up.load(Ordering::Relaxed);
            let down = s.down.load(Ordering::Relaxed);
            if up + down > threshold {
                let uid = uid_of(key);
                if uid != 0 {
                    out.push((uid, up as i64, down as i64));
                }
                s.up.store(0, Ordering::Relaxed);
                s.down.store(0, Ordering::Relaxed);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn below_threshold_keeps_accumulating() {
        let c = TrafficCounter::new();
        c.tx("u1", 500);
        c.rx("u1", 400);
        let out = c.take_reportable(1, |_| 7);
        assert!(out.is_empty());
        // Still there: crosses on the next add.
        c.tx("u1", 200);
        let out = c.take_reportable(1, |_| 7);
        assert_eq!(out, vec![(7, 700, 400)]);
        // Reset after report.
        let out = c.take_reportable(1, |_| 7);
        assert!(out.is_empty());
    }
}
