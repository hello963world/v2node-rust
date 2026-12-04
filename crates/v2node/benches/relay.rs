//! Relay throughput: `proxy::relay` over in-memory duplex streams.
//!
//! The bench drives 1 MiB from the "client" side to the "upstream"
//! side (and 1 MiB back) through the real `relay()` — including
//! per-direction tasks, traffic counting and (in the throttled
//! variant) the shared token bucket. No sockets, no DNS: this is
//! the copy loop itself, not the network.

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use v2node::limiter::TokenBucket;
use v2node::proxy::relay;
use v2node::traffic::TrafficCounter;

const PAYLOAD: usize = 1024 * 1024;

async fn run_relay(bucket: Option<Arc<TokenBucket>>) -> (u64, u64) {
    let traffic = Arc::new(TrafficCounter::new());
    let (client_side, client_peer) = tokio::io::duplex(64 * 1024);
    let (upstream_side, upstream_peer) = tokio::io::duplex(64 * 1024);

    // The relay task: client_side <-> upstream_side.
    let relay_traffic = Arc::clone(&traffic);
    let relay_task = tokio::spawn(async move {
        relay(
            client_side,
            upstream_side,
            "bench|user",
            &relay_traffic,
            bucket,
        )
        .await
    });

    // Pump 1 MiB client -> upstream and 1 MiB upstream -> client,
    // then half-close both sides so the relay sees EOF.
    let pump_up = tokio::spawn(async move {
        let mut peer = client_peer;
        let chunk = vec![0xABu8; 16 * 1024];
        let mut left = PAYLOAD;
        while left > 0 {
            let n = left.min(chunk.len());
            peer.write_all(&chunk[..n]).await.unwrap();
            left -= n;
        }
        peer.shutdown().await.unwrap();
        // Drain the echo coming back.
        let mut sink = [0u8; 16 * 1024];
        let mut got = 0usize;
        while got < PAYLOAD {
            let n = peer.read(&mut sink).await.unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        got
    });
    let pump_down = tokio::spawn(async move {
        let mut peer = upstream_peer;
        let chunk = vec![0xCDu8; 16 * 1024];
        let mut sink = [0u8; 16 * 1024];
        let mut got = 0usize;
        // Read the upload first, then echo the same amount back.
        while got < PAYLOAD {
            let n = peer.read(&mut sink).await.unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        let mut left = PAYLOAD;
        while left > 0 {
            let n = left.min(chunk.len());
            peer.write_all(&chunk[..n]).await.unwrap();
            left -= n;
        }
        peer.shutdown().await.unwrap();
        got
    });

    let (up_got, down_got) = tokio::join!(pump_up, pump_down);
    let _ = up_got.unwrap();
    let _ = down_got.unwrap();
    relay_task.await.unwrap()
}

fn bench_relay(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut group = c.benchmark_group("relay");
    group.throughput(Throughput::Bytes((2 * PAYLOAD) as u64));

    group.bench_function("duplex-1MiB-each-way", |b| {
        b.to_async(&rt).iter(|| run_relay(None));
    });

    // 100 Mbps shared bucket (12.5 MB/s), production shape
    // (`TokenBucket::new(rate, rate)`, capacity = one second of
    // rate). The bucket starts full, so it is drained first —
    // otherwise the whole 1 MiB transfer fits in the initial
    // burst and no throttling happens. Note the limiter refills
    // in 10 ms windows (`limiter.rs`), so a *small* capacity
    // would quantize throughput to capacity/10 ms instead of the
    // configured rate; with capacity = rate the refill adds
    // ~125 KiB per window and the rate binds instead.
    group.bench_function("duplex-1MiB-throttled-100Mbps", |b| {
        b.to_async(&rt).iter(|| async {
            let bucket = Arc::new(TokenBucket::new(12_500_000, 12_500_000));
            while bucket.try_consume(16 * 1024) {}
            run_relay(Some(bucket)).await
        });
    });
    group.finish();
}

criterion_group!(benches, bench_relay);
criterion_main!(benches);
