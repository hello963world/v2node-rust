//! Crypto micro-benchmarks: the VMess KDF / AuthID path and the
//! token-bucket hot path. These run on the request-handshake path
//! (one KDF + AuthID per connection) and the per-chunk relay path,
//! so they are the per-connection / per-packet costs that matter.

use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;
use v2node::limiter::TokenBucket;
use v2node::vmess;

fn bench_vmess_kdf(c: &mut Criterion) {
    let uuid = *b"\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00";
    let key = vmess::cmd_key(&uuid);
    let mut group = c.benchmark_group("vmess");

    group.bench_function("kdf-32", |b| {
        b.iter(|| vmess::kdf(black_box(&key), black_box(&[b"VMess AEAD KDF".as_slice()])))
    });
    group.bench_function("kdf16", |b| {
        b.iter(|| {
            vmess::kdf16(
                black_box(&key),
                black_box(&[b"AES Auth ID Encryption".as_slice()]),
            )
        })
    });
    group.bench_function("create_auth_id", |b| {
        b.iter(|| {
            vmess::create_auth_id(
                black_box(&key),
                black_box(1_765_000_000),
                black_box([1, 2, 3, 4]),
            )
        })
    });
    let auth_id = vmess::create_auth_id(&key, 1_765_000_000, [1, 2, 3, 4]);
    group.bench_function("open_auth_id", |b| {
        b.iter(|| vmess::open_auth_id(black_box(&key), black_box(&auth_id)))
    });

    // Full request-header seal (AuthID + AEAD length + header),
    // as sent by a VMess client on every connection.
    let body_key = [0x42u8; 16];
    let body_iv = [0x24u8; 16];
    let plain = vmess::build_plain_header(
        &body_iv,
        &body_key,
        0,
        0x01, // OPT_CHUNK_STREAM
        vmess::VmessSecurity::Aes128Gcm,
        1, // CMD_TCP
        443,
        &v2node::proxy::Address::Domain("example.com".into()),
        &[],
    );
    let nonce = [0x77u8; 8];
    group.bench_function("seal_request_header", |b| {
        b.iter(|| {
            vmess::seal_request_header(
                black_box(&key),
                black_box(&plain),
                black_box(&auth_id),
                black_box(&nonce),
            )
        })
    });
    group.finish();
}

fn bench_token_bucket(c: &mut Criterion) {
    let mut group = c.benchmark_group("limiter");
    // 100 Mbps bucket, full: the uncontended hot path.
    let bucket = TokenBucket::new(12_500_000, 12_500_000);
    group.bench_function("try_consume-16KiB", |b| {
        b.iter(|| bucket.try_consume(black_box(16 * 1024)))
    });
    // Empty bucket: `try_consume` fails and `wait_ms` computes the
    // sleep (no actual sleeping in the bench).
    let empty = TokenBucket::new(12_500_000, 12_500_000);
    while empty.try_consume(16 * 1024) {}
    group.bench_function("try_consume-empty-then-wait_ms", |b| {
        b.iter(|| {
            let ok = empty.try_consume(black_box(16 * 1024));
            let wait = empty.wait_ms(black_box(16 * 1024));
            (ok, wait)
        })
    });
    group.finish();
}

criterion_group!(benches, bench_vmess_kdf, bench_token_bucket);
criterion_main!(benches);
