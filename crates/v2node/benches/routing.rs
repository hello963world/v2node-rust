//! Dispatcher route matching: the per-connection routing
//! decision. Rules are the panel's route actions; first match wins.
//! Three shapes are measured: a miss that falls through to the
//! default outbound, a domain-block hit, and a 100-rule table
//! (worst case: the match is the last rule).

use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;
use v2node::dispatcher::{Dispatcher, Match, Route, Rule};

fn small_dispatcher() -> Dispatcher {
    Dispatcher {
        rules: vec![
            Rule {
                inbound_tag: "t1".into(),
                r#match: Match::Domain(vec!["blocked.example.com".into()]),
                route: Route::Block,
            },
            Rule {
                inbound_tag: "t1".into(),
                r#match: Match::Ip(vec!["10.0.0.1".into()]),
                route: Route::Block,
            },
            Rule {
                inbound_tag: "t1".into(),
                r#match: Match::Any,
                route: Route::Outbound("custom".into()),
            },
        ],
    }
}

fn big_dispatcher(n: usize) -> Dispatcher {
    let mut rules = Vec::with_capacity(n + 1);
    for i in 0..n {
        rules.push(Rule {
            inbound_tag: "t1".into(),
            r#match: Match::Domain(vec![format!("blocked{i}.example.com")]),
            route: Route::Block,
        });
    }
    rules.push(Rule {
        inbound_tag: "t1".into(),
        r#match: Match::Domain(vec!["target.example.com".into()]),
        route: Route::Outbound("custom".into()),
    });
    Dispatcher { rules }
}

fn bench_routing(c: &mut Criterion) {
    let small = small_dispatcher();
    let mut group = c.benchmark_group("dispatcher");

    group.bench_function("route-miss-to-catch-all", |b| {
        b.iter(|| {
            small.route(
                black_box("t1"),
                Some(black_box("other.example.com")),
                None,
                black_box(443),
                None,
            )
        })
    });
    group.bench_function("route-domain-block-hit", |b| {
        b.iter(|| {
            small.route(
                black_box("t1"),
                Some(black_box("blocked.example.com")),
                None,
                black_box(443),
                None,
            )
        })
    });
    group.bench_function("route-port-53-dns-out", |b| {
        b.iter(|| small.route(black_box("t1"), None, None, black_box(53), None))
    });

    let big = big_dispatcher(100);
    group.bench_function("route-100-rules-last-match", |b| {
        b.iter(|| {
            big.route(
                black_box("t1"),
                Some(black_box("target.example.com")),
                None,
                black_box(443),
                None,
            )
        })
    });
    group.finish();
}

criterion_group!(benches, bench_routing);
criterion_main!(benches);
