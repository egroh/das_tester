use criterion::{criterion_group, criterion_main};

use das_tester::rust_kzg_eip4844::bench_eip_4844_;

criterion_group!(benches, bench_eip_4844_);
criterion_main!(benches);