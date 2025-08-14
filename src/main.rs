#![allow(unused_imports)]

use das_tester::{
    schemes::kzg_rust::KZG4844Rust,
    schemes::kzg_icicle::KZG4844ICICLE,
    schemes::fri_row_das::FRIRowScheme,
    schemes::fri_das::FRIScheme,
    das_executor::bench_testing,
    schemes::stir_das::STIRScheme,
    schemes::KZG7594ETH_FACTORY
};

fn main() {

    //bench_testing(|| Box::new(FRIScheme::new()));
    //bench_testing(|| Box::new(FRIRowScheme::new()));
    //bench_testing(|| Box::new(STIRScheme::new()));
    // bench_testing(|| Box::new(KZG4844Rust {}));
    // bench_testing(|| Box::new(KZG4844ICICLE {}));
    bench_testing(KZG7594ETH_FACTORY);
}