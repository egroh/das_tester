use das_tester::das_executor::bench_testing;
use das_tester::schemes::fri_das::FRIScheme;
use das_tester::schemes::fri_row_das::FRIRowScheme;
use das_tester::schemes::kzg_icicle::KZG4844ICICLE;
use das_tester::schemes::kzg_rust::KZG4844Rust;
use das_tester::schemes::stir_das::STIRScheme;

fn main() {

    //bench_testing(|| Box::new(FRIScheme::new()));
    //bench_testing(|| Box::new(FRIRowScheme::new()));
    //bench_testing(|| Box::new(STIRScheme::new()));
    bench_testing(|| Box::new(KZG4844Rust {}));
    //bench_testing(|| Box::new(KZG4844ICICLE {}));
}