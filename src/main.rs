use das_tester::das_executor::bench_testing;
use das_tester::schemes::fri_das::FRIScheme;
use das_tester::schemes::fri_row_das::FRIRowScheme;
use das_tester::schemes::kzg_icicle::KZG4844ICICLE;
use das_tester::schemes::kzg_rust::KZG4844Rust;

fn main() {

    //main_flow();
    // panic!("Fun");

//    bench_testing(&fri);

    bench_testing(|| Box::new(FRIScheme::new()));

    //bench_testing(|| Box::new(KZG4844Rust {}));
    //bench_testing(|| Box::new(KZG4844ICICLE {}));
    // let mut criterion = Criterion::default().sample_size(10);

    // bench_eip_4844_(&mut criterion);

    // criterion.final_summary();
}