use das_tester::das_executor::bench_testing;
use das_tester::schemes::cuda_kzg4844_fast_danksharding::CudaKZG4844;
use das_tester::schemes::das_fri::FRIDASScheme;
use das_tester::schemes::rust_kzg_eip4844::RustKZG4844;

fn main() {

    //main_flow();
    // panic!("Fun");

//    let fri = FRIDASScheme {};
//    bench_testing(&fri);

    bench_testing(|| Box::new(FRIDASScheme::new()));

    // let das_scheme = CudaKZG4844 {};
    // bench_testing(&das_scheme);

    // let mut criterion = Criterion::default().sample_size(10);

    // bench_eip_4844_(&mut criterion);

    // criterion.final_summary();
}