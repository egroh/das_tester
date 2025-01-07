use criterion::Criterion;
use das_tester::schemes::dankertesting::CudaKZG4844;
use das_tester::das_executor::{bench_testing, generate_2d_benchmark_data, write_pgfplots_data_file};
use das_tester::schemes::rust_kzg_eip4844::RustKZG4844;

fn main() {

    //main_flow();
    // panic!("Fun");

    let das_scheme = RustKZG4844 {};
    bench_testing(&das_scheme);


    let das_scheme = CudaKZG4844 {};
    bench_testing(&das_scheme);

    // let mut criterion = Criterion::default().sample_size(10);

    // bench_eip_4844_(&mut criterion);

    // criterion.final_summary();
}