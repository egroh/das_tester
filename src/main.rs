use criterion::Criterion;
use das_tester::dankertesting::CudaKZG4844;
use das_tester::danktesting::main_flow;
use das_tester::das_executor::bench_testing;
use das_tester::rust_kzg_eip4844::RustKZG4844;

fn main() {

    //main_flow();
    // panic!("Fun");

    // let das_scheme = RustKZG4844 {};
    let das_scheme = CudaKZG4844 {};

    bench_testing(&das_scheme);

    let mut criterion = Criterion::default().sample_size(10);

    //bench_eip_4844_(&mut criterion);

    criterion.final_summary();

    println!("fun")
}