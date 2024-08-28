use criterion::Criterion;
use das_tester::danktesting::main_flow;
use das_tester::rust_kzg_eip4844::bench_eip_4844_;

fn main() {

    // main_flow();
    // panic!("Fun");

    let mut criterion = Criterion::default().sample_size(10);

    // Call the benches function, assuming this is the function you're testing
    bench_eip_4844_(&mut criterion);

    // Call final_summary and ensure it doesn't panic
    criterion.final_summary();

    println!("fun")
}