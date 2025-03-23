use das_tester::das_executor::bench_testing;
use das_tester::schemes::frida::FRIDAScheme;

fn main() {

    //main_flow();
    // panic!("Fun");

//    let fri = FRIDASScheme {};
//    bench_testing(&fri);

    // bench_testing(|| Box::new(FRIDASScheme::new()));

    bench_testing(|| Box::new(FRIDAScheme::new()));
    // let mut criterion = Criterion::default().sample_size(10);

    // bench_eip_4844_(&mut criterion);

    // criterion.final_summary();
}