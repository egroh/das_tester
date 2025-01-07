use das_tester::das_executor::{generate_2d_benchmark_data, write_pgfplots_data_file};
use das_tester::schemes::rust_kzg_eip4844::RustKZG4844;

fn main() {
    const BLOB_COUNTS: &[usize] = &[2, 4, 8, 16, 32, 64, 128, 256, 512];
    const BLOB_SIZES: &[usize] = &[256, 512, 1024, 2048, 4096];
    const NUM_RUNS: usize = 1;

    let benchmark_data = generate_2d_benchmark_data(
        || Box::new(RustKZG4844{}),
        NUM_RUNS,
        BLOB_SIZES,
        BLOB_COUNTS
    );

    // Optional: Generate LaTeX PGFPlots data file
    write_pgfplots_data_file(&benchmark_data, "graph2drustkzg.txt");
}