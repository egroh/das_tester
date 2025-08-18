use csv::Writer;
use rand::{Rng, SeedableRng};
use std::collections::HashMap;
use std::env::set_current_dir;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;
use std::time::Instant;
use stir::ark_std::rand::RngCore;

use crate::schemes::eip_4844_var::{
    bytes_to_blob, compute_challenge, load_trusted_setup_rust, load_trusted_setup_string,
    BYTES_PER_FIELD_ELEMENT,
};
use crate::schemes::DASScheme;
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;

use crate::csv_writer::{write_results_to_csv, write_single_result_to_csv};
use crate::network::{Metrics, SizeMetrics, TimeMetrics};
use kzg::{FFTSettings, Fr, G1Mul, G2Mul, KZGSettings};
use rayon::iter::IntoParallelRefIterator;
use rayon::iter::ParallelIterator;
use rust_kzg_blst::consts::{G1_GENERATOR, G2_GENERATOR};
use rust_kzg_blst::types::fft_settings::FsFFTSettings;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::g2::FsG2;
use std::sync::{Arc, Mutex};
use stir::ark_std::test_rng;

#[derive(Debug, Clone, Copy)]
pub enum DataFraction {
    Fixed(usize),
    Fractional(f64),
}

impl DataFraction {
    /// Returns the calculated data amount based on the total input size.
    ///
    /// # Arguments
    ///
    /// * `total` - The total input size used for the calculation.
    ///
    /// # Returns
    ///
    /// The resulting amount as `usize`, either the fixed value or a calculated fractional value.
    pub fn calculate(&self, total: usize) -> usize {
        match self {
            DataFraction::Fixed(amount) => *amount,
            DataFraction::Fractional(fraction) => {
                let result = (*fraction * total as f64).ceil();
                result as usize
            }
        }
    }
}
/// A utility function to generate blobs for testing.
///
/// # Arguments
///
/// * `blob_count` - The number of blobs to generate.
/// * `elements_per_blob` - The number of elements per blob.
/// * `rng` - The random number generator.
///
/// # Returns
///
/// A vector of blobs where each blob is a vector of `FsFr`.
pub(crate) fn generate_blobs(
    blob_count: usize,
    elements_per_blob: usize,
    rng: &mut impl Rng,
) -> Vec<Vec<FsFr>> {
    (0..blob_count)
        .map(|_| {
            let blob_bytes = generate_random_blob_bytes(rng, elements_per_blob);
            bytes_to_blob(&blob_bytes).unwrap()
        })
        .collect()
}

/// A utility function to calculate the mean and standard deviation for each field in a vector of metrics.
///
/// # Arguments
///
/// * `metrics` - A vector of `Metrics` structures containing performance measurements.
///
/// # Returns
///
/// Two `Metrics` structures:
/// - One containing the mean values for each field.
/// - Another containing the standard deviation values for each field.
fn calculate_stats(times: &[f64]) -> (f64, f64) {
    let mean = times.iter().sum::<f64>() / times.len() as f64;
    let std_dev =
        (times.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / times.len() as f64).sqrt();
    (mean, std_dev)
}

/// Writes a header and a single record of prover metrics to a CSV file dynamically.
///
/// This function discovers metric names from the HashMap keys at runtime. It creates
/// the file and writes the header if it doesn't exist, then appends the new data row.
/// Note: For consistent columns, it's best to delete the CSV file before a new
/// benchmark suite is run.
///
/// # Arguments
///
/// * `filename` - The path to the output CSV file.
/// * `m_val` - The 'm' value for the current benchmark run.
/// * `generation_time` - The total generation time for the run.
/// * `prover_metrics` - A HashMap containing the detailed prover breakdown metrics.
///
/// # Returns
///
/// A Result indicating success or an I/O or CSV writing error.
pub fn write_prover_metrics_to_csv(
    filename: &str,
    m_val: usize,
    generation_time: f64,
    prover_metrics: &HashMap<String, f64>,
) -> Result<(), Box<dyn std::error::Error>> {
    // --- DYNAMIC HEADER GENERATION ---
    // 1. Get all metric names (keys) from the HashMap.
    let mut metric_headers: Vec<&String> = prover_metrics.keys().collect();
    // 2. Sort them alphabetically for a consistent column order.
    metric_headers.sort();

    // 3. Create the full, ordered list of headers.
    let mut headers = vec!["m".to_string(), "Generation Time".to_string()];
    headers.extend(metric_headers.into_iter().cloned());
    // --- END DYNAMIC HEADER GENERATION ---

    let file_exists = Path::new(filename).exists();

    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .append(true)
        .open(filename)?;

    let mut wtr = Writer::from_writer(file);

    // If the file is new, write the dynamically generated header row.
    if !file_exists {
        wtr.write_record(&headers)?;
    }

    // Create the data record by iterating through the dynamic headers.
    let record: Vec<String> = headers
        .iter()
        .map(|header| -> String {
            match header.as_str() {
                "m" => m_val.to_string(),
                "Generation Time" => generation_time.to_string(),
                // For all other headers, look up the value in the prover_metrics map.
                _ => prover_metrics
                    .get(header)
                    .unwrap_or(&0.0) // Default to 0.0 if a key is somehow missing
                    .to_string(),
            }
        })
        .collect();

    wtr.write_record(&record)?;
    wtr.flush()?;

    Ok(())
}

pub fn print_percentiles(times: &[f64], label: &str, n: usize, m: usize) {
    let mut sorted_times = times.to_vec();
    sorted_times.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let p50 = sorted_times[(sorted_times.len() as f64 * 0.50) as usize];
    let p90 = sorted_times[(sorted_times.len() as f64 * 0.90) as usize];
    let p95 = sorted_times[(sorted_times.len() as f64 * 0.95) as usize];
    let p99 = sorted_times[(sorted_times.len() as f64 * 0.99) as usize];

    println!("[n={}, m={}] {} Percentiles:", n, m, label);
    println!("  50th (median): {:.6}s", p50);
    println!("  90th:          {:.6}s", p90);
    println!("  95th:          {:.6}s", p95);
    println!("  99th:          {:.6}s", p99);
    println!("  Raw values: {:?}", sorted_times);
}

fn average_time_metrics(metrics: &[TimeMetrics]) -> TimeMetrics {
    let len = metrics.len() as f64;
    TimeMetrics {
        generation_time: metrics.iter().map(|m| m.generation_time).sum::<f64>() / len,
        generation_time_avg: metrics.iter().map(|m| m.generation_time_avg).sum::<f64>() / len,
        generation_time_stdev: metrics.iter().map(|m| m.generation_time_stdev).sum::<f64>() / len,
        verification_time: metrics.iter().map(|m| m.verification_time).sum::<f64>() / len,
        verification_time_avg: metrics.iter().map(|m| m.verification_time_avg).sum::<f64>() / len,
        verification_time_stdev: metrics
            .iter()
            .map(|m| m.verification_time_stdev)
            .sum::<f64>()
            / len,
        transmission_time: metrics.iter().map(|m| m.transmission_time).sum::<f64>() / len,
        total_time: metrics.iter().map(|m| m.total_time).sum::<f64>() / len,
    }
}

/// A functional for performing the proving and verification process.
///
/// # Arguments
///
/// * `das_scheme` - The DAS scheme instance.
/// * `blobs` - The blobs containing the data.
/// * `ts` - The trusted setup for KZG.
///
/// # Returns
///
/// A `Metrics` object containing performance measurements.
fn perform_proving_and_verification<D>(
    das_scheme: &dyn DASScheme<D>,
    blobs: &Vec<Vec<FsFr>>,
    ts: &FsKZGSettings,
    _: &(),
    data_fraction: &DataFraction,
    internal_reps: usize,
) -> (Metrics, bool) {
    let mut generation_times = Vec::with_capacity(internal_reps);
    let mut verification_times = Vec::with_capacity(internal_reps);
    let mut additional_metrics_vec: Vec<HashMap<String, f64>> = Vec::new();

    let (
        commitments,
        proofs,
        sharded_data,
        fraction_commitments,
        fraction_proofs,
        fraction_sharded_data,
        initial_metrics,
    ) = das_scheme.prove(&blobs, &compute_challenge, &ts, data_fraction);

    additional_metrics_vec.push(initial_metrics);

    for _ in 0..internal_reps {
        let start_generation = Instant::now();
        let (_, _, _, _, _, _, current_metrics) =
            das_scheme.prove(&blobs, &compute_challenge, &ts, data_fraction);
        generation_times.push(start_generation.elapsed().as_secs_f64());
        additional_metrics_vec.push(current_metrics);
    }

    let (generation_time_avg, generation_time_stdev) = calculate_stats(&generation_times);
    print_percentiles(&generation_times, "Generation", blobs.len(), blobs[0].len());

    // Print additional metrics
    // This block replaces the old println! loop for additional metrics.
    if !additional_metrics_vec.is_empty() {
        let mut averaged_metrics: HashMap<String, f64> = HashMap::new();
        let num_runs = additional_metrics_vec.len() as f64;

        // Average the metrics from all internal repetitions
        for metrics_map in additional_metrics_vec.iter() {
            for (key, value) in metrics_map.iter() {
                *averaged_metrics.entry(key.clone()).or_insert(0.0) += value;
            }
        }
        for value in averaged_metrics.values_mut() {
            *value /= num_runs;
        }

        // Write the averaged metrics to the CSV file.
        println!("Writing prover metrics to CSV...");
        if let Err(e) = write_prover_metrics_to_csv(
            "../tex/tumthesis/figuregenerator2/prover_metrics.csv",
            blobs[0].len(), // This is the 'm' value
            generation_time_avg,
            &averaged_metrics,
        ) {
            eprintln!("Failed to write to CSV: {}", e);
        }
    }

    let size_metrics = das_scheme.size_metrics(
        &commitments,
        &proofs,
        &sharded_data,
        &fraction_commitments,
        &fraction_proofs,
        &fraction_sharded_data,
    );

    let mut verified = false;
    for _ in 0..internal_reps {
        let start_verification = Instant::now();
        verified = das_scheme.verify(
            fraction_commitments.clone(),
            fraction_proofs.clone(),
            &fraction_sharded_data,
            &compute_challenge,
            ts,
        );
        verification_times.push(start_verification.elapsed().as_secs_f64());
    }

    let (verification_time_avg, verification_time_stdev) = calculate_stats(&verification_times);
    print_percentiles(
        &verification_times,
        "Verification",
        blobs.len(),
        blobs[0].len(),
    );

    let total_time = generation_time_avg + verification_time_avg;

    (
        Metrics {
            time: TimeMetrics {
                generation_time: generation_time_avg,
                generation_time_avg,
                generation_time_stdev,
                verification_time: verification_time_avg,
                verification_time_avg,
                verification_time_stdev,
                transmission_time: 0.0, // In this case there is no transmission time.
                total_time,
            },
            size: size_metrics,
        },
        verified,
    )
}

/// Generates benchmark data by simulating proof generation and verification for 2D configurations.
///
/// # Arguments
///
/// * `das_scheme_factory` - A factory function to create the DAS scheme.
/// * `num_runs` - The number of runs per configuration for statistical analysis.
/// * `blob_sizes` - A slice of blob sizes (number of elements per blob).
/// * `blob_counts` - A slice of blob counts (number of blobs).
///
/// # Returns
///
/// A sorted vector of tuples containing blob count, elements per blob, mean time, and standard deviation.
pub fn generate_2d_benchmark_data<F, D, A>(
    das_scheme_factory: fn() -> Box<dyn DASScheme<D>>,
    num_runs: usize,
    internal_reps: usize,
    block_n_list: &[usize],
    block_m_list: &[usize],
    data_fraction: &[DataFraction],
    prove_verify: F,
    auxiliary_data: &A,
) -> Vec<(usize, usize, TimeMetrics, SizeMetrics)>
where
    F: Fn(
            &dyn DASScheme<D>,
            &Vec<Vec<FsFr>>,
            &FsKZGSettings,
            &A,
            &DataFraction,
            usize,
        ) -> (Metrics, bool)
        + Send
        + Sync,
    A: Send + Sync,
{
    assert_eq!(num_runs, 1, "num_runs should be 1 for this benchmark");
    set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();

    let prover_metrics_filepath = "../tex/tumthesis/figuregenerator2/prover_metrics.csv";
    if Path::new(prover_metrics_filepath).exists() {
        std::fs::remove_file(prover_metrics_filepath).expect("Failed to delete prover_metrics.csv");
    }

    let results = Arc::new(Mutex::new(Vec::new()));

    rayon::ThreadPoolBuilder::new()
        .num_threads(1) // Could multithread here for faster execution
        .build()
        .unwrap()
        .install(|| {
            block_n_list.par_iter().for_each(|&block_n| {
                let das_scheme = das_scheme_factory();
                let mut rng = rand::rngs::StdRng::seed_from_u64(42);

                for &block_m in block_m_list {
                    // For expansion factor 2
                    let ts = generate_kzg_settings(block_m * 2, Some(FsFr::from_u64(42)));

                    for data_fraction in data_fraction {
                        let mut runs_metrics = vec![];
                        let mut size_metrics = None;
                        for _ in 0..num_runs {
                            let blobs = generate_blobs(block_n, block_m, &mut rng);

                            let (metrics, verified) = prove_verify(&*das_scheme, &blobs, &ts, &auxiliary_data, data_fraction, internal_reps);

                            println!(
                                "nRows: {}, mCols: {}, Generation Time: {:.6}s, Verification Time: {:.6}s, Total Time: {:.6}s, Verified: {}, Total Proof Commit: {}B",
                                block_n, block_m, metrics.time.generation_time, metrics.time.verification_time, metrics.time.total_time, verified, metrics.size.total_size
                            );
                            size_metrics = Some(metrics.size);
                            runs_metrics.push(metrics.time);
                        }
                        // The metrics are already calculated in the prove_verify function
                        let time_metrics = runs_metrics.get(0).unwrap().clone();
                        results.lock().unwrap().push((block_n, block_m, time_metrics.clone(), size_metrics.clone().unwrap()));

                        let algorithm_name = das_scheme.name();
                        write_single_result_to_csv(
                            "benchmark_0.csv",
                            algorithm_name,
                            block_n,
                            block_m,
                            &time_metrics,
                            &size_metrics.unwrap(),
                        ).expect("Failed to write single result to CSV");
                    }
                }
            });
        });

    let mut sorted_results = Arc::try_unwrap(results).unwrap().into_inner().unwrap();
    sorted_results.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    sorted_results
}

pub fn bench_testing<D: Send + Sync>(das_scheme_factory: fn() -> Box<dyn DASScheme<D>>) {
    let repetition_number: usize = 1;
    let internal_reps: usize = 30;
    let data_in_n: &[usize] = &[1];
    let data_in_m: &[usize] = &[512, 1024, 2048, 4096, 8192];
    // , 16384, 32768
    let data_fractions = [DataFraction::Fixed(768)];

    let _ = generate_2d_benchmark_data(
        das_scheme_factory,
        repetition_number,
        internal_reps,
        &data_in_n,
        &data_in_m,
        &data_fractions,
        perform_proving_and_verification,
        &(),
    );
}

pub fn generate_random_blob_bytes(rng: &mut impl Rng, field_elements_per_blob: usize) -> Vec<u8> {
    let bytes_per_blob = field_elements_per_blob * BYTES_PER_FIELD_ELEMENT;
    let mut arr = vec![0u8; bytes_per_blob];
    rng.fill(&mut arr[..]);

    // Ensure that the blob is canonical by ensuring that
    // each field element contained in the blob is < BLS_MODULUS
    for i in 0..field_elements_per_blob {
        arr[i * BYTES_PER_FIELD_ELEMENT] = 0;
    }

    arr
}

/// Build a fresh (insecure!) single-party “powers-of-τ” setup
/// and wrap it into `FsKZGSettings`.
///
/// * `n` – number of G1 (and blob) points you want, **must be 2^k**.
/// * `tau` – optional secret; if you pass `None` a new random one is sampled.
///
/// Returns: a ready-to-use `FsKZGSettings` whose
///          `secret_g1.len() == n` and `secret_g2.len() == 65`.
///
pub fn generate_kzg_settings(n: usize, tau: Option<FsFr>) -> FsKZGSettings {
    // ---------- sanity checks ------------------------------------------------
    if !n.is_power_of_two() {
        panic!("`n` must be a power of two");
    }

    // ---------- choose τ ------------------------------------------------------
    let tau = tau.unwrap_or_else(|| {
        let mut rng = test_rng();
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        bytes[0] &= 0x7F; // force into the lower half (< 2^255)
        FsFr::from_bytes(&bytes).expect("bytes -> field")
    });

    // pre-compute successive powers of τ
    let mut tau_i = FsFr::one();
    let mut tau_powers = Vec::with_capacity(n.max(65));
    for _ in 0..n.max(65) {
        tau_powers.push(tau_i);
        tau_i = tau_i.mul(&tau);
    }

    // ---------- monomial SRS --------------------------------------------------
    // [τ⁰]G, [τ¹]G, …, [τⁿ⁻¹]G   on G1
    let secret_g1: Vec<FsG1> = tau_powers[..n]
        .iter()
        .map(|pow| G1_GENERATOR.mul(pow))
        .collect();

    // [τ⁰]H … [τ⁶⁴]H  on G2   (65 is what EIP-4844 requires)
    let secret_g2: Vec<FsG2> = tau_powers[..65]
        .iter()
        .map(|pow| G2_GENERATOR.mul(pow))
        .collect();

    // ---------- FFT settings --------------------------------------------------
    // max_scale = log₂(n)
    let max_scale = n.trailing_zeros() as usize;
    let fs = FsFFTSettings::new(max_scale).unwrap();

    // ---------- wrap it -------------------------------------------------------
    FsKZGSettings::new(&secret_g1, &secret_g2, n, &fs).unwrap()
}

pub fn load_trusted_setup_filename_rust_static(filepath: &str) -> Result<FsKZGSettings, String> {
    let mut file = File::open(filepath).map_err(|_| "Unable to open file".to_string())?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|_| "Unable to read file".to_string())?;

    let (g1_bytes, g2_bytes) = load_trusted_setup_string(&contents)?;
    // Can extend Trusted setup to 8192 bytes, breaks correct verification completely
    // g1_bytes.extend_from_within(..);
    load_trusted_setup_rust(g1_bytes.as_slice(), g2_bytes.as_slice())
}
