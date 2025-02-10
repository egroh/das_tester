use std::env::set_current_dir;
use kzg::{FFTSettings, KZGSettings, Poly};
use rand::Rng;
use std::fs::File;
use std::io::Read;
use std::time::Instant;

use crate::schemes::eip_4844_var::{bytes_to_blob, compute_challenge, load_trusted_setup_rust, load_trusted_setup_string, BYTES_PER_FIELD_ELEMENT, BYTES_PER_G1, TRUSTED_SETUP_PATH};
use crate::schemes::DASScheme;
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;

use crate::network::{Metrics, SizeMetrics, TimeMetrics};
use rayon::iter::IntoParallelRefIterator;
use rayon::iter::ParallelIterator;
use std::sync::{Arc, Mutex};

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
fn generate_blobs(blob_count: usize, elements_per_blob: usize, rng: &mut impl Rng) -> Vec<Vec<FsFr>> {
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
pub fn calculate_statistics(metrics: &[TimeMetrics]) -> (TimeMetrics, TimeMetrics) {
    let len = metrics.len() as f64;

    let mean = TimeMetrics {
        generation_time: metrics.iter().map(|m| m.generation_time).sum::<f64>() / len,
        verification_time: metrics.iter().map(|m| m.verification_time).sum::<f64>() / len,
        transmission_time: metrics.iter().map(|m| m.transmission_time).sum::<f64>() / len,
        total_time: metrics.iter().map(|m| m.total_time).sum::<f64>() / len,
    };

    let stddev = TimeMetrics {
        generation_time: (metrics.iter()
            .map(|m| (m.generation_time - mean.generation_time).powi(2))
            .sum::<f64>() / len)
            .sqrt(),
        verification_time: (metrics.iter()
            .map(|m| (m.verification_time - mean.verification_time).powi(2))
            .sum::<f64>() / len)
            .sqrt(),
        transmission_time: (metrics.iter()
            .map(|m| (m.transmission_time - mean.transmission_time).powi(2))
            .sum::<f64>() / len)
            .sqrt(),
        total_time: (metrics.iter()
            .map(|m| (m.total_time - mean.total_time).powi(2))
            .sum::<f64>() / len)
            .sqrt(),
    };

    (mean, stddev)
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
) -> (Metrics, bool) {
    let start_generation = Instant::now();
    let (commitments, proofs, sharded_data) = das_scheme.prove(&blobs, &compute_challenge, ts);
    let generation_time = start_generation.elapsed().as_secs_f64();

    let size_metrics = das_scheme.size_metrics(&commitments, &proofs, &sharded_data);

    let start_verification = Instant::now();
    let verified = das_scheme.verify(commitments, proofs, &sharded_data, &compute_challenge, ts);
    let verification_time = start_verification.elapsed().as_secs_f64();

    let total_time = generation_time + verification_time;

    (Metrics {
        time: TimeMetrics {
            generation_time,
            verification_time,
            transmission_time: 0.0, // In this case there is no transmission time.
            total_time,
        },
        size: size_metrics,
    }, verified)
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
    blob_sizes: &[usize],
    blob_counts: &[usize],
    prove_verify: F,
    auxiliary_data: &A,
) -> Vec<(usize, usize, TimeMetrics, TimeMetrics, SizeMetrics)>
where
    F: Fn(&dyn DASScheme<D>, &Vec<Vec<FsFr>>, &FsKZGSettings, &A) -> (Metrics, bool) + Send + Sync,
    A: Send + Sync,
{
    set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    let ts = load_trusted_setup_filename_rust(TRUSTED_SETUP_PATH).unwrap();
    let results = Arc::new(Mutex::new(Vec::new()));

    rayon::ThreadPoolBuilder::new()
        .num_threads(1) // Use single-threaded processing for deterministic results.
        .build()
        .unwrap()
        .install(|| {
            blob_counts.par_iter().for_each(|&blob_count| {
                let das_scheme = das_scheme_factory();
                let mut rng = rand::thread_rng();

                for &elements_per_blob in blob_sizes {
                    let mut runs_metrics = vec![];
                    let mut size_metrics = None;

                    for _ in 0..num_runs {
                        let blobs = generate_blobs(blob_count, elements_per_blob, &mut rng);

                        let (metrics, verified) = prove_verify(&*das_scheme, &blobs, &ts, &auxiliary_data);

                        println!(
                            "Blobs: {}, Elements/Blob: {}, Generation Time: {:.6}s, Verification Time: {:.6}s, Total Time: {:.6}s, Verified: {verified}, Total Proof Commit: {}B",
                            blob_count, elements_per_blob, metrics.time.generation_time, metrics.time.verification_time, metrics.time.total_time, metrics.size.total_size
                        );
                        size_metrics = Some(metrics.size);
                        runs_metrics.push(metrics.time);
                    }
                    let (mean_metrics, stddev_metrics) = calculate_statistics(&*runs_metrics);
                    results.lock().unwrap().push((blob_count, elements_per_blob, mean_metrics, stddev_metrics, size_metrics.unwrap()));
                }
            });
        });

    let mut sorted_results = Arc::try_unwrap(results).unwrap().into_inner().unwrap();
    sorted_results.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    println!("\nPGFPlots Data Format:");
    println!("blob_count elements_per_blob mean_time stddev_time generation_time transmission_time verification_time sharded_size");
    for (count, size, mean, stddev, size_metrics) in &sorted_results {
        println!("{} {} {:.6} {:.6} {:.6} {:.6} {:.6} {}", count, size, mean.total_time, stddev.total_time, mean.generation_time, mean.transmission_time, mean.verification_time, size_metrics.sharded_size);
    }

    sorted_results
}

// Optional helper to write data to a file for PGFPlots
pub fn write_pgfplots_data_file(
    data: &[(usize, usize, f64, f64)],
    filename: &str,
) -> std::io::Result<()> {
    use std::fs::File;
    use std::io::Write;
    use std::collections::HashMap;

    let mut file = File::create(filename)?;

    // Group data by blob count
    let mut grouped_data: HashMap<usize, Vec<_>> = HashMap::new();
    for &item in data {
        grouped_data.entry(item.0).or_insert_with(Vec::new).push(item);
    }

    // Get sorted blob counts
    let mut blob_counts: Vec<usize> = grouped_data.keys().cloned().collect();
    blob_counts.sort();

    // Write header
    writeln!(file, "blobcount elementsperblob meantime stddev")?;

    // Write grouped data with empty lines between groups
    for blob_count in blob_counts {
        let group = &grouped_data[&blob_count];

        for &(count, size, mean, stddev) in group {
            writeln!(file, "{} {} {:.6} {:.6}", count, size, mean, stddev)?;
        }

        // Add empty line after each group
        writeln!(file)?;
    }

    Ok(())
}

pub fn bench_testing<D: Send + Sync>(
    das_scheme_factory: fn() -> Box<dyn DASScheme<D>>,
)
{
    const MAX_COUNTS: &[usize] = &[8]; // Test different MAX_COUNT values
    const NUM_TRIES: usize = 1; // Number of tries for each MAX_COUNT, set to 1 for testing

    let elements_per_blob = [16];

    let metrics = generate_2d_benchmark_data(das_scheme_factory, NUM_TRIES, &elements_per_blob, MAX_COUNTS, perform_proving_and_verification, &());

    // Output results in LaTeX-compatible format
    println!("LATeX Plot Data:");
    println!("MAX_COUNT AVG_TIME");
    for (_, blob_count, avg, _, _) in metrics {
        println!("({}, {:.6})", blob_count, avg.total_time);
    }
}

pub fn generate_random_blob_bytes(
    rng: &mut impl Rng,
    field_elements_per_blob: usize,) -> Vec<u8> {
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

pub fn load_trusted_setup_filename_rust(filepath: &str) -> Result<FsKZGSettings, String> {
    let mut file = File::open(filepath).map_err(|_| "Unable to open file".to_string())?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|_| "Unable to read file".to_string())?;

    let (mut g1_bytes, g2_bytes) = load_trusted_setup_string(&contents)?;
    // Extend Trusted setup to 8192 bytes, breaks correct verification completely
    g1_bytes.extend_from_within(..);
    load_trusted_setup_rust(g1_bytes.as_slice(), g2_bytes.as_slice())
}