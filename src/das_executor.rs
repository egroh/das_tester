use rand::Rng;
use stir::ark_std::rand::RngCore;
use std::env::set_current_dir;
use std::fs::File;
use std::io::Read;
use std::time::Instant;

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
pub fn calculate_statistics(metrics: &[TimeMetrics]) -> (TimeMetrics, TimeMetrics) {
    let len = metrics.len() as f64;

    let mean = TimeMetrics {
        generation_time: metrics.iter().map(|m| m.generation_time).sum::<f64>() / len,
        verification_time: metrics.iter().map(|m| m.verification_time).sum::<f64>() / len,
        transmission_time: metrics.iter().map(|m| m.transmission_time).sum::<f64>() / len,
        total_time: metrics.iter().map(|m| m.total_time).sum::<f64>() / len,
    };

    let stddev = TimeMetrics {
        generation_time: (metrics
            .iter()
            .map(|m| (m.generation_time - mean.generation_time).powi(2))
            .sum::<f64>()
            / len)
            .sqrt(),
        verification_time: (metrics
            .iter()
            .map(|m| (m.verification_time - mean.verification_time).powi(2))
            .sum::<f64>()
            / len)
            .sqrt(),
        transmission_time: (metrics
            .iter()
            .map(|m| (m.transmission_time - mean.transmission_time).powi(2))
            .sum::<f64>()
            / len)
            .sqrt(),
        total_time: (metrics
            .iter()
            .map(|m| (m.total_time - mean.total_time).powi(2))
            .sum::<f64>()
            / len)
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
    data_fraction: &DataFraction,
) -> (Metrics, bool) {
    let start_generation = Instant::now();
    let (
        commitments,
        proofs,
        sharded_data,
        fraction_commitments,
        fraction_proofs,
        fraction_sharded_data,
    ) = das_scheme.prove(&blobs, &compute_challenge, &ts, data_fraction);
    let generation_time = start_generation.elapsed().as_secs_f64();

    let size_metrics = das_scheme.size_metrics(
        &commitments,
        &proofs,
        &sharded_data,
        &fraction_commitments,
        &fraction_proofs,
        &fraction_sharded_data,
    );

    let start_verification = Instant::now();
    let verified = das_scheme.verify(
        fraction_commitments,
        fraction_proofs,
        &fraction_sharded_data,
        &compute_challenge,
        ts,
    );
    let verification_time = start_verification.elapsed().as_secs_f64();

    let total_time = generation_time + verification_time;

    (
        Metrics {
            time: TimeMetrics {
                generation_time,
                verification_time,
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
    block_n_list: &[usize],
    block_m_list: &[usize],
    data_fraction: &[DataFraction],
    prove_verify: F,
    auxiliary_data: &A,
) -> Vec<(usize, usize, TimeMetrics, TimeMetrics, SizeMetrics)>
where
    F: Fn(&dyn DASScheme<D>, &Vec<Vec<FsFr>>, &FsKZGSettings, &A, &DataFraction) -> (Metrics, bool)
        + Send
        + Sync,
    A: Send + Sync,
{
    set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    let results = Arc::new(Mutex::new(Vec::new()));

    rayon::ThreadPoolBuilder::new()
        .num_threads(1) // Could multithread here for faster execution
        .build()
        .unwrap()
        .install(|| {
            block_n_list.par_iter().for_each(|&block_n| {
                let das_scheme = das_scheme_factory();
                let mut rng = rand::rng();

                for &block_m in block_m_list {
                    // For expansion factor 2
                    let ts = generate_kzg_settings(block_m * 2, None);

                    for data_fraction in data_fraction {
                        let mut runs_metrics = vec![];
                        let mut size_metrics = None;
                        for _ in 0..num_runs {
                            let blobs = generate_blobs(block_n, block_m, &mut rng);

                            let (metrics, verified) = prove_verify(&*das_scheme, &blobs, &ts, &auxiliary_data, data_fraction);

                            println!(
                                "nRows: {}, mCols: {}, Generation Time: {:.6}s, Verification Time: {:.6}s, Total Time: {:.6}s, Verified: {verified}, Total Proof Commit: {}B",
                                block_n, block_m, metrics.time.generation_time, metrics.time.verification_time, metrics.time.total_time, metrics.size.total_size
                            );
                            size_metrics = Some(metrics.size);
                            runs_metrics.push(metrics.time);
                        }
                        let (mean_metrics, stddev_metrics) = calculate_statistics(&*runs_metrics);
                    results.lock().unwrap().push((block_n, block_m, mean_metrics.clone(), stddev_metrics.clone(), size_metrics.clone().unwrap()));

                    let algorithm_name = das_scheme.name();
                    write_single_result_to_csv(
                        "benchmark_0.csv",
                        algorithm_name,
                        block_n,
                        block_m,
                        &mean_metrics,
                        &stddev_metrics,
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
    let block_m_list = [1024];
    let block_n_list = [4];
    let data_fraction = [
        DataFraction::Fractional(0.1)];

    let _ = generate_2d_benchmark_data(
        das_scheme_factory,
        repetition_number,
        &block_n_list,
        &block_m_list,
        &data_fraction,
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
pub fn generate_kzg_settings(
    n: usize,
    tau: Option<FsFr>,
) -> FsKZGSettings {

    // ---------- sanity checks ------------------------------------------------
    if !n.is_power_of_two() {
        panic!("`n` must be a power of two");
    }

    // ---------- choose τ ------------------------------------------------------
    let tau = tau.unwrap_or_else(|| {
        let mut rng = test_rng();
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        bytes[0] &= 0x7F;             // force into the lower half (< 2^255)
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
