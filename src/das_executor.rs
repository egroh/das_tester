use kzg::{FFTSettings, KZGSettings, Poly};
use rand::prelude::ThreadRng;
use rand::Rng;
use std::env::set_current_dir;
use std::fs::File;
use std::io::Read;
use std::time::Instant;

use crate::schemes::eip_4844_var::{bytes_to_blob, compute_challenge, load_trusted_setup_rust, load_trusted_setup_string, BYTES_PER_FIELD_ELEMENT, TRUSTED_SETUP_PATH};
use crate::schemes::DASScheme;
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;

use crate::schemes::rust_kzg_eip4844::RustKZG4844;
use rayon::iter::IntoParallelRefIterator;
use rayon::iter::ParallelIterator;
use std::sync::{Arc, Mutex};

pub fn generate_2d_benchmark_data(
    das_scheme_factory: fn() -> Box<RustKZG4844>,
    num_runs: usize,
    blob_sizes: &[usize],
    blob_counts: &[usize]
) -> Vec<(usize, usize, f64, f64)> {
    let ts = load_trusted_setup_filename_rust(TRUSTED_SETUP_PATH).unwrap();

    // Thread-safe results collection
    let results = Arc::new(Mutex::new(Vec::new()));

    // Create thread pool
    // let num_threads = num_cpus::get();
    let num_threads = 1;
    let thread_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .build()
        .unwrap();

    // Parallel processing of configurations
    thread_pool.install(|| {
        blob_counts.par_iter().for_each(|&blob_count| {

            let thread_das_scheme = das_scheme_factory();

            for &elements_per_blob in blob_sizes {
                // Collect multiple run times for statistical analysis
                let mut run_times = Vec::with_capacity(num_runs);
                let mut local_rng = rand::thread_rng();

                for _ in 0..num_runs {
                    // Generate blobs and test proof and verification
                    let blobs: Vec<Vec<FsFr>> = (0..blob_count)
                        .map(|_| {
                            let blob_bytes = generate_random_blob_bytes(&mut local_rng, elements_per_blob);
                            bytes_to_blob(&blob_bytes).unwrap()
                        })
                        .collect();

                    // Measure time
                    let start = Instant::now();

                    let (commitments, proofs) = thread_das_scheme.prove(&blobs, &compute_challenge, &ts);
                    let verified = thread_das_scheme.verify(&blobs, commitments, proofs, &compute_challenge, &ts);

                    // Stop the timer
                    let duration = start.elapsed().as_secs_f64();
                    run_times.push(duration);

                    println!("Blobs: {}, Elements/Blob: {}, Duration: {:.6}s, Verified: {}",
                             blob_count, elements_per_blob, duration, verified);
                }

                // Calculate mean and standard deviation
                let mean = run_times.iter().sum::<f64>() / num_runs as f64;
                let variance = run_times.iter()
                    .map(|&x| (x - mean).powi(2))
                    .sum::<f64>() / (num_runs as f64);
                let stddev = variance.sqrt();

                // Thread-safe result insertion
                let mut results_guard = results.lock().unwrap();
                results_guard.push((blob_count, elements_per_blob, mean, stddev));
            }
        });
    });

    // Convert Arc<Mutex<Vec>> to Vec
    let final_results = Arc::try_unwrap(results)
        .unwrap()
        .into_inner()
        .unwrap();

    // Sort results for consistent output
    let mut sorted_results = final_results;
    sorted_results.sort_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1))
    });

    // Output for PGFPlots
    println!("\nPGFPlots Data Format:");
    println!("blob_count elements_per_blob mean_time stddev");
    for &(count, size, mean, stddev) in &sorted_results {
        println!("{} {} {:.6} {:.6}", count, size, mean, stddev);
    }

    sorted_results
}

// Optional helper to write data to a file for PGFPlots
pub fn write_pgfplots_data_file(
    data: &[(usize, usize, f64, f64)],
    filename: &str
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

pub fn bench_testing(
    das_scheme: &dyn DASScheme
) {
    set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    let ts = load_trusted_setup_filename_rust(TRUSTED_SETUP_PATH).unwrap();
    let mut rng = rand::thread_rng();
    const MAX_COUNTS: &[usize] = &[8]; // Test different MAX_COUNT values
    const NUM_TRIES: usize = 1; // Number of tries for each MAX_COUNT, set to 1 for testing

    let elements_per_blob = 4096;
//  let elements_per_blob = 2048;

    // Prepare to collect results
    let mut results = Vec::new();

    for &max_count in MAX_COUNTS {
        let mut total_time = 0.0;

        for _ in 0..NUM_TRIES {
            // Measure time
            let start = Instant::now();

            // Generate blobs and test proof and verification
            let blobs: Vec<Vec<FsFr>> = (0..max_count)
                .map(|_| {
                    let blob_bytes = generate_random_blob_bytes(&mut rng, elements_per_blob);
                    let mut blob = bytes_to_blob(&blob_bytes).unwrap();
                    blob
                })
                .collect();

            let (commitments, proofs) = das_scheme.prove(&blobs, &compute_challenge, &ts);
            let verified = das_scheme.verify(&blobs, commitments, proofs, &compute_challenge, &ts);

            // Stop the timer
            let duration = start.elapsed().as_secs_f64();
            total_time += duration;

            println!("Blobs: {}, Duration: {:.6}s verified: {}", blobs.len(), duration, verified);
        }

        // Average time for this MAX_COUNT
        let avg_time = total_time / NUM_TRIES as f64;
        results.push((max_count, avg_time));
    }

    // Output results in LaTeX-compatible format
    println!("LATeX Plot Data:");
    println!("MAX_COUNT AVG_TIME");
    for (max_count, avg_time) in results {
        println!("({}, {:.6})", max_count, avg_time);
    }
}

fn u64_to_u32(input: [u64; 6]) -> [u32; 12] {
    input
        .iter()
        .flat_map(|&val| [(val >> 32) as u32, (val & 0xFFFFFFFF) as u32])
        .collect::<Vec<u32>>()
        .try_into()
        .unwrap()
}

pub fn generate_random_blob_bytes(
    rng: &mut ThreadRng,
    field_elements_per_blob: usize
) -> Vec<u8> {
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

    let (g1_bytes, g2_bytes) = load_trusted_setup_string(&contents)?;
    load_trusted_setup_rust(g1_bytes.as_slice(), g2_bytes.as_slice())
}