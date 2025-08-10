use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use chrono::Utc;
use crate::network::{SizeMetrics, TimeMetrics};

/// The expected CSV header format.
/// If no file with this header exists, a new numbered file will be created.
const CSV_HEADER: &str = "timestamp,algorithm,data_in_n,data_in_m,mean_total_time,\
stddev_total_time,mean_generation_time,stddev_generation_time,mean_transmission_time,\
stddev_transmission_time,mean_verification_time,stddev_verification_time,\
total_size,commit_size,proof_size,sharded_size,\
fraction_total_size,fraction_commit_size,fraction_proof_size,fraction_sharded_size";

/// Writes benchmark results to a **continuous log file** in CSV format.
///
/// - Scans existing files (`benchmark_0.csv`, `benchmark_1.csv`, ...) to find one with the correct header.
/// - If a valid file exists, **appends** to it.
/// - If no valid file exists, **creates a new file with an incremented number**.
/// - Each row is timestamped and includes the algorithm name.
///
/// # Arguments
///
/// * `base_filename` - The base file name (e.g., `"benchmark"` will generate `"benchmark_0.csv"`, `"benchmark_1.csv"`, etc.).
/// * `algorithm` - The name of the algorithm used (e.g., from `DASScheme::name()`).
/// * `sorted_results` - A vector containing benchmark results.
///
/// # Errors
///
/// Returns an error if file operations fail.
pub fn write_results_to_csv(
    base_filename: &str,
    algorithm: &str,
    sorted_results: &Vec<(usize, usize, TimeMetrics, TimeMetrics, SizeMetrics)>,
) -> Result<(), Box<dyn Error>> {
    let filename = find_existing_valid_filename(base_filename).unwrap_or_else(|| get_next_available_filename(base_filename));

    for (data_in_n, data_in_m, mean, stddev, size_metrics) in sorted_results {
        write_single_result_to_csv(&filename, algorithm, *data_in_n, *data_in_m, mean, stddev, size_metrics)?;
    }

    println!("Results successfully written to {}", filename);
    Ok(())
}

pub fn write_single_result_to_csv(
    filename: &str,
    algorithm: &str,
    data_in_n: usize,
    data_in_m: usize,
    mean: &TimeMetrics,
    stddev: &TimeMetrics,
    size_metrics: &SizeMetrics,
) -> Result<(), Box<dyn Error>> {
    let path = Path::new(&filename);
    let mut file;

    if path.exists() {
        // Open existing file in append mode
        file = OpenOptions::new().append(true).open(&filename)?;
    } else {
        // Create new file and write header
        file = File::create(&filename)?;
        writeln!(file, "{}", CSV_HEADER)?;
    }

    let timestamp = Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
    writeln!(
        file,
        "{},{},{},{},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{},{},{},{},{},{},{},{}",
        timestamp,
        algorithm,
        data_in_n,
        data_in_m,
        mean.total_time,
        stddev.total_time,
        mean.generation_time,
        stddev.generation_time,
        mean.transmission_time,
        stddev.transmission_time,
        mean.verification_time,
        stddev.verification_time,
        size_metrics.total_size,
        size_metrics.commit_size,
        size_metrics.proof_size,
        size_metrics.sharded_size,
        size_metrics.fraction_total_size,
        size_metrics.fraction_commit_size,
        size_metrics.fraction_proof_size,
        size_metrics.fraction_sharded_size,
    )?;

    Ok(())
}

/// Finds an existing file with the correct header to append data.
///
/// - Checks `benchmark_0.csv`, `benchmark_1.csv`, etc.
/// - Returns the first valid filename with the correct header.
///
/// # Arguments
///
/// * `base_filename` - The base name (e.g., `"benchmark"`).
///
/// # Returns
///
/// The first valid filename, or `None` if no valid file exists.
fn find_existing_valid_filename(base_filename: &str) -> Option<String> {
    let mut index = 0;
    loop {
        let filename = format!("{}_{}.csv", base_filename, index);
        let path = Path::new(&filename);

        if !path.exists() {
            return None; // Stop checking after the first missing file
        }

        if let Ok(existing_header) = get_existing_header(&filename) {
            if existing_header == CSV_HEADER {
                return Some(filename); // ✅ Found an existing file with correct header
            }
        }

        index += 1;
    }
}

/// Generates the next sequential filename when no valid file exists.
///
/// # Arguments
///
/// * `base_filename` - The base file name.
///
/// # Returns
///
/// The next available filename like `"benchmark_1.csv"`, `"benchmark_2.csv"`, etc.
fn get_next_available_filename(base_filename: &str) -> String {
    let mut index = 0;
    loop {
        let filename = format!("{}_{}.csv", base_filename, index);
        if !Path::new(&filename).exists() {
            return filename;
        }
        index += 1;
    }
}

/// Reads the first line of an existing CSV file to check its header.
///
/// # Arguments
///
/// * `filename` - The name of the existing CSV file.
///
/// # Returns
///
/// The first line of the file as a `String`, or an empty string if the file is empty.
///
/// # Errors
///
/// Returns an error if the file cannot be read.
fn get_existing_header(filename: &str) -> Result<String, Box<dyn Error>> {
    let file = File::open(filename)?;
    let mut reader = BufReader::new(file);
    let mut first_line = String::new();
    reader.read_line(&mut first_line)?;
    Ok(first_line.trim().to_string()) // Trim newline characters
}
