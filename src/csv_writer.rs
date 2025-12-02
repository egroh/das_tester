use std::collections::HashMap;
use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use chrono::Utc;
use csv::Writer;
use crate::network::{SizeMetrics, TimeMetrics};

/// The expected CSV header format.
/// If no file with this header exists, a new numbered file will be created.
const CSV_HEADER: &str = "timestamp,algorithm,data_in_n,data_in_m,total_time,\
generation_time_avg,generation_time_stdev,transmission_time,\
verification_time_avg,verification_time_stdev,\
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
/// Writes a single benchmark result to a CSV file.
///
/// This function manages a continuous log file (`benchmark_0.csv`, `benchmark_1.csv`, etc.).
/// It finds the latest valid file and appends the new result. If no valid file is found,
/// it creates a new one with a header.
///
/// # Arguments
///
/// * `base_filename` - The base name for the log file (e.g., "benchmark").
/// * `algorithm` - The name of the algorithm being benchmarked.
/// * `data_in_n` - The first dimension of the input data size (e.g., number of blobs).
/// * `data_in_m` - The second dimension of the input data size (e.g., elements per blob).
/// * `time_metrics` - A struct containing the timing results.
/// * `size_metrics` - A struct containing the size results.
///
/// # Errors
///
/// Returns an error if file I/O fails.
pub fn write_single_result_to_csv(
    base_filename: &str,
    algorithm: &str,
    data_in_n: usize,
    data_in_m: usize,
    time_metrics: &TimeMetrics,
    size_metrics: &SizeMetrics,
) -> Result<(), Box<dyn Error>> {
    let filename = find_existing_valid_filename(base_filename).unwrap_or_else(|| get_next_available_filename(base_filename));
    let path = Path::new(&filename);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file;

    if path.exists() {
        file = OpenOptions::new().append(true).open(&filename)?;
    } else {
        file = File::create(&filename)?;
        writeln!(file, "{}", CSV_HEADER)?;
    }

    let timestamp = Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
    writeln!(
        file,
        "{},{},{},{},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{},{},{},{},{},{},{},{}",
        timestamp,
        algorithm,
        data_in_n,
        data_in_m,
        time_metrics.total_time,
        time_metrics.generation_time_avg,
        time_metrics.generation_time_stdev,
        time_metrics.transmission_time,
        time_metrics.verification_time_avg,
        time_metrics.verification_time_stdev,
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
    n_val: usize,
    m_val: usize,
    generation_time: f64,
    prover_metrics: &HashMap<String, f64>,
    label: &str,
    raw_times: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut metric_headers: Vec<&String> = prover_metrics.keys().collect();
    metric_headers.sort();

    let mut headers = vec!["n".to_string(), "m".to_string(), "label".to_string(), "Generation Time".to_string()];
    if raw_times.is_some() {
        headers.push("raw_times".to_string());
    }
    headers.extend(metric_headers.into_iter().cloned());

    let path = Path::new(filename);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_exists = path.exists();

    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .append(true)
        .open(filename)?;

    let mut wtr = Writer::from_writer(file);

    if !file_exists {
        wtr.write_record(&headers)?;
    }

    let mut record = Vec::new();
    for header in &headers {
        let value = match header.as_str() {
            "n" => n_val.to_string(),
            "m" => m_val.to_string(),
            "label" => label.to_string(),
            "Generation Time" => generation_time.to_string(),
            "raw_times" => raw_times.unwrap_or("").to_string(),
            _ => prover_metrics.get(header).map(|v| v.to_string()).unwrap_or_default(),
        };
        record.push(value);
    }
    wtr.write_record(&record)?;
    
    wtr.flush()?;

    Ok(())
}
pub fn write_raw_times_to_csv(
    base_filename: &str,
    n: usize,
    m: usize,
    label: &str,
    times: &[f64],
) -> Result<(), Box<dyn Error>> {
    let filename = format!("{}_raw_times.csv", base_filename);
    let path = Path::new(&filename);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file;

    if path.exists() {
        file = OpenOptions::new().append(true).open(&filename)?;
    } else {
        file = File::create(&filename)?;
        writeln!(file, "n,m,label,time")?;
    }

    for &time in times {
        writeln!(file, "{},{},{},{:.6}", n, m, label, time)?;
    }

    Ok(())
}
