use std::collections::HashMap;
use bincode::{config, Decode, Encode};
use clap::Parser;
use das_tester::das_executor::{generate_2d_benchmark_data, write_prover_metrics_to_csv, DataFraction};
use das_tester::network::ControlMessage::ShutdownVerifier;
use das_tester::network::NetworkMessage::ControlMessage;
use das_tester::network::{
    receive_message, send_message, Metrics, NetworkMessage, ProofPackage, TimeMetrics,
};
use das_tester::schemes::eip_4844_var::compute_challenge;
use das_tester::schemes::{
    DASScheme, FRIROWSCHEME_FACTORY, FRISCHEME_FACTORY, KZG4844RUST_FACTORY,
    KZG7594ETH_FACTORY, STIRSCHEME_FACTORY,
};
#[cfg(feature = "cuda")]
use das_tester::schemes::KZG4844ICICLE_FACTORY;
use kzg::G1;
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use rust_eth_kzg::constants::FIELD_ELEMENTS_PER_BLOB;
use tokio::net::TcpStream;
use tokio::runtime::Runtime;

fn calculate_stats(times: &[f64]) -> (f64, f64) {
    let mean = times.iter().sum::<f64>() / times.len() as f64;
    let std_dev =
        (times.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / times.len() as f64).sqrt();
    (mean, std_dev)
}

#[derive(Parser)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    address: String,

    #[arg(short, long, default_value = "FRIScheme")]
    scheme: String,
}

fn network_prove_verify<D: Encode + Decode<()>>(
    das_scheme: &dyn DASScheme<D>,
    blobs: &Vec<Vec<FsFr>>,
    ts: &FsKZGSettings,
    stream: &Arc<Mutex<TcpStream>>,
    data_fraction: &DataFraction,
    internal_reps: usize,
) -> (Metrics, bool) {
    let start_total = Instant::now();
    let mut generation_times = Vec::with_capacity(internal_reps);
    let mut additional_metrics_vec: Vec<HashMap<String, f64>> = Vec::new();

    let (
        commitments,
        proofs,
        sharded_data,
        fraction_commitments,
        fraction_proofs,
        fraction_sharded_data,
        initial_metrics,
    ) = das_scheme.prove(&blobs, &compute_challenge, &ts, &data_fraction);
    additional_metrics_vec.push(initial_metrics);

    for _ in 0..internal_reps {
        let start_gen = Instant::now();
        let (_, _, _, _, _, _, current_metrics)= das_scheme.prove(&blobs, &compute_challenge, &ts, &data_fraction);
        generation_times.push(start_gen.elapsed().as_secs_f64());
        additional_metrics_vec.push(current_metrics);
    }

    let (generation_time_avg, generation_time_stdev) = calculate_stats(&generation_times);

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

        let generation_times_str = generation_times
            .iter()
            .map(|t| t.to_string())
            .collect::<Vec<String>>()
            .join(";");

        let scheme_name = das_scheme.name();
        if let Err(e) = write_prover_metrics_to_csv(
            format!("results/prover_metrics_{scheme_name}.csv").as_str(),
            blobs.len(),
            blobs[0].len(),
            generation_time_avg,
            &averaged_metrics,
            "Generation",
            Some(&generation_times_str),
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

    let package = ProofPackage {
        blobs: bincode::encode_to_vec(&fraction_sharded_data, config::standard()).unwrap(),
        commitments: fraction_commitments
            .clone()
            .into_iter()
            .map(|fs_g1| fs_g1.to_bytes())
            .collect(),
        proofs: fraction_proofs
            .into_iter()
            .map(|fs_g1| fs_g1.to_bytes())
            .collect(),
    };

    let mut stream = stream.lock().unwrap();

    // Create a Tokio runtime for executing the async operations in a blocking context
    let rt = Runtime::new().unwrap();

    // Record the send timestamp
    let send_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();

    // Send proof package to verifier
    // Block on the async send_message and receive_message
    let send_result = rt
        .block_on(async { send_message(&mut stream, NetworkMessage::ProofPackage(package)).await });

    if send_result.is_err() {
        eprintln!(
            "Error sending proof package to verifier {}",
            send_result.unwrap_err()
        );
        panic!("Sending error, aborting");
    }

    // Receive metrics from verifier
    let verifier_metrics_result = rt.block_on(async { receive_message(&mut stream).await });

    match verifier_metrics_result {
        Ok(NetworkMessage::VerifierMetrics(verifier_metrics)) => {
            // Calculate transmission time
            let transmission_time = (verifier_metrics.receive_time - send_time) as f64 / 1000.0; // Convert to seconds

            let metrics = Metrics {
                time: TimeMetrics {
                    generation_time: generation_time_avg,
                    generation_time_avg,
                    generation_time_stdev,
                    verification_time: verifier_metrics.verification_time,
                    verification_time_avg: verifier_metrics.verification_time_avg,
                    verification_time_stdev: verifier_metrics.verification_time_stdev,
                    total_time: start_total.elapsed().as_secs_f64(),
                    transmission_time,
                },
                size: size_metrics,
            };

            // println!("Run complete: {:#?}", &metrics);
            (metrics, verifier_metrics.verified)
        }
        _ => {
            panic!("Cannot deal with this situation, aborting");
        }
    }
}

const INTERNAL_REPS: usize = 100;
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();

    println!("Prover connecting to verifier at {} ...", args.address);
    let stream = Arc::new(Mutex::new(TcpStream::connect(&args.address).await?));
    println!("Connected, starting benchmark");

    let data_in_n: &[usize] = &[1];
    let data_in_m: &[usize] = &[FIELD_ELEMENTS_PER_BLOB];
//    let data_in_m: &[usize] = &[1024, 2048, 4096, 8192, 16384];
    let data_fractions = &[DataFraction::Fixed(512)];

    let num_runs: usize = 1;
    let internal_reps: usize = INTERNAL_REPS;
    let scheme_name = args.scheme.clone();

    // This is not particularly fancy, however this is one of the simplest solutions
    // Should this if else be avoided, the easiest course of action is to probably
    // get rid of the generic by returning a supertype in the "prove" function
    if scheme_name.eq_ignore_ascii_case("STIRScheme") {
        generate_2d_benchmark_data(
            STIRSCHEME_FACTORY,
            num_runs,
            internal_reps,
            data_in_n,
            data_in_m,
            data_fractions,
            network_prove_verify,
            &stream,
        );
    } else if scheme_name.eq_ignore_ascii_case("FRIScheme") {
        generate_2d_benchmark_data(
            FRISCHEME_FACTORY,
            num_runs,
            internal_reps,
            data_in_n,
            data_in_m,
            data_fractions,
            network_prove_verify,
            &stream,
        );
    } else if scheme_name.eq_ignore_ascii_case("FRIRowScheme") {
        generate_2d_benchmark_data(
            FRIROWSCHEME_FACTORY,
            num_runs,
            internal_reps,
            data_in_n,
            data_in_m,
            data_fractions,
            network_prove_verify,
            &stream,
        );
    } else if cfg!(feature = "cuda") && scheme_name.eq_ignore_ascii_case("KZG4844ICICLE") {
        #[cfg(feature = "cuda")]
        generate_2d_benchmark_data(
            KZG4844ICICLE_FACTORY,
            num_runs,
            internal_reps,
            data_in_n,
            data_in_m,
            data_fractions,
            network_prove_verify,
            &stream,
        );
    } else if scheme_name.eq_ignore_ascii_case("KZG4844Rust") {
        generate_2d_benchmark_data(
            KZG4844RUST_FACTORY,
            num_runs,
            internal_reps,
            data_in_n,
            data_in_m,
            data_fractions,
            network_prove_verify,
            &stream,
        );
    } else if scheme_name.eq_ignore_ascii_case("KZG7594Eth") {
        generate_2d_benchmark_data(
            KZG7594ETH_FACTORY,
            num_runs,
            internal_reps,
            data_in_n,
            data_in_m,
            data_fractions,
            network_prove_verify,
            &stream,
        );
    } else {
        panic!("Invalid DAS scheme: {}", scheme_name);
    }

    // Shutdown verifier
    send_message(
        &mut *stream.lock().unwrap(),
        ControlMessage(ShutdownVerifier),
    )
    .await?;
    println!("[Prover] send control message to verifier, exiting.");

    Ok(())
}
