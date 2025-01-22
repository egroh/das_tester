use clap::Parser;
use das_tester::das_executor::{generate_2d_benchmark_data, load_trusted_setup_filename_rust};
use das_tester::network::ControlMessage::ShutdownVerifier;
use das_tester::network::NetworkMessage::ControlMessage;
use das_tester::network::{receive_message, send_message, Metrics, NetworkMessage, ProofPackage};
use das_tester::schemes::eip_4844_var::{compute_challenge, TRUSTED_SETUP_PATH};
use das_tester::schemes::rust_kzg_eip4844::RustKZG4844;
use das_tester::schemes::DASScheme;
use kzg::{Fr, G1};
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;
use std::env::set_current_dir;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;

#[derive(Parser)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    address: String,
}

fn network_prove_verify(
    das_scheme: &RustKZG4844,
    blobs: &Vec<Vec<FsFr>>,
    ts: &FsKZGSettings,
    stream: &Arc<Mutex<TcpStream>>,
) -> (Metrics, bool) {
    let start_total = Instant::now();
    let start_gen = Instant::now();

    let (commitments, proofs) = das_scheme.prove(&blobs, &compute_challenge, &ts);
    let generation_time = start_gen.elapsed().as_secs_f64();

    let package = ProofPackage {
        blobs: blobs
            .into_iter()
            .map(|inner_vec| {
                inner_vec
                    .into_iter()
                    .map(|fs_fr| fs_fr.to_bytes())
                    .collect()
            })
            .collect(),
        commitments: commitments
            .into_iter()
            .map(|fs_g1| fs_g1.to_bytes())
            .collect(),
        proofs: proofs
            .into_iter()
            .map(|fs_g1| fs_g1.to_bytes())
            .collect(),
    };

    let mut stream = stream.lock().unwrap();

    // Create a Tokio runtime for executing the async operations in a blocking context
    let rt = Runtime::new().unwrap();

    // Record the send timestamp
    let send_time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis();

    // Send proof package to verifier
    // Block on the async send_message and receive_message
    let send_result = rt.block_on(async {
        send_message(&mut stream, NetworkMessage::ProofPackage(package)).await
    });

    if send_result.is_err() {
        eprintln!("Error sending proof package to verifier");
        panic!("Sending error, aborting");
    }

    // Receive metrics from verifier
    let verifier_metrics_result = rt.block_on(async {
        receive_message(&mut stream).await
    });

    match verifier_metrics_result {
        Ok(NetworkMessage::VerifierMetrics(verifier_metrics)) => {
            // Calculate transmission time
            let transmission_time = (verifier_metrics.receive_time - send_time) as f64 / 1000.0; // Convert to seconds

            let metrics = Metrics {
                generation_time,
                verification_time: verifier_metrics.verification_time,
                total_time: start_total.elapsed().as_secs_f64(),
                transmission_time,
            };

            println!("Run complete: {:#?}", &metrics);
            (metrics, verifier_metrics.verified)
        }
        _ => {
            eprintln!("Unexpected response from verifier");
            panic!("Cannot deal with this situation, aborting");
        }
    }
}


#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();

    set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    let ts = load_trusted_setup_filename_rust(TRUSTED_SETUP_PATH)?;

    let stream = Arc::new(Mutex::new(TcpStream::connect(&args.address).await?));
    println!("Prover connecting to verifier at {}", args.address);


    const BLOB_COUNTS: &[usize] = &[8, 16, 32];
    const BLOB_SIZES: &[usize] = &[4096];
    const NUM_TRIES: usize = 1;

    generate_2d_benchmark_data(
        || Box::new(RustKZG4844 {}), 1,
        BLOB_SIZES, BLOB_COUNTS, network_prove_verify, &stream);

    // Shutdown verifier
    send_message(&mut *stream.lock().unwrap(), ControlMessage(ShutdownVerifier)).await?;

    Ok(())
}
