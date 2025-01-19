use clap::Parser;
use das_tester::das_executor::{generate_random_blob_bytes, load_trusted_setup_filename_rust};
use das_tester::network::ControlMessage::{CloseConnection, ShutdownVerifier};
use das_tester::network::NetworkMessage::ControlMessage;
use das_tester::network::{receive_message, send_message, Metrics, NetworkMessage, ProofPackage};
use das_tester::schemes::eip_4844_var::{bytes_to_blob, compute_challenge, TRUSTED_SETUP_PATH};
use das_tester::schemes::rust_kzg_eip4844::RustKZG4844;
use das_tester::schemes::DASScheme;
use kzg::{Fr, G1};
use rust_kzg_blst::types::fr::FsFr;
use std::env::set_current_dir;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;

#[derive(Parser)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    address: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();

    set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    let ts = load_trusted_setup_filename_rust(TRUSTED_SETUP_PATH)?;
    let mut rng = rand::thread_rng();

    let mut stream = TcpStream::connect(&args.address).await?;
    println!("Prover connecting to verifier at {}", args.address);

    const MAX_COUNTS: &[usize] = &[8, 16, 32];
    const NUM_TRIES: usize = 1;

    let das_scheme = RustKZG4844 {};
    let elements_per_blob = 4096;

    for &max_count in MAX_COUNTS.iter() {
        for try_num in 0..NUM_TRIES {
            println!("Connected to verifier for count {} try {}", max_count, try_num);

            let start_total = Instant::now();
            let start_gen = Instant::now();

            let blobs: Vec<Vec<FsFr>> = (0..max_count)
                .map(|_| {
                    let blob_bytes = generate_random_blob_bytes(&mut rng, elements_per_blob);
                    bytes_to_blob(&blob_bytes).unwrap()
                })
                .collect();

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

            // Record the send timestamp
            let send_time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();

            // Send proof package to verifier
            send_message(&mut stream, NetworkMessage::ProofPackage(package)).await?;
            println!("Sent proof package to verifier");

            // Receive metrics from verifier
            if let NetworkMessage::VerifierMetrics(verifier_metrics) = receive_message(&mut stream).await? {
                // Calculate transmission time
                let transmission_time = (verifier_metrics.receive_time - send_time) as f64 / 1000.0; // Convert to seconds

                let metrics = Metrics {
                    blob_count: max_count,
                    generation_time,
                    proof_size: 0, // Not calculated here
                    verification_time: verifier_metrics.verification_time,
                    total_time: start_total.elapsed().as_secs_f64(),
                    transmission_time,
                };

                println!("Run complete: {:#?}", &metrics);
            } else {
                eprintln!("Unexpected response from verifier");
            }
        }
    }

    // Shutdown verifier
    send_message(&mut stream, ControlMessage(ShutdownVerifier)).await?;

    Ok(())
}
