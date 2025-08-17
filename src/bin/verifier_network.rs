use bincode::config;
use clap::Parser;
use das_tester::das_executor::load_trusted_setup_filename_rust_static;
use das_tester::network::ControlMessage;
use das_tester::network::{receive_message, send_message, NetworkMessage, VerifierMetrics};
use das_tester::schemes::eip_4844_var::{compute_challenge, TRUSTED_SETUP_PATH};
use das_tester::schemes::{
    DASScheme, FRIROWSCHEME_FACTORY, FRISCHEME_FACTORY, KZG4844ICICLE_FACTORY, KZG4844RUST_FACTORY,
    KZG7594ETH_FACTORY, STIRSCHEME_FACTORY,
};
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;
use std::env::set_current_dir;
use std::process::exit;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
// verifier_main.rs
use das_tester::schemes;
use das_tester::schemes::stir_das::STIRScheme;
use tokio::net::{TcpListener, TcpStream};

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
/// Handles a single connection to the verifier.
///
/// Receives messages, processes them, and sends responses.
///
/// # Arguments
/// * `stream` - The TCP stream for the connection.
/// * `das_scheme` - The DAS scheme instance for proof verification.
/// * `ts` - The trusted setup used for verification.
async fn handle_connection<S: bincode::Decode<()>>(
    mut stream: TcpStream,
    ts: FsKZGSettings,
    das_scheme_factory: fn() -> Box<dyn DASScheme<S>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let internal_reps = 100;
    loop {
        match receive_message(&mut stream).await? {
            NetworkMessage::ProofPackage(package) => {
                // Record time the full message was received
                let receive_time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();

                let das_scheme = das_scheme_factory();

                // Verify
                let mut verification_times = Vec::with_capacity(internal_reps);
                let blobs = bincode::decode_from_slice(&*package.blobs, config::standard())?.0;
                let commitments = package.commitments_as_fsg1()?;
                let proofs = package.proofs_as_fsg1()?;

                let mut verified = false;
                for _ in 0..internal_reps {
                    let start_verify = Instant::now();
                    verified = das_scheme.verify(
                        commitments.clone(),
                        proofs.clone(),
                        &blobs,
                        &compute_challenge,
                        &ts,
                    );
                    verification_times.push(start_verify.elapsed().as_secs_f64());
                }

                let (verification_time_avg, verification_time_stdev) =
                    calculate_stats(&verification_times);

                // Send metrics back
                let verifier_metrics = VerifierMetrics {
                    verification_time: verification_time_avg,
                    verification_time_avg,
                    verification_time_stdev,
                    receive_time,
                    verified,
                };

                send_message(
                    &mut stream,
                    NetworkMessage::VerifierMetrics(verifier_metrics),
                )
                .await?;
                println!(
                    "Verified: {}, Time: {:.2}s",
                    verified, verification_time_avg
                );
            }
            NetworkMessage::ControlMessage(control) => match control {
                ControlMessage::CloseConnection => {
                    println!(
                        "[Verifier] Got control message, closing connection with {}",
                        stream.peer_addr()?
                    );
                    return Ok(());
                }
                ControlMessage::ShutdownVerifier => {
                    println!("[Verifier] Got control message, exiting.");
                    exit(0);
                }
            },
            _ => {
                eprintln!("Unexpected message type");
            }
        }
    }
}

/// Main function for the verifier.
///
/// The verifier waits for incoming connections, receives proof packages, verifies them, and sends back metrics.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    println!("Verifier listening on {}", args.address);

    set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    let ts = load_trusted_setup_filename_rust_static(TRUSTED_SETUP_PATH)?;

    let listener = TcpListener::bind(&args.address).await?;

    loop {
        let (stream, addr) = listener.accept().await?;
        println!("Connection established with {}", addr);

        let ts = ts.clone();
        let scheme_name = args.scheme.clone();

        tokio::spawn(async move {
            // This is not particularly fancy, however this is one of the simplest solutions
            // Should this if else be avoided, the easiest course of action is to probably get rid
            // of the generic and downcast in the "verify" function of DASScheme
            if scheme_name.eq_ignore_ascii_case("STIRScheme") {
                if let Err(e) = handle_connection(stream, ts, STIRSCHEME_FACTORY).await {
                    eprintln!("Error handling connection: {}", e);
                }
            } else if scheme_name.eq_ignore_ascii_case("FRIScheme") {
                if let Err(e) = handle_connection(stream, ts, FRISCHEME_FACTORY).await {
                    eprintln!("Error handling connection: {}", e);
                }
            } else if scheme_name.eq_ignore_ascii_case("FRIRowScheme") {
                if let Err(e) = handle_connection(stream, ts, FRIROWSCHEME_FACTORY).await {
                    eprintln!("Error handling connection: {}", e);
                }
            } else if scheme_name.eq_ignore_ascii_case("KZG4844ICICLE") {
                if let Err(e) = handle_connection(stream, ts, KZG4844ICICLE_FACTORY).await {
                    eprintln!("Error handling connection: {}", e);
                }
            } else if scheme_name.eq_ignore_ascii_case("KZG4844Rust") {
                if let Err(e) = handle_connection(stream, ts, KZG4844RUST_FACTORY).await {
                    eprintln!("Error handling connection: {}", e);
                }
            } else if scheme_name.eq_ignore_ascii_case("KZG7594Eth") {
                if let Err(e) = handle_connection(stream, ts, KZG7594ETH_FACTORY).await {
                    eprintln!("Error handling connection: {}", e);
                }
            } else {
                panic!("Invalid DAS scheme: {}", scheme_name);
            }
        });
    }
}
