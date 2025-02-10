use crate::schemes::das_fri::{FRIDASScheme, FRIProofPack};
use crate::schemes::{eip_4844_var, DASScheme};
use bincode::{config, Decode, Encode};
use kzg::G1;
use rust_kzg_blst::types::g1::FsG1;
use std::error::Error;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream};
use crate::schemes::cuda_kzg4844_fast_danksharding::CudaKZG4844;
use crate::schemes::das_stir::{STIRDASScheme, STIRProofPack};
use crate::schemes::rust_kzg_eip4844::{FsFrShardedBlobs, RustKZG4844};

pub static DAS_SCHEME_FACTORY: fn() -> Box<dyn DASScheme<STIRProofPack>> = || Box::new(STIRDASScheme::new());
//pub static DAS_SCHEME_FACTORY: fn() -> Box<dyn DASScheme<FRIProofPack>> = || Box::new(FRIDASScheme::new());
//pub static DAS_SCHEME_FACTORY: fn() -> Box<dyn DASScheme<FsFrShardedBlobs>> = || Box::new(CudaKZG4844 {});
//pub static DAS_SCHEME_FACTORY: fn() -> Box<dyn DASScheme<FsFrShardedBlobs>> = || Box::new(RustKZG4844 {});

/// Represents a network message, which can either be metrics or a proof package.
#[derive(Encode, Decode, Debug)]
pub enum NetworkMessage {
    ControlMessage(ControlMessage),
    VerifierMetrics(VerifierMetrics),
    ProofPackage(ProofPackage),
}

/// Represents control messages for the verifier.
#[derive(Encode, Decode, Debug)]
pub enum ControlMessage {
    CloseConnection,
    ShutdownVerifier,
}

/// Contains metrics data for performance measurements.
///
/// # Fields
/// - `verification_time`: Time taken to verify the complete message (in seconds).
/// - `receive_time`: Time in unix millis when the message was received.
#[derive(Encode, Decode, Debug)]
pub struct VerifierMetrics {
    pub verification_time: f64,
    pub receive_time: u128,
    pub verified: bool,
}

/// Contains metrics data for performance measurements.
///
/// # Fields
/// - `blob_count`: Number of blobs in the operation.
/// - `generation_time`: Time taken to generate the proof (in seconds).
/// - `proof_size`: Size of the proof in bytes.
/// - `verification_time`: Time taken for verification (in seconds).
/// - `transmission_time`: Time taken for data transmission (in seconds).
/// - `total_time`: Total time for the complete operation (in seconds).
#[derive(Encode, Decode, Debug)]
pub struct TimeMetrics {
    pub generation_time: f64,
    pub verification_time: f64,
    pub transmission_time: f64,
    pub total_time: f64,

}
#[derive(Encode, Decode, Debug)]
pub struct SizeMetrics {
    pub total_size: usize,
    pub commit_size: usize,
    pub proof_size: usize,
    pub sharded_size: usize,
}
impl SizeMetrics {
    pub fn new(commit_size: usize, proof_size: usize, sharded_size: usize) -> Self {
        let total_size = proof_size + commit_size + sharded_size;
        SizeMetrics {
            total_size,
            commit_size,
            proof_size,
            sharded_size,
        }
    }
}
#[derive(Encode, Decode, Debug)]
pub struct Metrics {
    pub time: TimeMetrics,
    pub size: SizeMetrics,
}

/// Represents a proof package containing blobs, commitments, and proofs.
///
/// # Fields
/// - `blobs`: Nested vector of byte arrays representing blobs.
/// - `commitments`: Vector of byte arrays representing commitments.
/// - `proofs`: Vector of byte arrays representing proofs.
#[derive(Encode, Decode, Debug)]
pub struct ProofPackage {
    pub blobs: Vec<u8>,
    pub commitments: Vec<[u8; eip_4844_var::BYTES_PER_G1]>,
    pub proofs: Vec<[u8; eip_4844_var::BYTES_PER_G1]>,
}

impl ProofPackage {
    /// Converts the commitments into a vector of `FsG1`.
    ///
    /// # Errors
    /// Returns a `String` error if conversion fails.
    pub fn commitments_as_fsg1(&self) -> Result<Vec<FsG1>, String> {
        self.commitments
            .iter()
            .map(|bytes| FsG1::from_bytes(bytes))
            .collect()
    }

    /// Converts the proofs into a vector of `FsG1`.
    ///
    /// # Errors
    /// Returns a `String` error if conversion fails.
    pub fn proofs_as_fsg1(&self) -> Result<Vec<FsG1>, String> {
        self.proofs
            .iter()
            .map(|bytes| FsG1::from_bytes(bytes))
            .collect()
    }
}


/// Sends a serialized message over a TCP stream.
///
/// # Arguments
/// * `stream` - A mutable reference to a `TcpStream`.
/// * `message` - The message to be serialized and sent.
///
/// # Errors
/// Returns an error if serialization or sending fails.
pub async fn send_message(stream: &mut TcpStream, message: NetworkMessage) -> Result<(), Box<dyn Error + Send + Sync>> {
    // Serialize the message
    let serialized = bincode::encode_to_vec(&message, config::standard())?;

    // Send the length of the serialized data
    let length = serialized.len() as u32;
    stream.write_all(&length.to_le_bytes()).await?;

    // Send the serialized message
    stream.write_all(&serialized).await?;

    Ok(())
}

/// Receives and deserializes a message from a TCP stream.
///
/// # Arguments
/// * `stream` - A mutable reference to a `TcpStream`.
///
/// # Errors
/// Returns an error if deserialization or reading from the stream fails.
pub async fn receive_message(stream: &mut TcpStream) -> Result<NetworkMessage, Box<dyn Error + Send + Sync>> {
    // Read the length of the incoming data
    let mut length_bytes = [0u8; 4];
    stream.read_exact(&mut length_bytes).await?;
    let length = u32::from_le_bytes(length_bytes) as usize;

    // Read the serialized data
    let mut buffer = vec![0u8; length];
    stream.read_exact(&mut buffer).await?;

    // Deserialize the message
    let message: NetworkMessage = bincode::decode_from_slice(&buffer, config::standard())?.0;
    Ok(message)
}
