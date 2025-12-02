use crate::schemes::eip_4844_var;
use bincode::{config, Decode, Encode};
use kzg::G1;
use rust_kzg_blst::types::g1::FsG1;
use std::error::Error;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream};


/// Represents a network message, which can either be metrics or a proof package.
#[derive(Encode, Decode, Debug)]
pub enum NetworkMessage {
    /// Control message to manage connection/verifier state.
    ControlMessage(ControlMessage),
    /// Metrics sent from the verifier.
    VerifierMetrics(VerifierMetrics),
    /// Proof package containing data to be verified.
    ProofPackage(ProofPackage),
}

/// Represents control messages for the verifier.
#[derive(Encode, Decode, Debug)]
pub enum ControlMessage {
    /// Close the current connection.
    CloseConnection,
    /// Shutdown the verifier application.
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
    pub verification_time_avg: f64,
    pub verification_time_stdev: f64,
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
#[derive(Encode, Decode, Clone, Debug)]
pub struct TimeMetrics {
    pub generation_time: f64,
    pub generation_time_avg: f64,
    pub generation_time_stdev: f64,
    pub verification_time: f64,
    pub verification_time_avg: f64,
    pub verification_time_stdev: f64,
    pub transmission_time: f64,
    pub total_time: f64,

}
#[derive(Encode, Decode, Clone, Debug)]
pub struct SizeMetrics {
    /// Total size of the full DAS scheme proof (commit_size + proof_size + sharded_size).
    pub total_size: usize,
    /// Size of the commitment part of the full DAS scheme proof.
    pub commit_size: usize,
    /// Size of the proof part of the full DAS scheme proof.
    pub proof_size: usize,
    /// Size of the sharded part of the full DAS scheme proof.
    pub sharded_size: usize,
    /// Total size of the fractional proof sent to the verifier
    /// (fraction_commit_size + fraction_proof_size + fraction_sharded_size).
    pub fraction_total_size: usize,
    /// Fraction of the commitment size sent for verification.
    pub fraction_commit_size: usize,
    /// Fraction of the proof size sent for verification.
    pub fraction_proof_size: usize,
    /// Fraction of the sharded size sent for verification.
    pub fraction_sharded_size: usize,
}

impl SizeMetrics {
    /// Creates a new `SizeMetrics` instance.
    ///
    /// The original sizes (commit_size, proof_size, sharded_size) represent the sizes computed by the
    /// DASScheme for the whole block to be encoded. The fractional sizes (fraction_commit_size,
    /// fraction_proof_size, fraction_sharded_size) represent the subset of data that will be sent to the
    /// verifier. This bifurcation is useful for benchmarking both full proof generation and partial
    /// verification.
    ///
    /// # Arguments
    ///
    /// * `commit_size` - The commitment size of the full DAS proof.
    /// * `proof_size` - The proof size of the full DAS proof.
    /// * `sharded_size` - The sharded size of the full DAS proof.
    /// * `fraction_commit_size` - The fractional commitment size sent to the verifier.
    /// * `fraction_proof_size` - The fractional proof size sent to the verifier.
    /// * `fraction_sharded_size` - The fractional sharded size sent to the verifier.
    ///
    /// # Returns
    ///
    /// A new instance of `SizeMetrics` with both full and fractional total sizes computed.
    pub fn new(
        commit_size: usize,
        proof_size: usize,
        sharded_size: usize,
        fraction_commit_size: usize,
        fraction_proof_size: usize,
        fraction_sharded_size: usize,
    ) -> Self {
        let total_size = commit_size + proof_size + sharded_size;
        let fraction_total_size = fraction_commit_size + fraction_proof_size + fraction_sharded_size;
        SizeMetrics {
            total_size,
            commit_size,
            proof_size,
            sharded_size,
            fraction_total_size,
            fraction_commit_size,
            fraction_proof_size,
            fraction_sharded_size,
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
