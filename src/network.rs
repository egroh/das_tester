use tokio::{net::{TcpStream, TcpListener}, io::{AsyncWriteExt, AsyncReadExt}};
use bincode::{Encode, Decode, config};
use std::error::Error;
use kzg::{Fr, G1};
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use crate::schemes::eip_4844_var;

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
pub struct Metrics {
    pub blob_count: usize,
    pub generation_time: f64,
    pub proof_size: usize,
    pub verification_time: f64,
    pub transmission_time: f64,
    pub total_time: f64,
}

/// Represents a proof package containing blobs, commitments, and proofs.
///
/// # Fields
/// - `blobs`: Nested vector of byte arrays representing blobs.
/// - `commitments`: Vector of byte arrays representing commitments.
/// - `proofs`: Vector of byte arrays representing proofs.
#[derive(Encode, Decode, Debug)]
pub struct ProofPackage {
    pub blobs: Vec<Vec<[u8; eip_4844_var::BYTES_PER_FIELD_ELEMENT]>>,
    pub commitments: Vec<[u8; eip_4844_var::BYTES_PER_G1]>,
    pub proofs: Vec<[u8; eip_4844_var::BYTES_PER_G1]>,
}

impl ProofPackage {
    /// Converts the blobs into a vector of vectors of `FsFr`.
    ///
    /// # Errors
    /// Returns a `String` error if conversion fails.
    pub fn blobs_as_fsfr(&self) -> Result<Vec<Vec<FsFr>>, String> {
        self.blobs
            .iter()
            .map(|inner_vec| {
                inner_vec
                    .iter()
                    .map(|bytes| FsFr::from_bytes(bytes))
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect()
    }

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
