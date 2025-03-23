///! # Row-Based FRIDA Scheme
///!
///! This module implements a row-based variant of the FRIDA DAS scheme,
///! meaning each row of the input data is handled as a separate polynomial
///! and receives its own FRIDA (FRI) proof. We aggregate all row proofs
///! into a single `FRIDAProofPackRows`.
///!
///! Each row's “commitment” includes its round-0 Merkle root. When verifying,
///! we iterate over each row's proof and run the standard FRI verification.
///! In a large-scale scenario (e.g. 512×4096), you get 512 row proofs for FRIDA,
///! each verifying that row is a valid codeword polynomial.

use std::time::Instant;

use bincode::{Decode, Encode};
use kzg::Fr;
use rust_kzg_blst::types::{
    fr::FsFr,
    g1::FsG1,
    kzg_settings::FsKZGSettings,
};
use stir::ark_ff::{FftField, PrimeField};
use stir::ark_poly::{univariate::DensePolynomial, DenseUVPolynomial, Polynomial};
use stir::ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use stir::ark_std::test_rng;
use stir::crypto::fs::blake3::{default_fs_config, Blake3Config, Sponge};
use stir::crypto::merkle_tree::{sha3 as merkle_tree_impl, HashCounter};
use stir::fri::common::{Commitment, Proof};
use stir::fri::prover::FriProver;
use stir::fri::verifier::FriVerifier;
use stir::ldt::{Prover as LDTProver, Verifier as LDTVerifier};
use stir::parameters::{Parameters, SoundnessType};

use crate::network::SizeMetrics;
use crate::schemes::DASScheme;
// The trait for your DAS schemes.
use crate::schemes::kzg_rust::tensor_expansion;
// For optional data expansions if needed.

// Example field type used in your code (e.g. Field192).
use stir::crypto::fields::Field192 as F;

/// Converts a single `FsFr` (blst field element) into your `Field192` type.
fn convert_fr_to_field(fr: &FsFr) -> F {
    let bytes = fr.to_bytes();
    F::from_le_bytes_mod_order(&bytes)
}

/// Converts a 1D vector of `FsFr` into a `DensePolynomial<F>`.
///
/// This treats the entire vector as polynomial coefficients in `F`.
fn convert_vec_to_polynomial(vec: &[FsFr]) -> DensePolynomial<F> {
    let converted: Vec<F> = vec.iter()
        .map(|fsfr| convert_fr_to_field(fsfr))
        .collect();
    DensePolynomial::from_coefficients_vec(converted)
}

/// Stores the proof for a single row (the row-level FRIDA proof).
///
/// - `commitment`: The root and partial transcripts from `FriProver::commit(...)`.
/// - `proof`: The final multi-round folding proof for this row.
/// - `row_poly`: The polynomial representation of this row's data, for reference.
#[derive(Clone)]
pub struct FRIDARowProof {
    pub commitment: Commitment<merkle_tree_impl::MerkleTreeParams<F>>,
    pub proof: Proof<F, merkle_tree_impl::MerkleTreeParams<F>>,
    pub row_poly: DensePolynomial<F>,
    pub row_degree: usize,
}

/// A collection of row-level FRIDA proofs, aggregated into a single structure.
/// This is what gets returned from `prove` and passed into `verify`.
#[derive(Clone)]
pub struct FRIDAProofPack {
    /// The set of row proofs, one per row in the data.
    pub row_proofs: Vec<FRIDARowProof>,
    /// Additional info about the shaping, e.g. how many rows, columns, etc.
    pub nrows: usize,
    pub ncols: usize,
    /// The FRI fold factor, stopping degree, etc. might be relevant for verifying each row.
    pub folding_factor: usize,
    pub stopping_degree: usize,
}

/// For easy bincode serialization:
impl Encode for FRIDAProofPack {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E
    ) -> Result<(), bincode::error::EncodeError> {
        // We'll do a naive approach: first encode the row_proofs.
        // We can flatten them as well, but let's do direct bincode.
        self.row_proofs.encode(encoder)?;
        self.nrows.encode(encoder)?;
        self.ncols.encode(encoder)?;
        self.folding_factor.encode(encoder)?;
        self.stopping_degree.encode(encoder)?;
        Ok(())
    }
}

impl Decode for FRIDAProofPack {
    fn decode<D: bincode::de::Decoder>(
        decoder: &mut D
    ) -> Result<Self, bincode::error::DecodeError> {
        let row_proofs: Vec<FRIDARowProof> = Decode::decode(decoder)?;
        let nrows: usize = Decode::decode(decoder)?;
        let ncols: usize = Decode::decode(decoder)?;
        let folding_factor: usize = Decode::decode(decoder)?;
        let stopping_degree: usize = Decode::decode(decoder)?;
        Ok(Self {
            row_proofs,
            nrows,
            ncols,
            folding_factor,
            stopping_degree,
        })
    }
}

/// Similarly, implement bincode (de)serialization for FRIDARowProof.
impl Encode for FRIDARowProof {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E
    ) -> Result<(), bincode::error::EncodeError> {
        // We'll do the same pattern.
        let mut proof_bytes = Vec::new();
        self.proof.serialize_compressed(&mut proof_bytes)
            .map_err(|_| bincode::error::EncodeError::OtherString("Proof serialization failed".into()))?;

        let mut comm_bytes = Vec::new();
        self.commitment.serialize_compressed(&mut comm_bytes)
            .map_err(|_| bincode::error::EncodeError::OtherString("Commitment serialization failed".into()))?;

        let mut poly_bytes = Vec::new();
        self.row_poly.serialize_compressed(&mut poly_bytes)
            .map_err(|_| bincode::error::EncodeError::OtherString("Polynomial serialization failed".into()))?;

        proof_bytes.encode(encoder)?;
        comm_bytes.encode(encoder)?;
        poly_bytes.encode(encoder)?;
        self.row_degree.encode(encoder)?;
        Ok(())
    }
}

impl Decode for FRIDARowProof {
    fn decode<D: bincode::de::Decoder>(
        decoder: &mut D
    ) -> Result<Self, bincode::error::DecodeError> {
        let proof_bytes: Vec<u8> = Decode::decode(decoder)?;
        let comm_bytes: Vec<u8> = Decode::decode(decoder)?;
        let poly_bytes: Vec<u8> = Decode::decode(decoder)?;
        let row_degree: usize = Decode::decode(decoder)?;

        let proof = Proof::<F, merkle_tree_impl::MerkleTreeParams<F>>
        ::deserialize_compressed(&proof_bytes[..])
            .map_err(|_| bincode::error::DecodeError::OtherString("Proof deserialization failed".into()))?;

        let commitment = Commitment::<merkle_tree_impl::MerkleTreeParams<F>>
        ::deserialize_compressed(&comm_bytes[..])
            .map_err(|_| bincode::error::DecodeError::OtherString("Commitment deserialization failed".into()))?;

        let row_poly = DensePolynomial::<F>
        ::deserialize_compressed(&poly_bytes[..])
            .map_err(|_| bincode::error::DecodeError::OtherString("Polynomial deserialization failed".into()))?;

        Ok(Self {
            proof,
            commitment,
            row_poly,
            row_degree,
        })
    }
}

/// A FRIDASScheme that commits and proves each row separately, then
/// aggregates them into a single `FRIDAProofPackRows`.
///
/// The user can then verify all row proofs or even just a subset,
/// though by default we do a full verification over all rows in `verify`.
pub struct FRIDAScheme {
    /// Typical security level usage in your code
    pub security_level: usize,
    pub protocol_security_level: usize,
    /// Rate for initial domain expansions (like folding factor usage)
    pub starting_rate: usize,
    /// FRI folding factor (4 or 8 are common).
    pub fri_folding_factor: usize,
    /// Number of times we re-check the proof in verification for timing stats
    pub verifier_repetitions: usize,
    /// The Sponge config used for Fiat–Shamir
    pub fiat_shamir_config: Blake3Config,
}

impl FRIDAScheme {
    /// Creates a new FRIDASScheme with typical defaults.
    pub fn new() -> Self {
        Self {
            security_level: 120,
            protocol_security_level: 100,
            starting_rate: 2,
            fri_folding_factor: 8,
            verifier_repetitions: 10,
            fiat_shamir_config: default_fs_config(),
        }
    }
}

impl DASScheme<FRIDAProofPack> for FRIDAScheme {
    /// Prove:
    /// - We interpret each row of data_in as a polynomial,
    ///   do an (optional) expansion,
    ///   and then commit + prove using FRI.
    /// - We store each row's proof in FRIDARowProof.
    /// - We aggregate them in FRIDAProofPackRows.
    fn prove(
        &self,
        data_in: &Vec<Vec<FsFr>>,
        _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        _ts: &FsKZGSettings
    ) -> (Vec<FsG1>, Vec<FsG1>, FRIDAProofPack) {

        let expanded_data = tensor_expansion(data_in);

        let nrows = expanded_data.len();
        let ncols = expanded_data[0].len();

        // We'll choose some default stopping_degree
        // (if each row is polynomial of deg < ncols).
        let stopping_degree = (ncols + 1) / (1 << 6);

        let mut rng = test_rng();
        let (leaf_hash_params, two_to_one_params) =
            merkle_tree_impl::default_config::<F>(&mut rng, self.fri_folding_factor);

        let mut row_proofs = Vec::with_capacity(nrows);

        // Build a parameter set for FRI used in each row's proof.
        // The `starting_degree` might be e.g. ncols or ncols+1,
        // which is the max polynomial degree + 1 for that row.
        let params_template = move |deg: usize| {
            Parameters {
                security_level: self.security_level,
                protocol_security_level: self.protocol_security_level,
                starting_degree: deg,
                stopping_degree,
                folding_factor: self.fri_folding_factor,
                starting_rate: self.starting_rate,
                soundness_type: SoundnessType::Conjecture,
                leaf_hash_params,
                two_to_one_params,
                fiat_shamir_config: self.fiat_shamir_config,
                _field: Default::default(),
            }
        };

        for row_idx in 0..nrows {

            // expanded_row is now Vec<Vec<FsFr>>. We'll flatten the first dimension.
            let row_data: &Vec<FsFr> = &expanded_data[row_idx];

            // Convert row_data to polynomial
            let row_poly = convert_vec_to_polynomial(row_data);
            let row_degree = row_poly.degree() + 1;

            // Build FriProver just for this row
            let fri_params: Parameters<F, merkle_tree_impl::MerkleTreeParams<F>, Sponge> = params_template(row_degree);
            let fri_prover = FriProver::new(fri_params.clone());

            // The commit(...) function builds the "round-0 Merkle tree root" for this row
            // (this is effectively the row's Root0).
            let (commitment, witness) = fri_prover.commit(row_poly.clone());

            // Then produce the multi-round folding proof for that row.
            let proof = fri_prover.prove(witness);

            // Store it
            row_proofs.push(FRIDARowProof {
                commitment,
                proof,
                row_poly,
                row_degree,
            });
        }

        let pack = FRIDAProofPack {
            row_proofs,
            nrows,
            ncols,
            folding_factor: self.fri_folding_factor,
            stopping_degree,
        };

        // We return empty vectors for (Vec<FsG1>, Vec<FsG1>)
        // since DASScheme demands it in the signature.
        (vec![], vec![], pack)
    }

    /// Verify:
    /// We verify each row's FRIDA proof individually.
    /// If they all pass, we accept.
    fn verify(
        &self,
        _commitments: Vec<FsG1>,
        _proofs: Vec<FsG1>,
        pack: &FRIDAProofPack,
        _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        _ts: &FsKZGSettings
    ) -> bool {
        let mut rng = test_rng();
        // We'll re-derive hashing parameters for each row from the same folding factor.
        let (leaf_hash_params, two_to_one_params) =
            merkle_tree_impl::default_config::<F>(&mut rng, self.fri_folding_factor);

        let mut total_time = std::time::Duration::default();
        let mut total_hash_calls = 0;

        for _rep in 0..self.verifier_repetitions {
            // We do a loop over each row proof
            for row_pf in &pack.row_proofs {
                let fri_params: Parameters<F, merkle_tree_impl::MerkleTreeParams<F>, Sponge> = Parameters {
                    security_level: self.security_level,
                    protocol_security_level: self.protocol_security_level,
                    starting_degree: row_pf.row_degree,
                    stopping_degree: pack.stopping_degree,
                    folding_factor: self.fri_folding_factor,
                    starting_rate: self.starting_rate,
                    soundness_type: SoundnessType::Conjecture,
                    leaf_hash_params,
                    two_to_one_params,
                    fiat_shamir_config: self.fiat_shamir_config,
                    _field: Default::default(),
                };

                let fri_verifier = FriVerifier::new(fri_params);
                let start = Instant::now();

                // Check if this row passes the FRI verification:
                let ok = fri_verifier.verify(&row_pf.commitment, &row_pf.proof);
                if !ok {
                    return false;
                }
                let time_used = start.elapsed();
                total_time += time_used;
            }
            let hash_calls_now = HashCounter::get();
            total_hash_calls += hash_calls_now;
            HashCounter::reset();
        }

        // Just for debugging info, we'll print average time.
        // let reps = self.verifier_repetitions as u32;
        // let nrows = pack.row_proofs.len() as u32;
        // let avg_time = total_time / (reps * nrows);
        // println!("Row-based FRIDA: average row verification time: {:?}", avg_time);

        // let avg_hash_calls = total_hash_calls as f64 / (reps as f64 * nrows as f64);
        // println!("Row-based FRIDA: average row hash calls: {:?}", avg_hash_calls);

        true
    }

    /// size_metrics:
    /// We measure total commit size, total proof size, and total data size
    /// by summing across all rows.
    fn size_metrics(
        &self,
        _commitments: &Vec<FsG1>,
        _proofs: &Vec<FsG1>,
        pack: &FRIDAProofPack
    ) -> SizeMetrics {
        let mut total_commit_size = 0;
        let mut total_proof_size = 0;
        // If you want the total data size, sum row_poly lengths.
        // Each row has `row_poly.len()` elements.
        // For that, we sum them up:
        let mut total_data_elements = 0;

        for row_pf in &pack.row_proofs {
            total_commit_size += row_pf.commitment.compressed_size();
            total_proof_size += row_pf.proof.compressed_size();
            total_data_elements += row_pf.row_poly.len();
        }
        // Suppose each field element is 24 bytes
        let data_size = total_data_elements * 24;
        SizeMetrics::new(total_commit_size, total_proof_size, data_size)
    }

    /// Give a descriptive scheme name
    fn name(&self) -> &'static str {
        "FRIDAScheme"
    }
}

// ============================
// Example test usage
// ============================
#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemes::DASScheme;

    /// Demonstrates how to use the row-based FRIDA approach.
    #[test]
    fn test_row_based_frida_end_to_end() {
        // 1) Construct the scheme
        let scheme = FRIDAScheme::new();

        // 2) Build some example data (4 rows, 16 columns)
        let nrows = 4;
        // Less than 64 columns cause an issue with the stopping degree being calculated to zero
        let ncols = 256;
        let mut rng = rand::rng();
        let data_in: Vec<Vec<FsFr>> = crate::das_executor::generate_blobs(nrows, ncols, &mut rng);

        // 3) Prove
        let (_dummy1, _dummy2, pack) = scheme.prove(&data_in, &|_,_| FsFr::default(), &FsKZGSettings::default());
        println!("Proved row-based FRIDA with {} rows", nrows);

        // 4) Verify
        let success = scheme.verify(vec![], vec![], &pack, &|_,_| FsFr::default(), &FsKZGSettings::default());
        assert!(success, "Row-based FRIDA verification must pass");

        // 5) Size
        let size_metrics = scheme.size_metrics(&vec![], &vec![], &pack);
        println!("Row-based FRIDA total commit size: {}, total proof size: {}, data size: {}",
                 size_metrics.commit_size, size_metrics.proof_size, size_metrics.sharded_size);
    }
}
