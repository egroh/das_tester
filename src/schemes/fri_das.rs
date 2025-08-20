use bincode::{
    error::{DecodeError, EncodeError},
    Decode, Encode,
};
use kzg::Fr;
use rand::SeedableRng;
use std::collections::HashMap;
use std::iter::Sum;
use std::ops::Add;
use std::time::Instant;
use rust_eth_kzg::constants::BYTES_PER_FIELD_ELEMENT;
use stir::ark_crypto_primitives::merkle_tree::Config as ArkMerkleConfig;
use stir::ark_ff::{PrimeField, Zero};
use stir::ark_poly::{univariate::DensePolynomial, DenseUVPolynomial, Polynomial};
use stir::ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use stir::crypto::{
    fields,
    fs::blake3::{default_fs_config, Blake3Config, Sponge as StirSponge},
    merkle_tree::sha3 as stir_merkle_sha3,
    merkle_tree::sha3::MerkleTreeParams as StirSha3MerkleParams,
};
use stir::fri::common::Proof as FriStirProof;
use stir::fri::prover::FriProver as FriProverType;
use stir::fri::verifier::FriVerifier as FRIVerifierType;
use stir::ldt::{CommitmentTrait, WitnessTrait};
use stir::ldt::{Prover, Verifier};
use stir::parameters::{Parameters as StirParameters, SoundnessType};

use crate::das_executor::DataFraction;
use crate::network::SizeMetrics;
use crate::schemes::DASScheme;
use rust_kzg_blst::types::{fr::FsFr, g1::FsG1, kzg_settings::FsKZGSettings};
use stir::ark_crypto_primitives::merkle_tree::RangeProof;

// Type Aliases
pub type F = fields::Field256;
pub type CurrentMerkleConfig = StirSha3MerkleParams<F>;
pub type CurrentSponge = StirSponge;

// --- FRIGeneralProofPack Definition ---
/// Represents a generalized proof package for an IOPP-based Data Availability Sampling scheme,
/// functioning as an Erasure Code Commitment (ECC) as defined in the FRIDA paper.
///
/// This structure encapsulates all the necessary components for a DAS scheme built from an
/// Interactive Oracle Proof of Proximity (IOPP) like FRI or STIR. It is "general" because
/// the `StirLibProof` type parameter allows it to hold a proof from either protocol.
///
/// ### FRIDA Framework Correlation:
/// - **Commitment (`com`):** The `master_commitment_root` serves as the primary commitment. It is the
///   Merkle root of the erasure-coded data (the polynomial evaluations).
/// - **Encoding (`π`):** The encoding is formed by the `sampled_leaves_data` (Merkle leaves) paired
///   with their corresponding `merkle_range_proof_for_sampled_leaves` (openings).
/// - **Code-Binding:** The `full_fri_proof` is the IOPP proof that attests to the low-degree nature
///   of the data committed to by `master_commitment_root`. This ensures that all openings are
///   consistent with a single valid Reed-Solomon codeword, providing the code-binding property
///   essential for DAS consistency.
/// - **Position-Binding:** The security of the Merkle tree, verified via `merkle_range_proof_for_sampled_leaves`,
///   ensures that a commitment at a specific position cannot be opened to two different values.
#[derive(Clone)]
pub struct FRIGeneralProofPack<StirLibProof> {
    /// The root commitment (Merkle root) of the polynomial's evaluations.
    pub master_commitment_root: <CurrentMerkleConfig as ArkMerkleConfig>::InnerDigest,
    /// The full FRI proof of low-degree for the polynomial committed to by `master_commitment_root`.
    /// This is crucial for ensuring the algebraic structure required for erasure coding.
    /// It's included in both full and fractional packages for comprehensive verification.
    pub full_fri_proof: Option<StirLibProof>,
    /// Coefficients of the polynomial.
    /// For a "full" package, this contains all coefficients of the original input polynomial `poly`.
    /// For a "fractional" package, this contains a prefix of `poly`'s coefficients,
    /// corresponding to the data covered by the sampled leaves. This is primarily for
    /// informational purposes or potential partial coefficient recovery, as DAS verification
    /// typically relies on the `sampled_leaves_data`.
    pub polynomial_coefficients: DensePolynomial<F>,
    /// For a "fractional" or "full" package providing leaf data:
    /// Indices of the Merkle tree *leaves* that were selected.
    /// For a full package, this will be all leaf indices (0..N-1).
    /// For a fractional package, this will be a contiguous prefix (0..k-1).
    pub sampled_leaf_indices: Option<Vec<usize>>,
    /// For a "fractional" or "full" package providing leaf data:
    /// The actual data of the selected Merkle tree leaves. Each `Vec<F>` is one leaf,
    /// containing `fri_folding_factor` field elements. These are the "shares" in DAS.
    /// For a full package, this contains all leaves.
    pub sampled_leaves_data: Option<Vec<Vec<F>>>,
    /// The combined Merkle multi-proof for the `sampled_leaf_indices` against the `master_commitment_root`.
    /// For a full package, this proves all leaves. For a fractional package, it proves the sampled subset.
    pub merkle_range_proof_for_sampled_leaves: Option<RangeProof<CurrentMerkleConfig>>,
    /// FRI parameters used for this proof. Needed by the verifier.
    pub stir_fri_params: StirParameters<F, CurrentMerkleConfig, CurrentSponge>,
}

pub type FRIProofPack = FRIGeneralProofPack<FriStirProof<F, CurrentMerkleConfig>>;
pub type FriProverS = FriProverType<F, CurrentMerkleConfig, CurrentSponge>;
pub type FriVerifierS = FRIVerifierType<F, CurrentMerkleConfig, CurrentSponge>;

// --- Serialization Helpers for Option<T> ---
pub fn encode_optional_ark<T: CanonicalSerialize, E: bincode::enc::Encoder>(
    opt: &Option<T>,
    encoder: &mut E,
    error_msg: &'static str,
) -> Result<(), EncodeError> {
    match opt {
        Some(value) => {
            true.encode(encoder)?;
            let mut bytes = Vec::new();
            value
                .serialize_compressed(&mut bytes)
                .map_err(|e| EncodeError::OtherString(format!("{}: {}", error_msg, e)))?;
            bytes.encode(encoder)?;
        }
        None => {
            false.encode(encoder)?;
        }
    }
    Ok(())
}

pub fn decode_optional_ark<T: CanonicalDeserialize, D: bincode::de::Decoder>(
    decoder: &mut D,
    error_msg: &'static str,
) -> Result<Option<T>, DecodeError> {
    if bool::decode(decoder)? {
        let bytes: Vec<u8> = Decode::decode(decoder)?;
        T::deserialize_compressed(&bytes[..])
            .map_err(|e| DecodeError::OtherString(format!("{}: {}", error_msg, e)))
            .map(Some)
    } else {
        Ok(None)
    }
}

// --- Serialization for FRIProofPack ---

// Helper for Option<T> where T: CanonicalSerialize
pub fn encode_optional_vec_vec_f<T: CanonicalSerialize, E: bincode::enc::Encoder>(
    opt: &Option<T>,
    encoder: &mut E,
    error_msg: &'static str,
) -> Result<(), EncodeError> {
    match opt {
        Some(value) => {
            true.encode(encoder)?;
            let mut bytes = Vec::new();
            value
                .serialize_compressed(&mut bytes)
                .map_err(|_| EncodeError::OtherString(error_msg.into()))?;
            bytes.encode(encoder)?;
        }
        None => {
            false.encode(encoder)?; // No value
        }
    }
    Ok(())
}

pub fn decode_optional_vec_vec_f<T: CanonicalDeserialize, D: bincode::de::Decoder>(
    decoder: &mut D,
    error_msg: &'static str,
) -> Result<Option<T>, DecodeError> {
    if bool::decode(decoder)? {
        let bytes: Vec<u8> = Decode::decode(decoder)?;
        T::deserialize_compressed(&bytes[..])
            .map_err(|_| DecodeError::OtherString(error_msg.into()))
            .map(Some)
    } else {
        Ok(None)
    }
}

impl<StirLibProof: CanonicalSerialize> Encode for FRIGeneralProofPack<StirLibProof> {
    fn encode<E: bincode::enc::Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        // master_commitment_root
        let mut root_bytes = Vec::new();
        self.master_commitment_root
            .serialize_compressed(&mut root_bytes)
            .map_err(|_| {
                EncodeError::OtherString("Master commitment root serialization failed".into())
            })?;
        root_bytes.encode(encoder)?;

        encode_optional_ark(
            &self.full_fri_proof,
            encoder,
            "Full FRI proof serialization failed",
        )?;

        // polynomial_coefficients
        let mut poly_bytes = Vec::new();
        self.polynomial_coefficients
            .serialize_compressed(&mut poly_bytes)
            .map_err(|e| {
                EncodeError::OtherString(format!("Polynomial serialization failed: {}", e))
            })?;
        poly_bytes.encode(encoder)?;

        self.sampled_leaf_indices.encode(encoder)?;
        encode_optional_vec_vec_f(
            &self.sampled_leaves_data,
            encoder,
            "Merkle leaves serialization failed",
        )?;
        encode_optional_ark(
            &self.merkle_range_proof_for_sampled_leaves,
            encoder,
            "Merkle multi-proof serialization failed",
        )?;

        self.stir_fri_params.encode(encoder)?;
        Ok(())
    }
}

// Guard-let-else macro for cleaner Option unwrapping in verify
macro_rules! guard_let_else {
    ($let_pat:pat = $expr:expr, $else_expr:expr) => {
        let $let_pat = $expr else { $else_expr };
    };
}
impl<Context, StirLibProof: CanonicalDeserialize> Decode<Context>
    for FRIGeneralProofPack<StirLibProof>
{
    fn decode<D: bincode::de::Decoder<Context = Context>>(
        decoder: &mut D,
    ) -> Result<Self, DecodeError> {
        // master_commitment_root
        let root_bytes: Vec<u8> = Decode::decode(decoder)?;
        let master_commitment_root =
            <CurrentMerkleConfig as ArkMerkleConfig>::InnerDigest::deserialize_compressed(
                &root_bytes[..],
            )
            .map_err(|_| {
                DecodeError::OtherString("Master commitment root deserialization failed".into())
            })?;

        let full_fri_proof = decode_optional_ark(decoder, "Full FRI proof deserialization failed")?;

        let poly_bytes: Vec<u8> = Decode::decode(decoder)?;
        let polynomial_coefficients = DensePolynomial::<F>::deserialize_compressed(&poly_bytes[..])
            .map_err(|_| {
                DecodeError::OtherString("Polynomial coefficients deserialization failed".into())
            })?;

        // sampled_leaf_indices
        let sampled_leaf_indices: Option<Vec<usize>> = Decode::decode(decoder)?;
        let sampled_leaves_data =
            decode_optional_vec_vec_f(decoder, "Merkle leaves deserialization failed")?;
        let merkle_multi_proof_for_sampled_leaves =
            decode_optional_ark(decoder, "Merkle multi-proof deserialization failed")?;

        let stir_fri_params: StirParameters<F, CurrentMerkleConfig, CurrentSponge> =
            Decode::decode(decoder)?;

        Ok(Self {
            master_commitment_root,
            full_fri_proof,
            polynomial_coefficients,
            sampled_leaf_indices,
            sampled_leaves_data,
            merkle_range_proof_for_sampled_leaves: merkle_multi_proof_for_sampled_leaves,
            stir_fri_params,
        })
    }
}

/// Implements DAS using a single global FRI proof for the entire dataset.
/// Erasure coding is achieved by FRI's domain expansion (`starting_rate`).
pub struct FRIScheme {
    security_level: usize,
    protocol_security_level: usize,
    starting_rate: usize, // Log2 of the desired expansion factor for FRI's evaluation domain
    fri_folding_factor: usize,
    fiat_shamir_config: Blake3Config,
}

impl FRIScheme {
    pub fn new() -> Self {
        FRIScheme {
            security_level: 120,          // Target cryptographic security level in bits
            protocol_security_level: 100, // Soundness error target for FRI protocol
            starting_rate: 2,             // For 4x expansion (1 << 2 = 4).
            fri_folding_factor: 8,        // Standard folding factor
            fiat_shamir_config: default_fs_config(),
        }
    }
}

/// Converts a 2D vector of `FsFr` into a single `DensePolynomial<F>` by flattening all elements.
pub fn convert_vec_to_polynomial_global(input_data: &Vec<Vec<FsFr>>) -> DensePolynomial<F> {
    let converted_coeffs: Vec<F> = input_data
        .iter()
        .flat_map(|inner_vec| inner_vec.iter())
        .map(|fr| convert_fr_to_field(fr))
        .collect();
    DensePolynomial::from_coefficients_vec(converted_coeffs)
}

/// Core proving logic that implements the `Com` (Commit) algorithm of the Erasure Code Commitment
/// scheme defined in the FRIDA paper.
///
/// This function takes a polynomial representing the original data and generates the full proof package,
/// which acts as the commitment and provides the necessary components for generating the DAS encoding.
///
/// ### Process Breakdown:
/// 1.  **Erasure Coding:** The input `poly` is evaluated over a larger domain. This is the erasure
///     coding step, transforming the data into a redundant format (a Reed-Solomon codeword).
/// 2.  **Commitment Generation:** A Merkle tree is constructed over the evaluations (the codeword).
///     The root of this tree becomes the `master_commitment_root`, which is the primary, succinct
///     commitment to the data. This corresponds to `Com` in the ECC scheme.
/// 3.  **IOPP Proof Generation:** An IOPP prover (either FRI or STIR, specified by `ProverImpl`) is
///     executed on the committed evaluations. This generates the `full_fri_proof`, which proves that
///     the committed data is indeed a low-degree polynomial (a valid codeword). This proof is essential
///     for ensuring the code-binding property of the ECC.
///
/// The function returns two packages: one representing the proof for the full dataset and another
/// for a requested fraction, which is used for sampling verification.
pub fn fri_core_prove<ProverImpl: Prover<F, CurrentMerkleConfig, CurrentSponge>>(
    poly: &DensePolynomial<F>,
    stir_fri_params: &StirParameters<F, CurrentMerkleConfig, CurrentSponge>,
    data_fraction: &DataFraction,
) -> (
    FRIGeneralProofPack<ProverImpl::Proof>,
    FRIGeneralProofPack<ProverImpl::Proof>,
    HashMap<String, f64>,
) {
    let mut metrics = HashMap::new();

    let prover_new_start = Instant::now();
    let prover = ProverImpl::new(stir_fri_params.clone());
    metrics.insert(
        "prover_new".to_string(),
        prover_new_start.elapsed().as_secs_f64(),
    );

    let commit_start = Instant::now();
    let (commitment, witness) = prover.commit(poly.clone());
    metrics.insert(
        "prover_commit".to_string(),
        commit_start.elapsed().as_secs_f64(),
    );

    let proof = prover.prove(witness.clone(), &mut metrics);

    let pack_construction_start = Instant::now();

    let total_merkle_leaves_full = witness.folded_evals().len();
    let all_leaf_indices_full: Vec<usize> = (0..total_merkle_leaves_full).collect();
    let merkle_range_proof_for_all_leaves = witness
        .merkle_tree()
        .generate_range_proof(0, total_merkle_leaves_full.saturating_sub(1))
        .expect("Merkle range proof generation failed");
    let full_data_package = FRIGeneralProofPack {
        master_commitment_root: commitment.root().clone(),
        full_fri_proof: Some(proof.clone()),
        polynomial_coefficients: poly.clone(),
        sampled_leaf_indices: Some(all_leaf_indices_full),
        sampled_leaves_data: Some(witness.folded_evals().clone()),
        merkle_range_proof_for_sampled_leaves: Some(merkle_range_proof_for_all_leaves),
        stir_fri_params: stir_fri_params.clone(),
    };

    // Calculate the actual size of a single Merkle leaf in bytes.
    // Each leaf contains 'fri_folding_factor' field elements, and each field element is BYTES_PER_FIELD_ELEMENT.
    let bytes_per_leaf = stir_fri_params.folding_factor * BYTES_PER_FIELD_ELEMENT;
    // Calculate the total size of all sharded data in bytes.
    let total_sharded_bytes = total_merkle_leaves_full * bytes_per_leaf;
    // Determine the number of bytes for the fractional sample based on the total sharded bytes.
    let num_fractional_bytes = data_fraction.calculate(total_sharded_bytes);

    // Convert the fractional byte count back to a number of leaves.
    // We round up to ensure that the requested byte amount is at least covered.
    let num_leaves_for_fraction = (num_fractional_bytes + bytes_per_leaf - 1) / bytes_per_leaf;
    // Ensure the number of leaves is within valid bounds (at least 1, and not more than total).
    let num_leaves_for_fraction = num_leaves_for_fraction
        .min(total_merkle_leaves_full)
        .max(1);
    let contiguous_leaf_indices_fractional: Vec<usize> = (0..num_leaves_for_fraction).collect();
    let mut sampled_leaves_data_fractional = Vec::with_capacity(num_leaves_for_fraction);
    for &leaf_idx in &contiguous_leaf_indices_fractional {
        sampled_leaves_data_fractional.push(witness.folded_evals()[leaf_idx].clone());
    }
    let merkle_range_proof_fractional = witness
        .merkle_tree()
        .generate_range_proof(0, num_leaves_for_fraction.saturating_sub(1))
        .expect("Merkle range proof generation failed");
    let num_coeffs_for_fractional_poly =
        (num_leaves_for_fraction * stir_fri_params.folding_factor).min(poly.coeffs().len());
    let fractional_poly_coeffs = DensePolynomial::from_coefficients_vec(
        poly.coeffs()
            .iter()
            .take(num_coeffs_for_fractional_poly)
            .cloned()
            .collect(),
    );
    let fractional_data_package = FRIGeneralProofPack {
        master_commitment_root: commitment.root().clone(),
        full_fri_proof: Some(proof),
        polynomial_coefficients: fractional_poly_coeffs,
        sampled_leaf_indices: Some(contiguous_leaf_indices_fractional),
        sampled_leaves_data: Some(sampled_leaves_data_fractional),
        merkle_range_proof_for_sampled_leaves: Some(merkle_range_proof_fractional),
        stir_fri_params: stir_fri_params.clone(),
    };

    metrics.insert(
        "pack_construction_time".to_string(),
        pack_construction_start.elapsed().as_secs_f64(),
    );

    (full_data_package, fractional_data_package, metrics)
}

/// Core verification logic that implements the `Ver` (Verify) algorithm of the Erasure Code
/// Commitment scheme from the FRIDA paper.
///
/// This function corresponds to the checks a light client would perform upon receiving a data sample.
/// It verifies the integrity and consistency of the provided data against the public commitment.
///
/// ### Verification Steps:
/// 1.  **Code-Binding Check:** It first verifies the `full_fri_proof` (the IOPP proof) against the
///     `master_commitment_root`. This step confirms that the commitment corresponds to a valid
///     codeword (a low-degree polynomial), ensuring the code-binding property. A failure here
///     implies the entire dataset is invalid.
/// 2.  **Position-Binding Check:** It then verifies the `merkle_range_proof_for_sampled_leaves` against
///     the same `master_commitment_root`. This confirms that the provided `sampled_leaves_data` are
///     authentic parts of the committed dataset, ensuring the position-binding property. A failure
///     here implies the specific sample is invalid or fraudulent.
///
/// A successful verification provides high confidence in the availability and integrity of the sampled data.
pub fn core_fri_verify<VerifierImpl: Verifier<F, CurrentMerkleConfig, CurrentSponge>>(
    sharded_data_pack: &FRIGeneralProofPack<VerifierImpl::Proof>,
) -> bool {
    guard_let_else!(Some(ref fri_proof) = sharded_data_pack.full_fri_proof, {
        eprintln!("Critical: Full FRI proof not present in package. Cannot verify low-degree property.");
        return false;
    });

    let verifier = VerifierImpl::new(sharded_data_pack.stir_fri_params.clone());
    let commitment_obj =
        VerifierImpl::Commitment::new(sharded_data_pack.master_commitment_root.clone());
    if !verifier.verify(&commitment_obj, fri_proof) {
        eprintln!("Full FRI proof verification failed.");
        return false;
    }

    if let (Some(leaves_data), Some(range_proof)) = (
        &sharded_data_pack.sampled_leaves_data,
        &sharded_data_pack.merkle_range_proof_for_sampled_leaves,
    ) {
        match range_proof.verify(
            &sharded_data_pack.stir_fri_params.two_to_one_params,
            &sharded_data_pack.stir_fri_params.leaf_hash_params,
            &sharded_data_pack.master_commitment_root,
            leaves_data,
        ) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("Merkle range proof failed");
                return false;
            }
            Err(e) => {
                eprintln!("Error in range-proof verify: {:?}", e);
                return false;
            }
        }
    }

    true
}

impl DASScheme<FRIProofPack> for FRIScheme {
    fn prove(
        &self,
        input_data: &Vec<Vec<FsFr>>,
        _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        _ts: &FsKZGSettings,
        data_fraction: &DataFraction,
    ) -> (
        Vec<FsG1>,
        Vec<FsG1>,
        FRIProofPack,
        Vec<FsG1>,
        Vec<FsG1>,
        FRIProofPack,
        HashMap<String, f64>,
    ) {
        let poly = convert_vec_to_polynomial_global(input_data);
        let num_coeffs = poly.coeffs().len();

        let mut degree_param_for_domain_constructor = num_coeffs;
        if !degree_param_for_domain_constructor.is_power_of_two() {
            let mut log_size = 0;
            while (1 << log_size) < degree_param_for_domain_constructor {
                log_size += 1;
            }
            degree_param_for_domain_constructor = 1 << log_size;
        }

        let actual_poly_degree = if poly.is_zero() { 0 } else { poly.degree() };
        let fri_params_stopping_degree = (actual_poly_degree + 1)
            .checked_div(1 << 6)
            .unwrap_or(1)
            .max(1);

        let (leaf_hash_params, two_to_one_params) = stir_merkle_sha3::default_config::<F>(
            &mut rand::rngs::StdRng::seed_from_u64(42),
            self.fri_folding_factor,
        );

        let stir_fri_params = StirParameters {
            security_level: self.security_level,
            protocol_security_level: self.protocol_security_level,
            starting_degree: degree_param_for_domain_constructor,
            stopping_degree: fri_params_stopping_degree,
            folding_factor: self.fri_folding_factor,
            starting_rate: self.starting_rate,
            soundness_type: SoundnessType::Conjecture,
            leaf_hash_params,
            two_to_one_params,
            fiat_shamir_config: self.fiat_shamir_config.clone(),
            _field: std::marker::PhantomData,
        };

        let (full_data_package, fractional_data_package, metrics) =
            fri_core_prove::<FriProverS>(&poly, &stir_fri_params, data_fraction);
        (
            Vec::new(),
            Vec::new(),
            full_data_package,
            Vec::new(),
            Vec::new(),
            fractional_data_package,
            metrics,
        )
    }

    fn verify(
        &self,
        _c: Vec<FsG1>,
        _p: Vec<FsG1>,
        pack: &FRIProofPack,
        _cf: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        _ts: &FsKZGSettings,
    ) -> bool {
        core_fri_verify::<FriVerifierS>(pack)
    }
    fn size_metrics(
        &self,
        _c: &Vec<FsG1>,
        _p: &Vec<FsG1>,
        full: &FRIProofPack,
        _fc: &Vec<FsG1>,
        _fp: &Vec<FsG1>,
        frac: &FRIProofPack,
    ) -> SizeMetrics {
        let full_sizes = calculate_single_global_pack_das_sizes(full);
        let frac_sizes = calculate_single_global_pack_das_sizes(frac);
        SizeMetrics::new(
            full_sizes.commitment_size,
            full_sizes.proof_elements_size,
            full_sizes.sharded_leaves_size,
            frac_sizes.commitment_size,
            frac_sizes.proof_elements_size,
            frac_sizes.sharded_leaves_size,
        )
    }
    fn name(&self) -> &'static str {
        "FRIScheme"
    }
}

/// Internal struct to hold calculated sizes for one FRIProofPack.
#[derive(Clone, Copy, Debug, Default)]
pub struct CalculatedGlobalPackSizes {
    pub commitment_size: usize,
    pub proof_elements_size: usize,
    pub sharded_leaves_size: usize,
}

// Addition trait (A + B)
impl Add for CalculatedGlobalPackSizes {
    type Output = Self;
    fn add(self, rhs: Self) -> Self::Output {
        Self {
            commitment_size: self.commitment_size + rhs.commitment_size,
            proof_elements_size: self.proof_elements_size + rhs.proof_elements_size,
            sharded_leaves_size: self.sharded_leaves_size + rhs.sharded_leaves_size,
        }
    }
}

// Sum trait (`iter.sum()`)
impl Sum for CalculatedGlobalPackSizes {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::default(), |acc, x| acc + x)
    }
}

/// Calculates DAS-relevant sizes for a single FRIProofPack.
pub fn calculate_single_global_pack_das_sizes<StirLibProof: CanonicalSerialize>(
    package: &FRIGeneralProofPack<StirLibProof>,
) -> CalculatedGlobalPackSizes {
    let mut root_bytes = Vec::new();
    package
        .master_commitment_root
        .serialize_compressed(&mut root_bytes)
        .unwrap();
    let commitment_size = root_bytes.len();

    let fri_proof_size = get_optional_ark_serialized_size(&package.full_fri_proof);
    let merkle_multi_proof_size =
        get_optional_ark_serialized_size(&package.merkle_range_proof_for_sampled_leaves);
    let proof_elements_size = fri_proof_size + merkle_multi_proof_size;

    let sharded_leaves_size = get_leaves_data_ark_serialized_size(&package.sampled_leaves_data);

    CalculatedGlobalPackSizes {
        commitment_size,
        proof_elements_size,
        sharded_leaves_size,
    }
}

/// Converts a single `FsFr` (from rust_kzg_blst) to an arkworks field element `F`.
pub fn convert_fr_to_field<F: PrimeField>(fr: &FsFr) -> F {
    let bytes = fr.to_bytes(); // Assumes FsFr::to_bytes() returns [u8; 32] or similar
    F::from_le_bytes_mod_order(&bytes)
}

/// Helper to get the serialized size of an optional component that implements `CanonicalSerialize`.
pub fn get_optional_ark_serialized_size<T: CanonicalSerialize>(component: &Option<T>) -> usize {
    component.as_ref().map_or(0, |c| {
        let mut bytes = Vec::new();
        c.serialize_compressed(&mut bytes).unwrap_or_else(|e| {
            // In production, consider logging this error instead of panicking,
            // or make the function return Result<usize, SerializationError>.
            panic!("Serialization failed during size calculation: {:?}", e)
        });
        bytes.len()
    })
}

/// Helper to get the total serialized size of all field elements within an `Option<Vec<Vec<F>>>`.
/// This represents the size of the dispersible shares (Merkle leaves).
pub fn get_leaves_data_ark_serialized_size<F: PrimeField + CanonicalSerialize>(
    leaves_data: &Option<Vec<Vec<F>>>,
) -> usize {
    leaves_data.as_ref().map_or(0, |leaves_vec| {
        leaves_vec
            .iter()
            .flat_map(|leaf_content| {
                // leaf_content is Vec<F>
                leaf_content.iter().map(|fe| {
                    // fe is F
                    let mut fe_bytes = Vec::new();
                    fe.serialize_compressed(&mut fe_bytes).unwrap_or_else(|e| {
                        panic!(
                            "Field element serialization failed during size calculation: {:?}",
                            e
                        )
                    });
                    fe_bytes.len()
                })
            })
            .sum()
    })
}
