use crate::das_executor::DataFraction;
use crate::network::SizeMetrics;
use crate::schemes::fri_das::{calculate_single_global_pack_das_sizes, core_fri_verify, fri_core_prove, CalculatedGlobalPackSizes, FRIProofPack, FriProverS, FriVerifierS};
use crate::schemes::fri_das::{convert_fr_to_field, F};
use crate::schemes::DASScheme;
use bincode::{error::{DecodeError, EncodeError}, Decode, Encode};
use rust_kzg_blst::types::{fr::FsFr, g1::FsG1, kzg_settings::FsKZGSettings};
use std::collections::HashMap;
use stir::ark_poly::{univariate::DensePolynomial, DenseUVPolynomial};
use stir::ark_std::test_rng;
use stir::crypto::{
    fs::blake3::{default_fs_config, Blake3Config},
    merkle_tree::sha3 as stir_merkle_sha3,
};
use stir::parameters::{Parameters as StirParameters, SoundnessType};

// --- FRIRowScheme Structs ---

/// Aggregated proof pack for the `FRIRowScheme`.
#[derive(Clone)]
pub struct FRIAggregatedProofPack {
    pub row_proofs: Vec<FRIProofPack>,
}
// Manually implement Decode for FRIDAggregatedProofPack
impl<Context> Decode<Context> for FRIAggregatedProofPack {
    fn decode<D: bincode::de::Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let row_proofs: Vec<FRIProofPack> = Decode::decode(decoder)?;

        Ok(Self {
            row_proofs,
        })
    }
}

// If deriving Encode also causes issues, you'd implement it manually too:
impl Encode for FRIAggregatedProofPack {
    fn encode<E: bincode::enc::Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.row_proofs.encode(encoder)?; // Relies on Vec<T>'s Encode if T impls Encode
        Ok(())
    }
}

/// Implements a row-oriented Data Availability Sampling (DAS) scheme using FRI.
///
/// This scheme represents an architectural choice regarding data granularity. Instead of treating
/// the entire `n x m` data matrix as a single object (as in the global `FRIScheme`), this
/// implementation processes each of the `n` rows independently.
///
/// For each row, it performs the full DAS construction as described in `fri_das.rs`:
/// 1. The row is treated as the coefficients of a polynomial.
/// 2. The `fri_core_prove` function is called to generate a complete `FRIProofPack` for that row.
///    This includes a unique Merkle root commitment and a full FRI proof for that row's data.
///
/// The final output is a `FRIAggregatedProofPack` which contains a vector of `n` independent
/// proof packages. This structure allows for parallel proof generation and verification but results
/// in a larger total commitment size (`n` Merkle roots instead of one).
pub struct FRIRowScheme {
    pub security_level: usize,
    pub protocol_security_level: usize,
    pub starting_rate: usize, // Applied per row polynomial
    pub fri_folding_factor: usize,
    pub fiat_shamir_config: Blake3Config,
    // verifier_repetitions removed, should be handled by benchmark harness if needed
}

impl FRIRowScheme {
    pub fn new() -> Self {
        Self {
            security_level: 120, // Target cryptographic security level in bits
            protocol_security_level: 100, // Soundness error target for FRI protocol
            starting_rate: 2, // For 4x expansion (1 << 2 = 4).
            fri_folding_factor: 8, // Standard folding factor
            fiat_shamir_config: default_fs_config(),
        }
    }
}

/// Converts a 1D vector of `FsFr` (a single row) into a `DensePolynomial<F>`.
fn convert_vec_to_polynomial_1d(row_data: &[FsFr]) -> DensePolynomial<F> {
    let converted_coeffs: Vec<F> = row_data.iter().map(|fr| convert_fr_to_field(fr)).collect();
    DensePolynomial::from_coefficients_vec(converted_coeffs)
}

impl DASScheme<FRIAggregatedProofPack> for FRIRowScheme {
    fn prove(
        &self,
        input_data: &Vec<Vec<FsFr>>,
        _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        _ts: &FsKZGSettings,
        data_fraction: &DataFraction,
    ) -> (
        Vec<FsG1>, Vec<FsG1>, FRIAggregatedProofPack,
        Vec<FsG1>, Vec<FsG1>, FRIAggregatedProofPack,
        HashMap<String, f64>,
    ) {
        let num_coeffs_per_row = input_data[0].len();
        let mut degree_param_for_row_domain_constructor = num_coeffs_per_row;
        if !degree_param_for_row_domain_constructor.is_power_of_two() {
            let mut log_size = 0;
            while (1 << log_size) < degree_param_for_row_domain_constructor { log_size += 1; }
            degree_param_for_row_domain_constructor = 1 << log_size;
        }

        let actual_row_poly_degree = if num_coeffs_per_row == 0 { 0 } else { num_coeffs_per_row - 1};
        let fri_params_stopping_degree_per_row = (actual_row_poly_degree + 1)
            .checked_div(1 << 6).unwrap_or(1).max(1);

        let (leaf_hash_params, two_to_one_params) =
            stir_merkle_sha3::default_config::<F>(&mut test_rng(), self.fri_folding_factor);

        let stir_fri_params = StirParameters {
            security_level: self.security_level,
            protocol_security_level: self.protocol_security_level,
            starting_degree: degree_param_for_row_domain_constructor,
            stopping_degree: fri_params_stopping_degree_per_row,
            folding_factor: self.fri_folding_factor,
            starting_rate: self.starting_rate, // Applied to each row polynomial
            soundness_type: SoundnessType::Conjecture,
            leaf_hash_params,
            two_to_one_params,
            fiat_shamir_config: self.fiat_shamir_config.clone(),
            _field: std::marker::PhantomData,
        };

        let mut all_row_proofs_full = Vec::with_capacity(input_data.len());
        let mut all_row_proofs_fractional = Vec::with_capacity(input_data.len());

        for row_fsfr in input_data.iter() {
            let row_poly = convert_vec_to_polynomial_1d(row_fsfr);

            let (full_data_package, fractional_data_package, _) = fri_core_prove::<FriProverS>(&row_poly, &stir_fri_params, data_fraction);

            all_row_proofs_full.push(full_data_package);
            all_row_proofs_fractional.push(fractional_data_package);
        }

        let full_pack = FRIAggregatedProofPack {
            row_proofs: all_row_proofs_full,
        };

        let fractional_pack = FRIAggregatedProofPack {
            row_proofs: all_row_proofs_fractional,
        };

        (Vec::new(), Vec::new(), full_pack, Vec::new(), Vec::new(), fractional_pack, HashMap::new())
    }

    fn verify(
        &self,
        _commitments: Vec<FsG1>,
        _proofs: Vec<FsG1>,
        pack: &FRIAggregatedProofPack,
        _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        _ts: &FsKZGSettings,
    ) -> bool {

        for row_proof_pack in &pack.row_proofs {
            if !core_fri_verify::<FriVerifierS>(row_proof_pack) {
                eprintln!("Verification failed for one of the rows.");
                return false;
            }
        }
        true
    }

    fn size_metrics(
        &self,
        _commitments: &Vec<FsG1>,
        _proofs: &Vec<FsG1>,
        full_pack: &FRIAggregatedProofPack,
        _fraction_commitments: &Vec<FsG1>,
        _fraction_proofs: &Vec<FsG1>,
        fraction_pack: &FRIAggregatedProofPack,
    ) -> SizeMetrics {
        let full_sizes: CalculatedGlobalPackSizes = full_pack.row_proofs.iter().map(calculate_single_global_pack_das_sizes).sum();
        let frac_sizes: CalculatedGlobalPackSizes = fraction_pack.row_proofs.iter().map(calculate_single_global_pack_das_sizes).sum();
        SizeMetrics::new( full_sizes.commitment_size, full_sizes.proof_elements_size, full_sizes.sharded_leaves_size, frac_sizes.commitment_size, frac_sizes.proof_elements_size, frac_sizes.sharded_leaves_size)
    }

    fn name(&self) -> &'static str { "FRIRowScheme" }
}
