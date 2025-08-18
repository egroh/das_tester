use stir::ark_poly::{DenseUVPolynomial, Polynomial};
use stir::crypto::fs::blake3::default_fs_config;

use stir::{
    crypto::{
        fs::blake3::Blake3Config,
        merkle_tree::sha3 as stir_merkle_sha3,
    },
    parameters::{Parameters as StirParameters, SoundnessType},
};

use crate::network::SizeMetrics;
use stir::ark_ff::Zero;
use stir::stir::common::Proof as StirProof;
use stir::stir::prover::StirProver as StirProverType;
use stir::stir::verifier::StirVerifier as StirVerifierType;

use crate::das_executor::DataFraction;
use crate::schemes::fri_das::{calculate_single_global_pack_das_sizes, core_fri_verify, fri_core_prove, CurrentMerkleConfig, CurrentSponge, FRIGeneralProofPack, F};
use crate::schemes::DASScheme;
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;
use std::collections::HashMap;
use stir::ark_std::test_rng;
pub type STIRProofPack = FRIGeneralProofPack<StirProof<F, CurrentMerkleConfig>>;
type StirProverS = StirProverType<F, CurrentMerkleConfig, CurrentSponge>;
type StirVerifierS = StirVerifierType<F, CurrentMerkleConfig, CurrentSponge>;

/// Implements a Data Availability Sampling (DAS) scheme based on the STIR protocol.
///
/// This scheme follows the same architectural pattern as `FRIScheme` but substitutes the
/// underlying FRI IOPP with STIR. As detailed in the STIR paper ("STIR: Reed-Solomon
/// Proximity Testing with Fewer Queries"), STIR is an optimization over FRI that achieves
/// a better rate by shifting the evaluation domain in each recursive step. This leads to
/// a lower query complexity and results in smaller overall proof sizes for the same security level.
///
/// The core DAS logic for commitment, proof generation, and verification is handled by the
/// generic `fri_core_prove` and `core_fri_verify` functions, for which documentation can be
/// found in `fri_das.rs`. This struct simply configures those functions to use the STIR
/// prover and verifier types.
pub struct STIRScheme {
    security_level: usize,
    protocol_security_level: usize,
    starting_rate: usize,
    fri_folding_factor: usize,
    fiat_shamir_config: Blake3Config,
}

impl STIRScheme {
    pub fn new() -> Self {
        let fri_folding_factor = 8;
        STIRScheme {
            security_level: 120,
            protocol_security_level: 100,
            starting_rate: 2,
            fri_folding_factor,
            fiat_shamir_config: default_fs_config(),
        }
    }
}
impl DASScheme<STIRProofPack> for STIRScheme {
    fn prove(
        &self,
        input_data: &Vec<Vec<FsFr>>,
        _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        _ts: &FsKZGSettings,
        data_fraction: &DataFraction,
    ) -> (
        Vec<FsG1>,
        Vec<FsG1>,
        STIRProofPack,
        Vec<FsG1>,
        Vec<FsG1>,
        STIRProofPack,
        HashMap<String, f64>,
    ) {
        let poly = crate::schemes::fri_das::convert_vec_to_polynomial_global(input_data);
        let num_coeffs = poly.coeffs().len();

        let mut degree_param_for_domain_constructor = num_coeffs;
        if !degree_param_for_domain_constructor.is_power_of_two() {
            let mut log_size = 0;
            while (1 << log_size) < degree_param_for_domain_constructor { log_size += 1; }
            degree_param_for_domain_constructor = 1 << log_size;
        }

        let actual_poly_degree = if poly.is_zero() { 0 } else { poly.degree() };
        let fri_params_stopping_degree = (actual_poly_degree + 1).checked_div(1 << 6).unwrap_or(1).max(1);

        let (leaf_hash_params, two_to_one_params) =
            stir_merkle_sha3::default_config::<F>(&mut test_rng(), self.fri_folding_factor);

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

        let (full_data_package, fractional_data_package, metrics) = fri_core_prove::<StirProverS>(&poly, &stir_fri_params, data_fraction);
        ( Vec::new(), Vec::new(), full_data_package, Vec::new(), Vec::new(), fractional_data_package, metrics )
    }

    fn verify(&self, _c: Vec<FsG1>, _p: Vec<FsG1>, pack: &STIRProofPack, _cf: &dyn Fn(&[FsFr], &FsG1) -> FsFr, _ts: &FsKZGSettings) -> bool {
        core_fri_verify::<StirVerifierS>(pack)
    }
    fn size_metrics(&self, _c: &Vec<FsG1>, _p: &Vec<FsG1>, full: &STIRProofPack, _fc: &Vec<FsG1>, _fp: &Vec<FsG1>, frac: &STIRProofPack) -> SizeMetrics {
        let full_sizes = calculate_single_global_pack_das_sizes(full);
        let frac_sizes = calculate_single_global_pack_das_sizes(frac);
        SizeMetrics::new( full_sizes.commitment_size, full_sizes.proof_elements_size, full_sizes.sharded_leaves_size, frac_sizes.commitment_size, frac_sizes.proof_elements_size, frac_sizes.sharded_leaves_size)
    }

    fn name(&self) -> &'static str {
        "STIRScheme"
    }
}