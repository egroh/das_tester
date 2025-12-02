use std::collections::HashMap;
use crate::das_executor::DataFraction;
use crate::network::SizeMetrics;
use crate::schemes::kzg_eth::{KZG7594Eth, KZG7594EthProofPack};
use crate::schemes::fri_das::{FRIProofPack, FRIScheme};
use crate::schemes::fri_row_das::{FRIAggregatedProofPack, FRIRowScheme};
#[cfg(feature = "cuda")]
use crate::schemes::kzg_icicle::KZG4844ICICLE;
use crate::schemes::kzg_rust::{FsFrShardedBlobs, KZG4844Rust};
use crate::schemes::stir_das::{STIRProofPack, STIRScheme};
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;

mod kzg_eth;
pub mod eip_4844_var;
pub mod fri_das;
pub mod fri_row_das;
#[cfg(feature = "cuda")]
pub mod kzg_icicle;
pub mod kzg_rust;
pub mod stir_das;

/// Factory for STIR scheme
pub static STIRSCHEME_FACTORY: fn() -> Box<dyn DASScheme<STIRProofPack>> =
    || Box::new(STIRScheme::new());
/// Factory for FRI scheme
pub static FRISCHEME_FACTORY: fn() -> Box<dyn DASScheme<FRIProofPack>> =
    || Box::new(FRIScheme::new());
/// Factory for FRI Row scheme
pub static FRIROWSCHEME_FACTORY: fn() -> Box<dyn DASScheme<FRIAggregatedProofPack>> =
    || Box::new(FRIRowScheme::new());
/// Factory for KZG 4844 ICICLE scheme
#[cfg(feature = "cuda")]
pub static KZG4844ICICLE_FACTORY: fn() -> Box<dyn DASScheme<FsFrShardedBlobs>> =
    || Box::new(KZG4844ICICLE {});
/// Factory for KZG 4844 Rust scheme
pub static KZG4844RUST_FACTORY: fn() -> Box<dyn DASScheme<FsFrShardedBlobs>> =
    || Box::new(KZG4844Rust {});

/// Factory for KZG 7594 ETH scheme
pub static KZG7594ETH_FACTORY: fn() -> Box<dyn DASScheme<KZG7594EthProofPack>> =
    || Box::new(KZG7594Eth::new());

/// Trait defining a Data Availability Sampling (DAS) scheme.
pub trait DASScheme<ShardedData>: Send + Sync {
    /// Generates proofs and commitments for the given data.
    ///
    /// # Arguments
    ///
    /// * `input_data` - The input data blobs.
    /// * `challenge_function` - Function to compute challenges.
    /// * `ts` - Trusted setup settings.
    /// * `data_fraction` - Fraction of data to be used.
    ///
    /// # Returns
    ///
    /// A tuple containing:
    /// - Commitments
    /// - Proofs
    /// - Sharded data
    /// - Fraction commitments
    /// - Fraction proofs
    /// - Fraction sharded data
    /// - Metrics map
    fn prove(
        &self,
        input_data: &Vec<Vec<FsFr>>,
        challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        ts: &FsKZGSettings,
        data_fraction: &DataFraction,
    ) -> (
        Vec<FsG1>,
        Vec<FsG1>,
        ShardedData,
        Vec<FsG1>,
        Vec<FsG1>,
        ShardedData,
        HashMap<String, f64>,
    );
    /// Verifies the proofs.
    ///
    /// # Arguments
    ///
    /// * `commitments` - The commitments to verify.
    /// * `proofs` - The proofs to verify.
    /// * `sharded_data` - The sharded data.
    /// * `challenge_function` - Function to compute challenges.
    /// * `ts` - Trusted setup settings.
    ///
    /// # Returns
    ///
    /// `true` if verification succeeds, `false` otherwise.
    fn verify(
        &self,
        commitments: Vec<FsG1>,
        proofs: Vec<FsG1>,
        sharded_data: &ShardedData,
        challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        ts: &FsKZGSettings,
    ) -> bool;
    /// Calculates size metrics for the scheme.
    ///
    /// # Arguments
    ///
    /// * `commitments` - Commitments.
    /// * `proofs` - Proofs.
    /// * `sharded_data` - Sharded data.
    /// * `fraction_commitments` - Fraction commitments.
    /// * `fraction_proofs` - Fraction proofs.
    /// * `fraction_sharded_data` - Fraction sharded data.
    ///
    /// # Returns
    ///
    /// `SizeMetrics` struct containing size information.
    fn size_metrics(
        &self,
        commitments: &Vec<FsG1>,
        proofs: &Vec<FsG1>,
        sharded_data: &ShardedData,
        fraction_commitments: &Vec<FsG1>,
        fraction_proofs: &Vec<FsG1>,
        fraction_sharded_data: &ShardedData,
    ) -> SizeMetrics;
    /// Returns the name of the scheme.
    fn name(&self) -> &'static str;
}
