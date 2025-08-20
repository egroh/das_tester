use std::collections::HashMap;
use crate::das_executor::DataFraction;
use crate::network::SizeMetrics;
use crate::schemes::kzg_eth::{KZG7594Eth, KZG7594EthProofPack};
use crate::schemes::fri_das::{FRIProofPack, FRIScheme};
use crate::schemes::fri_row_das::{FRIAggregatedProofPack, FRIRowScheme};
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
pub mod kzg_icicle;
pub mod kzg_rust;
pub mod stir_das;

pub static STIRSCHEME_FACTORY: fn() -> Box<dyn DASScheme<STIRProofPack>> =
    || Box::new(STIRScheme::new());
pub static FRISCHEME_FACTORY: fn() -> Box<dyn DASScheme<FRIProofPack>> =
    || Box::new(FRIScheme::new());
pub static FRIROWSCHEME_FACTORY: fn() -> Box<dyn DASScheme<FRIAggregatedProofPack>> =
    || Box::new(FRIRowScheme::new());
pub static KZG4844ICICLE_FACTORY: fn() -> Box<dyn DASScheme<FsFrShardedBlobs>> =
    || Box::new(KZG4844ICICLE {});
pub static KZG4844RUST_FACTORY: fn() -> Box<dyn DASScheme<FsFrShardedBlobs>> =
    || Box::new(KZG4844Rust {});

pub static KZG7594ETH_FACTORY: fn() -> Box<dyn DASScheme<KZG7594EthProofPack>> =
    || Box::new(KZG7594Eth::new());

pub trait DASScheme<ShardedData>: Send + Sync {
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
    fn verify(
        &self,
        commitments: Vec<FsG1>,
        proofs: Vec<FsG1>,
        sharded_data: &ShardedData,
        challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        ts: &FsKZGSettings,
    ) -> bool;
    fn size_metrics(
        &self,
        commitments: &Vec<FsG1>,
        proofs: &Vec<FsG1>,
        sharded_data: &ShardedData,
        fraction_commitments: &Vec<FsG1>,
        fraction_proofs: &Vec<FsG1>,
        fraction_sharded_data: &ShardedData,
    ) -> SizeMetrics;
    fn name(&self) -> &'static str;
}
