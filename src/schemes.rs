use kzg::{Fr, G1};
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;
use crate::network::SizeMetrics;
use crate::schemes::fri_das::{FRIScheme, FRIProofPack};
use crate::schemes::frida::{FRIDAProofPack, FRIDAScheme};
use crate::schemes::kzg_icicle::KZG4844ICICLE;
use crate::schemes::kzg_rust::{FsFrShardedBlobs, KZG4844Rust};
use crate::schemes::stir_das::{STIRDASScheme, STIRProofPack};

pub mod kzg_icicle;
pub mod eip_4844_var;
pub mod kzg_rust;
pub mod fri_das;
pub mod stir_das;
pub mod frida;

pub static STIRSCHEME_FACTORY: fn() -> Box<dyn DASScheme<STIRProofPack>> = || Box::new(STIRDASScheme::new());
pub static FRISCHEME_FACTORY: fn() -> Box<dyn DASScheme<FRIProofPack>> = || Box::new(FRIScheme::new());
pub static FRIDASCHEME_FACTORY: fn() -> Box<dyn DASScheme<FRIDAProofPack>> = || Box::new(FRIDAScheme::new());
pub static KZG4844ICICLE_FACTORY: fn() -> Box<dyn DASScheme<FsFrShardedBlobs>> = || Box::new(KZG4844ICICLE {});
pub static KZG4844RUST_FACTORY: fn() -> Box<dyn DASScheme<FsFrShardedBlobs>> = || Box::new(KZG4844Rust {});

pub trait DASScheme<ShardedData>: Send {
    fn prove(&self, input_data: &Vec<Vec<FsFr>>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> (Vec<FsG1>, Vec<FsG1>, ShardedData);
    fn verify(&self, commitments: Vec<FsG1>, proofs: Vec<FsG1>, sharded_data: &ShardedData,  challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool;
    fn size_metrics(&self, commitments: &Vec<FsG1>, proofs: &Vec<FsG1>, sharded_data: &ShardedData) -> SizeMetrics;
    fn name(&self) -> &'static str;
}