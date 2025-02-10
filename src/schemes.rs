use bincode::de::Decoder;
use bincode::{BorrowDecode, Decode, Encode};
use kzg::{Fr, G1};
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;
use crate::network::SizeMetrics;

pub mod danktesting;
pub mod cuda_kzg4844_fast_danksharding;
pub mod eip_4844_var;
pub mod rust_kzg_eip4844;
pub mod das_fri;
pub mod das_stir;

pub trait DASScheme<ShardedData>: Send {
    fn prove(&self, input_data: &Vec<Vec<FsFr>>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> (Vec<FsG1>, Vec<FsG1>, ShardedData);
    fn verify(&self, commitments: Vec<FsG1>, proofs: Vec<FsG1>, sharded_data: &ShardedData,  challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool;
    fn size_metrics(&self, commitments: &Vec<FsG1>, proofs: &Vec<FsG1>, sharded_data: &ShardedData) -> SizeMetrics;
}