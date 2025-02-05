use bincode::de::Decoder;
use bincode::{BorrowDecode, Decode, Encode};
use kzg::{Fr, G1};
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;

pub mod danktesting;
pub mod cuda_kzg4844_fast_danksharding;
pub mod eip_4844_var;
pub mod rust_kzg_eip4844;
pub mod das_fri;

pub trait DASScheme<ShardedData>: Send {
    fn prove(&self, input_data: &Vec<Vec<FsFr>>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> (Vec<FsG1>, Vec<FsG1>, ShardedData);
    fn verify(&self, sharded_data: &ShardedData, commitments: Vec<FsG1>, proofs: Vec<FsG1>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool;
    fn bytes_in_sharded_data(&self, sharded_data: &ShardedData) -> usize;
}