use bincode::de::Decoder;
use bincode::{BorrowDecode, Decode, Encode};
use kzg::{Fr, G1};
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;

pub mod danktesting;
pub mod dankertesting;
pub mod eip_4844_var;
pub mod rust_kzg_eip4844;
pub mod das_fri;

pub trait DASScheme {
    fn prove(&self, blobs: &Vec<Vec<FsFr>>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> (Vec<FsG1>, Vec<FsG1>);
    fn verify(&self, blobs: &Vec<Vec<FsFr>>, commitments: Vec<FsG1>, proofs: Vec<FsG1>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool;
}