use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;

pub trait DASScheme {
    fn prove(&self, blobs: &Vec<Vec<FsFr>>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> (Vec<FsG1>, Vec<FsG1>);
    fn verify(&self, blobs: &Vec<Vec<FsFr>>, commitments: Vec<FsG1>, proofs: Vec<FsG1>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool;
}
