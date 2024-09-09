use std::iter::zip;
use criterion::{Criterion, criterion_group, criterion_main};
use criterion::{BatchSize, BenchmarkId, Throughput};
use kzg::{FFTSettings, Fr, G1, G1Affine, G1Fp, G1GetFp, G1Mul, G2, KZGSettings, Poly};
use kzg::eip_4844::{blob_to_kzg_commitment_rust, bytes_to_blob, compute_blob_kzg_proof_rust, compute_kzg_proof_rust, load_trusted_setup_rust, load_trusted_setup_string, verify_blob_kzg_proof_batch_rust, verify_blob_kzg_proof_rust, verify_kzg_proof_rust};


use rust_kzg_blst::types::{
    fft_settings::FsFFTSettings,
    fp::FsFp,
    fr::FsFr,
    g1::{FsG1, FsG1Affine},
    g2::FsG2,
    kzg_settings::FsKZGSettings,
    poly::FsPoly,
};
use crate::schemes::DASScheme;

pub struct RustKZG4844 {

}
impl DASScheme for RustKZG4844 {
    fn prove(&self, blobs: &Vec<Vec<FsFr>>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> (Vec<FsG1>, Vec<FsG1>) {

        let commitments: Vec<FsG1> = blobs
            .iter()
            .map(|blob| blob_to_kzg_commitment_rust(blob,ts).unwrap())
            .collect();

        // TODO actually use challenge_function

        let proofs: Vec<FsG1> = blobs
            .iter()
            .zip(commitments.iter())
            .map(|(blob, commitment)| compute_blob_kzg_proof_rust(blob, commitment, ts).unwrap())
            .collect();

        (commitments, proofs)
    }

    fn verify(&self, blobs: &Vec<Vec<FsFr>>, commitments: Vec<FsG1>, proofs: Vec<FsG1>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool {

        blobs.iter()
            .zip(commitments.iter().zip(proofs.iter()))
            .all(|(blob, (commitment, proof))| {
                verify_blob_kzg_proof_rust(blob, commitment, proof, ts).unwrap()
            })
    }
}