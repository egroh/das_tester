use std::iter::zip;
use criterion::{Criterion, criterion_group, criterion_main};
use criterion::{BatchSize, BenchmarkId, Throughput};
use kzg::{FFTSettings, Fr, G1, G1Affine, G1Fp, G1GetFp, G1Mul, G2, KZGSettings, Poly, DAS};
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

        let n_rows = blobs.len();
        let n_cols = blobs[0].len();
        let row_fft = FsFFTSettings::new(n_cols.ilog2() as usize + 1).unwrap();
        let col_fft = FsFFTSettings::new(n_rows.ilog2() as usize + 1).unwrap();

        // Step 1: Row-wise FFT (4096 => 8192)
        let mut ext_blobs: Vec<Vec<FsFr>> = blobs
            .into_iter()
            .map(|row| {
                let odds = row_fft.das_fft_extension(&row).unwrap();
                row.into_iter()
                    .zip(odds.into_iter())
                    .flat_map(|(even, odd)| vec![even.clone(), odd]) // Interleave even and odd elements
                    .collect::<Vec<FsFr>>()
            })
            .collect();

        // Step 2: Column-wise FFT (256 => 512)

        // Push empty rows
        for _ in (0..n_rows) {
            ext_blobs.push(vec![FsFr::zero(); 2*n_cols])
        }

        // Temporary column vector
        let mut column_vector_tmp = vec![FsFr::zero(); n_rows];

        for i_col in (0..2*n_cols) {

            // Collect values in vector
            for i_row in (0..n_rows) {
                column_vector_tmp[i_row] = ext_blobs[i_row][i_col];
            }
            // Expand
            let exp_col = col_fft.das_fft_extension(&*column_vector_tmp).unwrap();
            // Iterate over column and write value in each row
            for i_row in (0..n_rows) {
                ext_blobs[n_rows + i_row][i_col] = exp_col[i_row];
            }
        }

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