use crate::schemes::eip_4844_var::{blob_to_kzg_commitment_rust, compute_blob_kzg_proof_rust, verify_blob_kzg_proof_rust, BYTES_PER_FIELD_ELEMENT, BYTES_PER_G1};
use bincode::{Decode, Encode};
use kzg::{FFTSettings, Fr, DAS};

use crate::schemes::DASScheme;
use rust_kzg_blst::types::{
    fft_settings::FsFFTSettings,
    fr::FsFr,
    g1::FsG1,
    kzg_settings::FsKZGSettings
    ,
};
use stir::ark_std::iterable::Iterable;
use crate::network::SizeMetrics;

pub struct KZG4844Rust {}
impl DASScheme<FsFrShardedBlobs> for KZG4844Rust {
    fn prove(&self, blobs: &Vec<Vec<FsFr>>, _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> (Vec<FsG1>, Vec<FsG1>, FsFrShardedBlobs) {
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
        for _ in 0..n_rows {
            ext_blobs.push(vec![FsFr::zero(); 2 * n_cols])
        }

        // Temporary column vector
        let mut column_vector_tmp = vec![FsFr::zero(); n_rows];

        for i_col in 0..2 * n_cols {

            // Collect values in vector
            for i_row in 0..n_rows {
                column_vector_tmp[i_row] = ext_blobs[i_row][i_col];
            }
            // Expand
            let exp_col = col_fft.das_fft_extension(&*column_vector_tmp).unwrap();
            // Iterate over column and write value in each row
            for i_row in 0..n_rows {
                ext_blobs[n_rows + i_row][i_col] = exp_col[i_row];
            }
        }

        let commitments: Vec<FsG1> = ext_blobs
            .iter()
            .map(|blob| blob_to_kzg_commitment_rust(blob, ts).unwrap())
            .collect();

        // TODO actually use challenge_function

        let proofs: Vec<FsG1> = ext_blobs
            .iter()
            .zip(commitments.iter())
            .map(|(blob, commitment)| compute_blob_kzg_proof_rust(blob, commitment, ts).unwrap())
            .collect();

        (commitments, proofs, FsFrShardedBlobs { content: ext_blobs})
    }
    fn verify(&self, commitments: Vec<FsG1>, proofs: Vec<FsG1>, blobs: &FsFrShardedBlobs,  challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool {
        verify(commitments, proofs, &blobs.content, challenge_function, ts)
    }

    fn size_metrics(&self, commitments: &Vec<FsG1>, proofs: &Vec<FsG1>, sharded_data: &FsFrShardedBlobs) -> SizeMetrics {
        size_metrics(commitments, proofs, sharded_data)
    }

    fn name(&self) -> &'static str {
        "KZG4844Rust"
    }
}
pub fn verify(commitments: Vec<FsG1>, proofs: Vec<FsG1>, blobs: &Vec<Vec<FsFr>>,  _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool {
    let mut result = true; // Start with true
    for (blob, (commitment, proof)) in blobs.iter().zip(commitments.iter().zip(proofs.iter())) {
        let is_valid = verify_blob_kzg_proof_rust(blob, commitment, proof, ts)
            .or::<bool>(Ok(false))
            .expect("This cannot happen");

        // Perform the logical AND with the result, ensuring all iterations run
        result &= is_valid;

        // Add a volatile write to prevent compiler optimizations
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
    result
}

pub(crate) fn size_metrics(commitments: &Vec<FsG1>, proofs: &Vec<FsG1>, sharded_data: &FsFrShardedBlobs) -> SizeMetrics {
    // Assume uniform length of second vectors in sharded_data
    SizeMetrics::new(commitments.len() * BYTES_PER_G1, proofs.len() * BYTES_PER_G1, sharded_data.content.len() * sharded_data.content[0].len() * BYTES_PER_FIELD_ELEMENT)
}

pub struct FsFrShardedBlobs {
    pub content: Vec<Vec<FsFr>>,
}

impl Encode for FsFrShardedBlobs {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E
    ) -> Result<(), bincode::error::EncodeError> {
        // Convert each FsFr into a fixed-size byte array
        let converted: Vec<Vec<[u8; BYTES_PER_FIELD_ELEMENT]>> = self
            .content
            .iter()
            .map(|inner_vec| {
                inner_vec
                    .iter()
                    .map(|fs_fr| fs_fr.to_bytes())
                    .collect()
            })
            .collect();

        // Now encode the 2D vector of bytes with bincode
        converted.encode(encoder)
    }
}

impl Decode for FsFrShardedBlobs {
    fn decode<D: bincode::de::Decoder>(
        decoder: &mut D
    ) -> Result<Self, bincode::error::DecodeError> {
        // Decode the 2D vector of byte arrays
        let raw: Vec<Vec<[u8; BYTES_PER_FIELD_ELEMENT]>> =
            Vec::<Vec<[u8; BYTES_PER_FIELD_ELEMENT]>>::decode(decoder)?;

        // Convert each [u8; N] back into FsFr
        let sharded_blobs: Vec<Vec<FsFr>> = raw
            .into_iter()
            .map(|inner_vec| {
                inner_vec
                    .into_iter()
                    .map(|bytes| {
                        // If FsFr::from_bytes can fail, handle it appropriately:
                        FsFr::from_bytes(&bytes).map_err(|err| {
                            bincode::error::DecodeError::OtherString(format!(
                                "Invalid FsFr bytes: {err:?}"
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Return the newly constructed MyBlobs
        Ok(Self { content: sharded_blobs })
    }
}

