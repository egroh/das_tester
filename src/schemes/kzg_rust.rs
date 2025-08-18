use crate::das_executor::DataFraction;
use crate::network::SizeMetrics;
use crate::schemes::eip_4844_var::{blob_to_kzg_commitment_rust, compute_blob_kzg_proof_rust, verify_blob_kzg_proof_rust, BYTES_PER_FIELD_ELEMENT, BYTES_PER_G1, FSFR_PER_PROOF};
use crate::schemes::DASScheme;
use bincode::{Decode, Encode};
use kzg::{FFTSettings, Fr, DAS};
use rust_kzg_blst::types::{
    fft_settings::FsFFTSettings,
    fr::FsFr,
    g1::FsG1,
    kzg_settings::FsKZGSettings
    ,
};
use std::collections::HashMap;
use stir::ark_std::iterable::Iterable;

pub struct KZG4844Rust {}
impl DASScheme<FsFrShardedBlobs> for KZG4844Rust {
    fn prove(&self, input_data: &Vec<Vec<FsFr>>, _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings, data_fraction: &DataFraction) -> (Vec<FsG1>, Vec<FsG1>, FsFrShardedBlobs, Vec<FsG1>, Vec<FsG1>, FsFrShardedBlobs, HashMap<String, f64>) {

        // 1) expand and chunk
        let ext_blobs = tensor_expansion(input_data);
        let chunks: Vec<Vec<FsFr>> = ext_blobs
            .iter()
            .flat_map(|blob| {
                debug_assert!(blob.len() % FSFR_PER_PROOF == 0);
                let n = blob.len() / FSFR_PER_PROOF;
                (0..n).map(move |i| {
                    let start = i * FSFR_PER_PROOF;
                    blob[start..start + FSFR_PER_PROOF].to_vec()
                })
            })
            .collect();

        // 2) commit & proof once
        let commitments: Vec<FsG1> = chunks
            .iter()
            .map(|c| blob_to_kzg_commitment_rust(c, ts).unwrap())
            .collect();
        let proofs: Vec<FsG1> = chunks
            .iter()
            .zip(commitments.iter())
            .map(|(c, cm)| compute_blob_kzg_proof_rust(c, cm, ts).unwrap())
            .collect();

        // 3) select the first n FsFr, rounded up to FSFR_PER_PROOF
        let frac_bytes = data_fraction.calculate(ext_blobs.len() * ext_blobs[0].len() * BYTES_PER_FIELD_ELEMENT, );
        let fsfr_needed = (frac_bytes + BYTES_PER_FIELD_ELEMENT - 1) / BYTES_PER_FIELD_ELEMENT;
        let end_idx = ((fsfr_needed + FSFR_PER_PROOF - 1) / FSFR_PER_PROOF).min(chunks.len());

        let fraction_commitments = commitments[0..end_idx].to_vec();
        let fraction_proofs = proofs[0..end_idx].to_vec();
        let fraction_blobs = chunks[0..end_idx].to_vec();

        (
            commitments,
            proofs,
            FsFrShardedBlobs { content: ext_blobs },
            fraction_commitments,
            fraction_proofs,
            FsFrShardedBlobs { content: fraction_blobs },
            HashMap::new(),
        )
    }

    fn verify(&self, commitments: Vec<FsG1>, proofs: Vec<FsG1>, blobs: &FsFrShardedBlobs,  challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool {
        verify(commitments, proofs, &blobs.content, challenge_function, ts)
    }

    fn size_metrics(&self, commitments: &Vec<FsG1>, proofs: &Vec<FsG1>, sharded_data: &FsFrShardedBlobs, fraction_commitments: &Vec<FsG1>, fraction_proofs: &Vec<FsG1>, fraction_sharded_data: &FsFrShardedBlobs) -> SizeMetrics {
        size_metrics(commitments, proofs, sharded_data, fraction_commitments, fraction_proofs, fraction_sharded_data)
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

pub fn size_metrics(commitments: &Vec<FsG1>, proofs: &Vec<FsG1>, sharded_data: &FsFrShardedBlobs, fraction_commitments: &Vec<FsG1>, fraction_proofs: &Vec<FsG1>, fraction_sharded_data: &FsFrShardedBlobs) -> SizeMetrics {
    // Assume uniform length of second vectors in sharded_data
    SizeMetrics::new(commitments.len() * BYTES_PER_G1, proofs.len() * BYTES_PER_G1, sharded_data.content.len() * sharded_data.content[0].len() * BYTES_PER_FIELD_ELEMENT,
                     fraction_commitments.len() * BYTES_PER_G1, fraction_proofs.len() * BYTES_PER_G1, fraction_sharded_data.content.len() * fraction_sharded_data.content[0].len() * BYTES_PER_FIELD_ELEMENT)
}

#[derive(Clone)]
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

impl<Context> Decode<Context> for FsFrShardedBlobs {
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

pub fn tensor_expansion(blobs: &Vec<Vec<FsFr>>) -> Vec<Vec<FsFr>> {
    let n_rows = blobs.len();
    let n_cols = blobs[0].len();
    let row_fft = FsFFTSettings::new(n_cols.ilog2() as usize + 1).unwrap();
    let col_fft = FsFFTSettings::new(n_rows.ilog2() as usize + 1).unwrap();

    // Step 1: Row-wise FFT (4096 => 8192)
    let mut ext_blobs: Vec<Vec<FsFr>> = blobs
        .iter()                              // borrow each row
        .map(|row| {
            // ① natural → bit-reversed
            let row_rev = bit_reversed_vec(row);

            // ② compute the missing odds (by value)
            let mut odds = row_fft
                .das_fft_extension(&row_rev)
                .unwrap();

            // ③ bit-reversed → natural
            bit_reverse_in_place(&mut odds);

            // ④ interleave evens and odds by value: clone the evens, take odds by move
            row.iter()
                .cloned()                    // FsFr, not &FsFr
                .zip(odds.into_iter())       // FsFr by value
                .flat_map(|(even, odd)| [even, odd])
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

    ext_blobs
}

/// Return `i` with its `bits` low-order bits reversed
#[inline]
fn bitrev(i: usize, bits: u32) -> usize {
    // `reverse_bits` exists for all integer types since Rust 1.37
    i.reverse_bits() >> (usize::BITS - bits)
}

/// In-place bit-reversal permutation (natural → bit-reversed or the other way round)
pub fn bit_reverse_in_place<T>(v: &mut [T]) {
    debug_assert!(v.len().is_power_of_two());
    let bits = v.len().trailing_zeros();
    for i in 0..v.len() {
        let j = bitrev(i, bits);
        if j > i {
            v.swap(i, j);
        }
    }
}

/// Return a *new* vector that is the bit-reversed permutation of `src`
pub fn bit_reversed_vec<T: Clone>(src: &[T]) -> Vec<T> {
    let mut out = src.to_vec();
    bit_reverse_in_place(&mut out);
    out
}
