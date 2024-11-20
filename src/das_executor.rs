use std::env::set_current_dir;
use std::fs::File;
use std::io::Read;
use std::time::Instant;
use kzg::{FFTSettings, Fr, G1, G1Affine, G1Fp, G1GetFp, G1Mul, G2, KZGSettings, Poly};

use kzg::eip_4844::{bytes_of_uint64, hash, hash_to_bls_field, BYTES_PER_BLOB, BYTES_PER_FIELD_ELEMENT, CHALLENGE_INPUT_SIZE, FIAT_SHAMIR_PROTOCOL_DOMAIN, FIELD_ELEMENTS_PER_BLOB, TRUSTED_SETUP_PATH};

use rand::prelude::ThreadRng;
use rand::Rng;

use criterion::{Criterion, criterion_group, criterion_main};
use criterion::{BatchSize, BenchmarkId, Throughput};
// use fast_danksharding::{icicle_utils, point_from_xy1_be_limbs};
// use fast_danksharding::icicle_utils::field::BaseField;
use kzg::eip_4844::{blob_to_kzg_commitment_rust, bytes_to_blob, compute_blob_kzg_proof_rust, compute_kzg_proof_rust, load_trusted_setup_rust, load_trusted_setup_string, verify_blob_kzg_proof_batch_rust, verify_blob_kzg_proof_rust, verify_kzg_proof_rust};
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;
use crate::schemes::DASScheme;

pub fn bench_testing(
    das_scheme: &dyn DASScheme
) {
    set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    let ts = load_trusted_setup_filename_rust(TRUSTED_SETUP_PATH).unwrap();
    let mut rng = rand::thread_rng();
    const MAX_COUNTS: &[usize] = &[2, 4, 8, 16, 32, 64, 128, 256]; // Test different MAX_COUNT values
    const NUM_TRIES: usize = 1; // Number of tries for each MAX_COUNT, set to 1 for testing

    // Prepare to collect results
    let mut results = Vec::new();

    for &max_count in MAX_COUNTS {
        let mut total_time = 0.0;

        for _ in 0..NUM_TRIES {
            // Measure time
            let start = Instant::now();

            // Generate blobs and test proof and verification
            let blobs: Vec<Vec<FsFr>> = (0..max_count)
                .map(|_| {
                    let blob_bytes = generate_random_blob_bytes(&mut rng);
                    let mut blob = bytes_to_blob(&blob_bytes).unwrap();
                    blob
                })
                .collect();

            let (commitments, proofs) = das_scheme.prove(&blobs, &compute_challenge, &ts);
            let verified = das_scheme.verify(&blobs, commitments, proofs, &compute_challenge, &ts);

            assert!(verified);

            // Stop the timer
            let duration = start.elapsed().as_secs_f64();
            total_time += duration;

            println!("Blobs: {}, Duration: {:.6}s", blobs.len(), duration);
        }

        // Average time for this MAX_COUNT
        let avg_time = total_time / NUM_TRIES as f64;
        results.push((max_count, avg_time));
    }

    // Output results in LaTeX-compatible format
    println!("LATeX Plot Data:");
    println!("MAX_COUNT AVG_TIME");
    for (max_count, avg_time) in results {
        println!("({}, {:.6})", max_count, avg_time);
    }
}

fn u64_to_u32(input: [u64; 6]) -> [u32; 12] {
    input
        .iter()
        .flat_map(|&val| [(val >> 32) as u32, (val & 0xFFFFFFFF) as u32])
        .collect::<Vec<u32>>()
        .try_into()
        .unwrap()
}

pub fn generate_random_blob_bytes(rng: &mut ThreadRng) -> [u8; BYTES_PER_BLOB] {
    let mut arr = [0u8; BYTES_PER_BLOB];
    rng.fill(&mut arr[..]);
    // Ensure that the blob is canonical by ensuring that
    // each field element contained in the blob is < BLS_MODULUS
    for i in 0..FIELD_ELEMENTS_PER_BLOB {
        arr[i * BYTES_PER_FIELD_ELEMENT] = 0;
    }
    arr
}

pub fn generate_random_field_element_bytes(rng: &mut ThreadRng) -> [u8; BYTES_PER_FIELD_ELEMENT] {
    let mut arr = [0u8; BYTES_PER_FIELD_ELEMENT];
    rng.fill(&mut arr[..]);
    // Ensure that the field element is canonical, i.e. < BLS_MODULUS
    arr[0] = 0;
    arr
}

pub fn load_trusted_setup_filename_rust(filepath: &str) -> Result<FsKZGSettings, String> {
    let mut file = File::open(filepath).map_err(|_| "Unable to open file".to_string())?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|_| "Unable to read file".to_string())?;

    let (g1_bytes, g2_bytes) = load_trusted_setup_string(&contents)?;
    load_trusted_setup_rust(g1_bytes.as_slice(), g2_bytes.as_slice())
}

fn compute_challenge<TFr: Fr, TG1: G1>(blob: &[TFr], commitment: &TG1) -> TFr {
    let mut bytes: Vec<u8> = vec![0; CHALLENGE_INPUT_SIZE];

    // Copy domain separator
    bytes[..16].copy_from_slice(&FIAT_SHAMIR_PROTOCOL_DOMAIN);
    // Set all other bytes of this 16-byte (big-endian) field to zero
    bytes_of_uint64(&mut bytes[16..24], 0);
    bytes_of_uint64(&mut bytes[24..32], FIELD_ELEMENTS_PER_BLOB as u64);

    for (i, field) in blob.iter().enumerate() {
        let v = field.to_bytes();
        let size = (32 + i * BYTES_PER_FIELD_ELEMENT)..(32 + (i + 1) * BYTES_PER_FIELD_ELEMENT);

        bytes[size].copy_from_slice(&v);
    }

    // Copy commitment
    let v = commitment.to_bytes();
    for i in 0..v.len() {
        bytes[32 + BYTES_PER_BLOB + i] = v[i];
    }

    // Now let's create the challenge!
    let eval_challenge = hash(&bytes);
    hash_to_bls_field(&eval_challenge)
}