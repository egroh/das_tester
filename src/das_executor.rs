use std::env::set_current_dir;
use std::fs::File;
use std::io::Read;
use kzg::{FFTSettings, Fr, G1, G1Affine, G1Fp, G1GetFp, G1Mul, G2, KZGSettings, Poly};

use kzg::eip_4844::{bytes_of_uint64, hash, hash_to_bls_field, BYTES_PER_BLOB, BYTES_PER_FIELD_ELEMENT, CHALLENGE_INPUT_SIZE, FIAT_SHAMIR_PROTOCOL_DOMAIN, FIELD_ELEMENTS_PER_BLOB, TRUSTED_SETUP_PATH};

use rand::prelude::ThreadRng;
use rand::{Rng, SeedableRng};

use criterion::{Criterion, criterion_group, criterion_main};
use criterion::{BatchSize, BenchmarkId, Throughput};
use fast_danksharding::{icicle_utils, point_from_xy1_be_limbs};
use fast_danksharding::icicle_utils::field::BaseField;
use kzg::eip_4844::{blob_to_kzg_commitment_rust, bytes_to_blob, compute_blob_kzg_proof_rust, compute_kzg_proof_rust, load_trusted_setup_rust, load_trusted_setup_string, verify_blob_kzg_proof_batch_rust, verify_blob_kzg_proof_rust, verify_kzg_proof_rust};
use rand::rngs::StdRng;
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;
use crate::schemes::DASScheme;

pub fn bench_testing(
    das_scheme: &dyn DASScheme
) {
    set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    let ts = load_trusted_setup_filename_rust(TRUSTED_SETUP_PATH).unwrap();
    let mut rng = StdRng::seed_from_u64(2);

    // const MAX_COUNT: usize = 256;

    const MAX_COUNT: usize = 4;

    // let blobs: Vec<Vec<TFr>> = (0..MAX_COUNT)
    //     .map(|_| {
    //         let blob_bytes = generate_random_blob_bytes(&mut rng);
    //         bytes_to_blob(&blob_bytes).unwrap()
    //     })
    //     .collect();

    // u32 => 4*u8

    let mut blobs: Vec<Vec<FsFr>> = (0..MAX_COUNT)
        .map(|_| {
            let blob_bytes = generate_random_blob_bytes(&mut rng);
            //TODO testing halving blob size for fft expansion later
            let mut blob = bytes_to_blob(&blob_bytes).unwrap();
            //blob.truncate(FIELD_ELEMENTS_PER_BLOB/2);
            blob.truncate(8);
            blob
        })
        .collect();

    blobs[1][0] = blobs[0][1];

    let points1: Vec<icicle_utils::field::Point>  = ts.secret_g1.iter().map(|point| {
        icicle_utils::field::Point {
        x: BaseField {s: u64_to_u32(point.x().0.l)},
        y: BaseField {s: u64_to_u32(point.y().0.l)},
        z: BaseField {s: u64_to_u32(point.z().0.l)},
    }}).collect();

    let points2: Vec<icicle_utils::field::Point> = ts.secret_g1.iter().map(|point| {

        let bytes1 = u64_to_u32(point.x().0.l);
        let bytes2 = u64_to_u32(point.y().0.l);
        let mut bytes = Vec::with_capacity(bytes1.len() + bytes2.len());
        bytes.extend_from_slice(&bytes1);
        bytes.extend_from_slice(&bytes2);
        point_from_xy1_be_limbs(&bytes)
    }).collect();

    let p1 = points1[0];
    let p2 = points2[0];

    println!("abc");


    let (commitments, proofs) = das_scheme.prove(&blobs, &compute_challenge, &ts);

    let verified = das_scheme.verify(&blobs, commitments, proofs, &compute_challenge, &ts);

    assert!(verified);
}

fn u64_to_u32(input: [u64; 6]) -> [u32; 12] {
    input
        .iter()
        .flat_map(|&val| [(val >> 32) as u32, (val & 0xFFFFFFFF) as u32])
        .collect::<Vec<u32>>()
        .try_into()
        .unwrap()
}

pub fn generate_random_blob_bytes(rng: &mut StdRng) -> [u8; BYTES_PER_BLOB] {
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