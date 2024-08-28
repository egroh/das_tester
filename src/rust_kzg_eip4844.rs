use std::env::set_current_dir;
use std::fs::File;
use std::io::Read;

use criterion::{Criterion, criterion_group, criterion_main};
use criterion::{BatchSize, BenchmarkId, Throughput};
use fast_danksharding::{get_debug_data_scalar_vec, get_test_set_path};
use fast_danksharding::icicle_utils::field::SCALAR_LIMBS;
use fast_danksharding::utils::csv_be_to_u32_be_limbs;
use kzg::{FFTSettings, Fr, G1, G1Affine, G1Fp, G1GetFp, G1Mul, G2, KZGSettings, Poly};
use kzg::eip_4844::{blob_to_kzg_commitment_rust, bytes_to_blob, compute_blob_kzg_proof_rust, compute_kzg_proof_rust, load_trusted_setup_rust, load_trusted_setup_string, verify_blob_kzg_proof_batch_rust, verify_blob_kzg_proof_rust, verify_kzg_proof_rust};
use kzg::eip_4844::{
    BYTES_PER_BLOB, BYTES_PER_FIELD_ELEMENT,
    FIELD_ELEMENTS_PER_BLOB, TRUSTED_SETUP_PATH,
};

use fast_danksharding::icicle_utils::*;

use rand::prelude::ThreadRng;
use rand::Rng;
use rust_kzg_blst::types::{
    fft_settings::FsFFTSettings,
    fp::FsFp,
    fr::FsFr,
    g1::{FsG1, FsG1Affine},
    g2::FsG2,
    kzg_settings::FsKZGSettings,
    poly::FsPoly,
};

pub fn bench_eip_4844_(c: &mut Criterion) {
    bench_eip_4844::<FsFr, FsG1, FsG2, FsPoly, FsFFTSettings, FsKZGSettings, FsFp, FsG1Affine>(
        c,
        &load_trusted_setup_filename_rust,
        &blob_to_kzg_commitment_rust,
        &bytes_to_blob,
        &compute_kzg_proof_rust,
        &verify_kzg_proof_rust,
        &compute_blob_kzg_proof_rust,
        &verify_blob_kzg_proof_rust,
        &verify_blob_kzg_proof_batch_rust,
    );
}

#[allow(clippy::type_complexity)]
#[allow(clippy::too_many_arguments)]
pub fn bench_eip_4844<
    TFr: Fr,
    TG1: G1 + G1Mul<TFr> + G1GetFp<TG1Fp>,
    TG2: G2,
    TPoly: Poly<TFr>,
    TFFTSettings: FFTSettings<TFr>,
    TKZGSettings: KZGSettings<TFr, TG1, TG2, TFFTSettings, TPoly, TG1Fp, TG1Affine>,
    TG1Fp: G1Fp,
    TG1Affine: G1Affine<TG1, TG1Fp>,
>(
    c: &mut Criterion,
    load_trusted_setup: &dyn Fn(&str) -> Result<TKZGSettings, String>,
    blob_to_kzg_commitment: &dyn Fn(&[TFr], &TKZGSettings) -> Result<TG1, String>,
    bytes_to_blob: &dyn Fn(&[u8]) -> Result<Vec<TFr>, String>,
    compute_kzg_proof: &dyn Fn(&[TFr], &TFr, &TKZGSettings) -> Result<(TG1, TFr), String>,
    verify_kzg_proof: &dyn Fn(&TG1, &TFr, &TFr, &TG1, &TKZGSettings) -> Result<bool, String>,
    compute_blob_kzg_proof: &dyn Fn(&[TFr], &TG1, &TKZGSettings) -> Result<TG1, String>,
    verify_blob_kzg_proof: &dyn Fn(&[TFr], &TG1, &TG1, &TKZGSettings) -> Result<bool, String>,
    verify_blob_kzg_proof_batch: &dyn Fn(
        &[Vec<TFr>],
        &[TG1],
        &[TG1],
        &TKZGSettings,
    ) -> Result<bool, String>,
) {
    set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    let ts = load_trusted_setup(TRUSTED_SETUP_PATH).unwrap();
    let mut rng = rand::thread_rng();

    const MAX_COUNT: usize = 256;

    // let blobs: Vec<Vec<TFr>> = (0..MAX_COUNT)
    //     .map(|_| {
    //         let blob_bytes = generate_random_blob_bytes(&mut rng);
    //         bytes_to_blob(&blob_bytes).unwrap()
    //     })
    //     .collect();

    let limbs = csv_be_to_u32_be_limbs(
        &format!("{}{}", get_test_set_path(), "D_in.csv"),
        SCALAR_LIMBS,
    );
    // u32 => 4*u8
    assert_eq!(limbs.len(), MAX_COUNT * BYTES_PER_BLOB / 4);
    let mut raw_data = vec![0u8; MAX_COUNT * BYTES_PER_BLOB]; // Create an array with the correct size

    for (i, &value) in limbs.iter().enumerate() {
        let bytes = value.to_be_bytes(); // Convert each u32 to 4 bytes (big-endian)
        raw_data[i * 4..(i + 1) * 4].copy_from_slice(&bytes); // Copy the bytes into the output array
    }

    // let blobs: Vec<Vec<TFr>> = (0..MAX_COUNT)
    //     .map(|_| {
    //         let blob_bytes = generate_random_blob_bytes(&mut rng);
    //         bytes_to_blob(&blob_bytes).unwrap()
    //     })
    //     .collect();

    let blobs: Vec<Vec<TFr>> = raw_data.chunks(BYTES_PER_BLOB) // Iterate over chunks of 32,768 u32 values
        .map(|chunk| {
            bytes_to_blob(&chunk).unwrap()     // Convert the bytes to blob
        })
        .collect();


    let commitments: Vec<TG1> = blobs
        .iter()
        .map(|blob| blob_to_kzg_commitment(blob, &ts).unwrap())
        .collect();

    let proofs: Vec<TG1> = blobs
        .iter()
        .zip(commitments.iter())
        .map(|(blob, commitment)| compute_blob_kzg_proof(blob, commitment, &ts).unwrap())
        .collect();

    let fields: Vec<TFr> = (0..MAX_COUNT)
        .map(|_| {
            let fr_bytes = generate_random_field_element_bytes(&mut rng);
            TFr::from_bytes(&fr_bytes).unwrap()
        })
        .collect();

    c.bench_function("blob_to_kzg_commitment", |b| {
        b.iter(|| blob_to_kzg_commitment(blobs.first().unwrap(), &ts))
    });

    c.bench_function("compute_kzg_proof", |b| {
        b.iter(|| compute_kzg_proof(blobs.first().unwrap(), fields.first().unwrap(), &ts))
    });

    c.bench_function("verify_kzg_proof", |b| {
        b.iter(|| {
            verify_kzg_proof(
                commitments.first().unwrap(),
                fields.first().unwrap(),
                fields.first().unwrap(),
                proofs.first().unwrap(),
                &ts,
            )
                .unwrap()
        })
    });

    c.bench_function("compute_blob_kzg_proof", |b| {
        b.iter(|| compute_blob_kzg_proof(blobs.first().unwrap(), commitments.first().unwrap(), &ts))
    });

    c.bench_function("verify_blob_kzg_proof", |b| {
        b.iter(|| {
            verify_blob_kzg_proof(
                blobs.first().unwrap(),
                commitments.first().unwrap(),
                proofs.first().unwrap(),
                &ts,
            )
                .unwrap()
        })
    });

    let mut group = c.benchmark_group("verify_blob_kzg_proof_batch");
    for count in [1, 2, 4, 8, 16, 32, 64] {
        group.throughput(Throughput::Elements(count as u64));
        group.bench_with_input(BenchmarkId::from_parameter(count), &count, |b, &count| {
            b.iter_batched_ref(
                || {
                    let blobs_subset = blobs
                        .clone()
                        .into_iter()
                        .take(count)
                        .collect::<Vec<Vec<TFr>>>();
                    let commitments_subset = commitments
                        .clone()
                        .into_iter()
                        .take(count)
                        .collect::<Vec<TG1>>();
                    let proofs_subset =
                        proofs.clone().into_iter().take(count).collect::<Vec<TG1>>();

                    (blobs_subset, commitments_subset, proofs_subset)
                },
                |(blobs_subset, commitments_subset, proofs_subset)| {
                    verify_blob_kzg_proof_batch(
                        blobs_subset,
                        commitments_subset,
                        proofs_subset,
                        &ts,
                    )
                        .unwrap()
                },
                BatchSize::LargeInput,
            );
        });
    }
    group.finish();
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