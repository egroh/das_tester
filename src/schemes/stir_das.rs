use bincode::{Decode, Encode};
use std::time::Instant;
use stir::ark_poly::{univariate::DensePolynomial, DenseUVPolynomial, Polynomial};
use stir::ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use stir::crypto::fs::blake3::default_fs_config;

use stir::{
    crypto::{
        fields,
        fs::blake3::{Blake3Config, Sponge},
        merkle_tree::{self, HashCounter},
    },
    parameters::{Parameters, SoundnessType}
    ,
};

use crate::network::SizeMetrics;
use stir::ark_ff::PrimeField;
use stir::crypto::merkle_tree::sha3::MerkleTreeParams;
use stir::ldt::{Prover, Verifier};
use stir::stir::common::{Commitment, Proof};
use stir::stir::prover::StirProver;
use stir::stir::verifier::StirVerifier;

use crate::schemes::DASScheme;
use kzg::Fr;
use rust_kzg_blst::types::fr::FsFr;
use rust_kzg_blst::types::g1::FsG1;
use rust_kzg_blst::types::kzg_settings::FsKZGSettings;
use stir::ark_std::test_rng;

//noinspection RsUnresolvedPath
use merkle_tree::sha3 as merkle_tree_impl;
use crate::schemes::kzg_rust::tensor_expansion;

type F = fields::Field192;
pub struct STIRProofPack {
    commitment: Commitment<MerkleTreeParams<F>>,
    proof: Proof<F, MerkleTreeParams<F>>,
    sharded_data: DensePolynomial<F>,
    starting_degree: usize,
    stopping_degree: usize,
}
// Manually implement Encode
// Manually implement Encode
impl Encode for STIRProofPack {
    fn encode<E: bincode::enc::Encoder>(&self, encoder: &mut E) -> Result<(), bincode::error::EncodeError> {
        // Serialize proof, commitment, and witness into byte arrays
        let mut proof_bytes = Vec::new();
        self.proof.serialize_compressed(&mut proof_bytes)
            .map_err(|_| bincode::error::EncodeError::OtherString("Proof serialization failed".into()))?;

        let mut commitment_bytes = Vec::new();
        self.commitment.serialize_compressed(&mut commitment_bytes)
            .map_err(|_| bincode::error::EncodeError::OtherString("Commitment serialization failed".into()))?;

        let mut sharded_data_bytes = Vec::new();
        self.sharded_data.serialize_compressed(&mut sharded_data_bytes)
            .map_err(|_| bincode::error::EncodeError::OtherString("Commitment serialization failed".into()))?;


        // Encode each component using bincode
        proof_bytes.encode(encoder)?;
        commitment_bytes.encode(encoder)?;
        sharded_data_bytes.encode(encoder)?;
        self.starting_degree.encode(encoder)?;
        self.stopping_degree.encode(encoder)?;

        Ok(())
    }
}

// Manually implement Decode
impl Decode for STIRProofPack {
    fn decode<D: bincode::de::Decoder>(decoder: &mut D) -> Result<Self, bincode::error::DecodeError> {
        // Decode byte arrays from bincode
        let proof_bytes: Vec<u8> = Decode::decode(decoder)?;
        let commitment_bytes: Vec<u8> = Decode::decode(decoder)?;
        let sharded_bytes: Vec<u8> = Decode::decode(decoder)?;
        let starting_degree: usize = Decode::decode(decoder)?;
        let stopping_degree: usize = Decode::decode(decoder)?;

        // Deserialize the stored bytes using CanonicalDeserialize
        let proof = Proof::<F, MerkleTreeParams<F>>::deserialize_compressed(&proof_bytes[..])
            .map_err(|_| bincode::error::DecodeError::OtherString("Proof deserialization failed".into()))?;

        let commitment = Commitment::<MerkleTreeParams<F>>::deserialize_compressed(&commitment_bytes[..])
            .map_err(|_| bincode::error::DecodeError::OtherString("Commitment deserialization failed".into()))?;

        let sharded_data = DensePolynomial::<F>::deserialize_compressed(&sharded_bytes[..])
            .map_err(|_| bincode::error::DecodeError::OtherString("Commitment deserialization failed".into()))?;

        Ok(Self {
            proof,
            commitment,
            sharded_data,
            starting_degree,
            stopping_degree,
        })
    }
}

pub struct STIRDASScheme {
    security_level: usize,
    protocol_security_level: usize,
    starting_rate: usize,
    fri_folding_factor: usize,
    verifier_repetitions: usize,
    fiat_shamir_config: Blake3Config,
}

impl STIRDASScheme {
    pub fn new() -> Self {
        let fri_folding_factor = 8;
        STIRDASScheme {
            security_level: 120,
            protocol_security_level: 100,
            starting_rate: 2,
            fri_folding_factor,
            verifier_repetitions: 10,
            fiat_shamir_config: default_fs_config(),
        }
    }
}
impl DASScheme<STIRProofPack> for STIRDASScheme {
    fn prove(&self, data_in: &Vec<Vec<FsFr>>, _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, _ts: &FsKZGSettings) -> (Vec<FsG1>, Vec<FsG1>, STIRProofPack) {

        let data_extended = tensor_expansion(data_in);

        let soundness_type = SoundnessType::Conjecture;
        let poly = convert_to_dense_polynomial::<F>(&data_extended);
        let starting_degree = poly.degree() + 1;
        let stopping_degree = starting_degree / (1 << 6);

        let (leaf_hash_params, two_to_one_params) =
            merkle_tree_impl::default_config::<F>(&mut test_rng(), self.fri_folding_factor);
        let params: Parameters<F, merkle_tree_impl::MerkleTreeParams<F>, Sponge> = Parameters {
            security_level: self.security_level,
            protocol_security_level: self.protocol_security_level,
            starting_degree,
            stopping_degree,
            folding_factor: self.fri_folding_factor,
            starting_rate: self.starting_rate,
            soundness_type,

            leaf_hash_params,
            two_to_one_params,
            fiat_shamir_config: self.fiat_shamir_config,
            _field: Default::default(),
        };

        // Fri::display(params.clone());

        // let fri_prover_time = Instant::now();
        let prover = StirProver::new(params.clone());
        let (commitment, witness) = prover.commit(poly.clone());

        let proof = prover.prove(witness.clone());
        // dbg!(fri_prover_time.elapsed());
        // dbg!(proof.serialized_size(Compress::Yes));
        // let prover_hashes = HashCounter::get();
        // dbg!(prover_hashes);
        // HashCounter::reset();

        (vec![], vec![], STIRProofPack {
            commitment,
            proof,
            sharded_data: poly,
            starting_degree,
            stopping_degree,
        })
    }

    fn verify(&self, _commitments: Vec<FsG1>, _proofs: Vec<FsG1>, pack: &STIRProofPack, _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, _ts: &FsKZGSettings) -> bool {

        let soundness_type = SoundnessType::Conjecture;
        let (leaf_hash_params, two_to_one_params) =
            merkle_tree_impl::default_config::<F>(&mut test_rng(), self.fri_folding_factor);

        let params: Parameters<F, merkle_tree_impl::MerkleTreeParams<F>, Sponge> = Parameters {
            security_level: self.security_level,
            protocol_security_level: self.protocol_security_level,
            starting_degree: pack.starting_degree,
            stopping_degree: pack.stopping_degree,
            folding_factor: self.fri_folding_factor,
            starting_rate: self.starting_rate,
            soundness_type,

            leaf_hash_params,
            two_to_one_params,
            fiat_shamir_config: self.fiat_shamir_config,
            _field: Default::default(),
        };

        let verifier = StirVerifier::new(params.clone());

        let fri_verifier_time = Instant::now();
        for _ in 0..self.verifier_repetitions {
            let res = verifier.verify(&pack.commitment, &pack.proof);
            assert!(res);
        }
        dbg!(fri_verifier_time.elapsed() / self.verifier_repetitions as u32);
        let verifier_hashes = HashCounter::get() / self.verifier_repetitions;
        dbg!(verifier_hashes);
        HashCounter::reset();

        //let indices = vec![0];
        //let opening = prover.open_commitment(&witness, indices.clone());
        //let opening_verified = verifier.verify_opening(&opening, indices, &opening.merkle_tree);

        true
    }

    fn size_metrics(&self, _commitments: &Vec<FsG1>, _proofs: &Vec<FsG1>,  pack: &STIRProofPack) -> SizeMetrics {
        // Field192 field element has a size of 24 bytes
        SizeMetrics::new(pack.commitment.compressed_size(), pack.proof.compressed_size(), pack.sharded_data.len() * 24)
    }

    fn name(&self) -> &'static str {
        "STIRDASScheme"
    }
}

// Convert a single FsFr to arkworks field element
fn convert_fr_to_field<F: PrimeField>(fr: &FsFr) -> F {
    // Get the bytes from FsFr
    let bytes = fr.to_bytes();

    // Convert bytes to field element
    F::from_le_bytes_mod_order(&bytes)
}

// Convert Vec<Vec<FsFr>> to DensePolynomial
fn convert_to_dense_polynomial<F: PrimeField>(
    coeffs: &Vec<Vec<FsFr>>
) -> DensePolynomial<F> {
    // Flatten the Vec<Vec<FsFr>> and convert each element
    let converted_coeffs: Vec<F> = coeffs
        .iter()
        .flat_map(|inner_vec| inner_vec.iter())
        .map(|fr| convert_fr_to_field(fr))
        .collect();

    // Create polynomial with converted coefficients
    DensePolynomial::from_coefficients_vec(converted_coeffs)
}