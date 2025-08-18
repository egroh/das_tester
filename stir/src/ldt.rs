use std::collections::HashMap;
use ark_crypto_primitives::{merkle_tree::Config, sponge::CryptographicSponge};
use ark_crypto_primitives::merkle_tree::MerkleTree;
use ark_ff::FftField;
use ark_poly::univariate::DensePolynomial;
use ark_serialize::CanonicalSerialize;
use crate::fri::common::Opening;
use crate::fri::prover::{Witness};
use crate::parameters::Parameters;

pub trait LowDegreeTest<F, MerkleConfig, FSConfig>
where
    F: FftField,
    MerkleConfig: Config,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone,
{
    type Prover: Prover<
        F,
        MerkleConfig,
        FSConfig,
        Commitment = <Self::Verifier as Verifier<F, MerkleConfig, FSConfig>>::Commitment,
        Proof = <Self::Verifier as Verifier<F, MerkleConfig, FSConfig>>::Proof,
    >;
    type Verifier: Verifier<F, MerkleConfig, FSConfig>;

    fn display(parameters: Parameters<F, MerkleConfig, FSConfig>);

    fn instantiate(
        parameters: Parameters<F, MerkleConfig, FSConfig>,
    ) -> (Self::Prover, Self::Verifier) {
        let prover = Self::Prover::new(parameters.clone());
        let verifier = Self::Verifier::new(parameters);

        (prover, verifier)
    }
}

pub trait WitnessTrait<F, MerkleConfig: Config> {
    fn folded_evals(&self) -> &Vec<Vec<F>>;
    fn merkle_tree(&self) -> &MerkleTree<MerkleConfig>;
}

pub trait CommitmentTrait<MerkleConfig: Config> {
    fn root(&self) -> &MerkleConfig::InnerDigest;

    fn new(root: MerkleConfig::InnerDigest) -> Self;
}

pub trait Prover<F, MerkleConfig, FSConfig>
where
    F: FftField,
    MerkleConfig: Config,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone,
{
    type FullParameter;

    type Commitment: CommitmentTrait<MerkleConfig>;

    type Witness: Clone + WitnessTrait<F, MerkleConfig>;
    type Proof: Clone;

    type Opening;

    fn new(parameters: Parameters<F, MerkleConfig, FSConfig>) -> Self;
    fn new_full(full_parameters: Self::FullParameter) -> Self;

    fn commit(&self, polynomial: DensePolynomial<F>) -> (Self::Commitment, Self::Witness);

    fn prove(&self, witness: Self::Witness, metrics: &mut HashMap<String, f64>) -> Self::Proof;

    fn open_commitment(
        &self,
        witness: &Self::Witness,
        indices: Vec<usize>,  // The indices where we want to open
    ) -> Self::Opening;
}

pub trait Verifier<F, MerkleConfig, FSConfig>
where
    F: FftField,
    MerkleConfig: Config,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone,
{
    type FullParameter;

    type Commitment: CommitmentTrait<MerkleConfig>;

    type Proof: CanonicalSerialize;

    type Opening;
    fn new(parameters: Parameters<F, MerkleConfig, FSConfig>) -> Self;
    fn new_full(full_parameters: Self::FullParameter) -> Self;

    fn verify(&self, commitment: &Self::Commitment, proof: &Self::Proof) -> bool;

    fn verify_opening(
        &self,
        opening: &Self::Opening,  // The opening proof to verify
        indices: Vec<usize>,  // The indices to verify the openings at
        merkle_tree: &MerkleTree<MerkleConfig>,  // The expected Merkle root
    ) -> bool;
}
