use ark_crypto_primitives::{
    merkle_tree::{Config, MerkleTree},
    sponge::{Absorb, CryptographicSponge},
};
use ark_crypto_primitives::crh::sha256::digest::Digest;
use ark_crypto_primitives::crh::sha256::Sha256;
use ark_ff::{FftField, PrimeField};
use ark_poly::{univariate::DensePolynomial, EvaluationDomain, Polynomial};
use derivative::Derivative;

use crate::{
    fri::{common::*, parameters::FullParameters},
    ldt::Prover,
    poly_utils, utils,
};

use crate::{domain::Domain, parameters::Parameters};
use crate::crypto::merkle_tree;

const LAMBDA: usize = 32; // Hash output size in bytes

#[derive(Derivative)]
#[derivative(Clone(bound = "F: Clone"))]
pub struct Witness<F: FftField, MerkleConfig: Config> {
    pub(crate) domain: Domain<F>,
    pub(crate) polynomial: DensePolynomial<F>,
    pub(crate) merkle_tree: MerkleTree<MerkleConfig>,
    pub(crate) folded_evals: Vec<Vec<F>>,
}

pub struct Frida<F, MerkleConfig, FSConfig>
where
    F: FftField,
    MerkleConfig: Config,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone,
{
    pub(crate) parameters: FullParameters<F, MerkleConfig, FSConfig>,
}

impl<F, MerkleConfig, FSConfig> Frida<F, MerkleConfig, FSConfig>
where
    F: FftField + PrimeField + Absorb,
    MerkleConfig: Config<Leaf = Vec<F>>,
    MerkleConfig::InnerDigest: Absorb,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone,
{
    fn new(parameters: Parameters<F, MerkleConfig, FSConfig>) -> Self {
        Self::new_full(parameters.into())
    }

    fn new_full(full_parameters: Self::FullParameter) -> Self {
        Self {
            parameters: full_parameters,
        }
    }

    // ˆH function (random oracle for challenge derivation)
    fn derive_challenge(state: &[u8]) -> F {
        let hash_output = Frida::random_oracle(state);
        // Convert hash output into a field element (for simplicity, interpret it as an integer)
        F::from_random_bytes(&*hash_output)
    }

    // Com function
    pub fn com(
        self,
        witness_polynomial: DensePolynomial<F>,
        r: usize, // Number of rounds in IOPP
        l_max: usize, // Number of openings
    ) -> (Vec<[u8; LAMBDA]>, Vec<(Vec<F>, Vec<F>)>) {

        // Step 1: Compute c = C(m)
        let domain = Domain::<F>::new(
            self.parameters.starting_degree,
            self.parameters.starting_rate,
        )
            .unwrap();
        let evals = witness_polynomial
            .evaluate_over_domain_by_ref(domain.backing_domain)
            .evals;

        // Merkle tree for c and root0
        let merkle_tree_c = MerkleTree::new(
            &self.parameters.leaf_hash_params,
            &self.parameters.two_to_one_params,
            &evals)?;
        let root0 = merkle_tree_c.root();

        // Step 2: Initialize state
        let mut hst = vec![[0u8; LAMBDA]; r + 1];
        hst[0] = random_oracle(&root0.to_sponge_bytes_as_vec());

        // Containers to store results
        let mut roots = vec![root0]; // To hold all root_i
        let mut state = Vec::new(); // Proof state
        let mut auth_proofs = Vec::new(); // To store proofs for opening queries

        // Step 2 continued: IOPP rounds
        for i in 1..=r {
            // Step 2a: Derive ρi from state
            let ρi = Frida::derive_challenge(&hst[i - 1]);

            // Step 2b: Compute proof πi (call to P)
            let proof = self.prove(&witness_polynomial, vec![ρi]);

            // Step 2c: Commit to πi using a Merkle tree
            let merkle_tree_c = MerkleTree::new(
                &self.parameters.leaf_hash_params,
                &self.parameters.two_to_one_params,
                &proof.final_polynomial)?;
            let root_i = merkle_tree_c.root();

            // Step 2d: Update state hsti
            hst[i] = random_oracle2(root_i.to_sponge_bytes_as_vec(), &hst[i - 1], &i.to_le_bytes());

            // Store the root_i and proof
            roots.push(root_i);
            state.push((proof.final_polynomial, vec![ρi]));
        }

        // Step 3: Openings
        for l in 0..l_max {
            // Step 3a: Derive ρ(l)_{r+1}
            let ρ_r_plus_1 = Frida::derive_challenge(&hst[r]);

            // Step 3b: OpenAuth logic (QSelect or query-opening proofs)
            let auth_l = Frida::open_auth(evals.clone(), state.clone(), vec![ρ_r_plus_1]);

            auth_proofs.push(auth_l);
        }

        // Return the commitments and state
        (roots, auth_proofs)
    }

    // OpenAuth function (placeholder for query selection and proof generation)
    fn open_auth(
        c: Vec<F>,
        state: Vec<(Vec<F>, Vec<F>)>,
        challenge: Vec<F>
    ) -> (Vec<F>, Vec<F>) {
        // Placeholder: Select indices and generate proofs
        (c, challenge)
    }

    fn prove(&self, witness: Witness<F, MerkleConfig>, vec1: Vec<F>) -> Proof<F, MerkleConfig> {
        assert!(witness.polynomial.degree() < self.parameters.starting_degree);

        let mut sponge = FSConfig::new(&self.parameters.fiat_shamir_config);
        sponge.absorb(&witness.merkle_tree.root());

        let mut g_domain = witness.domain.clone();
        let mut g_poly = witness.polynomial.clone();

        // Commit phase
        let mut commitments = vec![];
        let mut merkle_trees = vec![witness.merkle_tree.clone()];
        let mut folded_evals = vec![witness.folded_evals];

        let mut folding_randomness = sponge.squeeze_field_elements(1)[0];
        for _ in 0..self.parameters.num_rounds {
            // Fold the initial polynomial
            g_poly = poly_utils::folding::poly_fold(
                &g_poly,
                self.parameters.folding_factor,
                folding_randomness,
            );

            let prev_evals = folded_evals.last().unwrap();

            // The following lines are just precomputations, to avoid having to do inversion
            // and exponentiations in the inner loop
            let domain_size = g_domain.size();
            let generator = g_domain
                .backing_domain
                .element(domain_size / self.parameters.folding_factor);
            let generator_inv = generator.inverse().unwrap();
            let size_inv = F::from(self.parameters.folding_factor as u64)
                .inverse()
                .unwrap();
            let coset_offsets: Vec<_> = g_domain
                .backing_domain
                .elements()
                .take(prev_evals.len())
                .collect();
            let mut counter = F::ONE;
            let scale = g_domain.backing_domain.element(1).inverse().unwrap();
            let mut coset_offsets_inv: Vec<_> = vec![];
            for _ in 0..prev_evals.len() {
                coset_offsets_inv.push(counter);
                counter *= scale;
            }

            // Compute the evalations of the folded polynomial
            let g_evaluations: Vec<_> = prev_evals
                .iter()
                .zip(coset_offsets.into_iter())
                .zip(coset_offsets_inv.into_iter())
                .map(|((e, c), ci)| (e, c, ci))
                .map(|(evals, coset_offset, coset_offset_inv)| {
                    poly_utils::interpolation::fft_interpolate(
                        generator,
                        coset_offset,
                        generator_inv,
                        coset_offset_inv,
                        size_inv,
                        evals,
                    )
                        .evaluate(&folding_randomness)
                })
                .collect();

            g_domain = g_domain.scale(self.parameters.folding_factor);
            //let g_evaluations = g_poly.evaluate_over_domain_by_ref(g_domain.backing_domain).evals;

            let g_folded_evaluations =
                utils::stack_evaluations(g_evaluations, self.parameters.folding_factor);
            let g_merkle = MerkleTree::<MerkleConfig>::new(
                &self.parameters.leaf_hash_params,
                &self.parameters.two_to_one_params,
                &g_folded_evaluations,
            )
                .unwrap();
            let g_root = g_merkle.root();
            sponge.absorb(&g_root);

            folding_randomness = sponge.squeeze_field_elements(1)[0];

            commitments.push(g_root);
            merkle_trees.push(g_merkle);
            folded_evals.push(g_folded_evaluations);
        }

        g_poly = poly_utils::folding::poly_fold(
            &g_poly,
            self.parameters.folding_factor,
            folding_randomness,
        );

        // Query phase
        let mut folded_evals_len = witness.domain.size() / self.parameters.folding_factor;
        let mut query_indexes = utils::dedup(
            (0..self.parameters.repetitions)
                .map(|_| utils::squeeze_integer(&mut sponge, folded_evals_len)),
        );

        // Note that we include final round as well
        let mut round_proofs = vec![];
        for round in 0..=self.parameters.num_rounds {
            let queries_to_prev_ans = query_indexes
                .iter()
                .map(|&index| folded_evals[round][index].clone())
                .collect();
            let queries_to_prev_proof = merkle_trees[round]
                .generate_multi_proof(query_indexes.clone())
                .unwrap();
            let queries_to_prev = (queries_to_prev_ans, queries_to_prev_proof);

            folded_evals_len = folded_evals_len / self.parameters.folding_factor;
            query_indexes = utils::dedup(query_indexes.into_iter().map(|i| i % folded_evals_len));

            round_proofs.push(RoundProofs { queries_to_prev });
        }

        Proof {
            final_polynomial: g_poly,
            commitments,
            round_proofs,
            pow_nonce: utils::proof_of_work(&mut sponge, self.parameters.pow_bits),
        }
    }
}

fn random_oracle2(mut ina: Vec<u8>, inb: &[u8; 32], inc: &[u8]) -> [u8; LAMBDA] {
    ina.extend_from_slice(inb);
    ina.extend_from_slice(inc);
    random_oracle(&ina)
}

// Random oracle H (SHA-256 as a placeholder)
fn random_oracle(input: &[u8]) -> [u8; LAMBDA] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let result = hasher.finalize();
    let mut output = [0u8; LAMBDA];
    output.copy_from_slice(&result[..LAMBDA]);
    output
}