use std::collections::HashMap;
use std::time::Instant;
use ark_crypto_primitives::{
    merkle_tree::{Config, MerkleTree},
    sponge::{Absorb, CryptographicSponge},
};
use ark_crypto_primitives::merkle_tree::Path;
use ark_ff::{FftField, PrimeField};
use ark_poly::{univariate::DensePolynomial, EvaluationDomain, Polynomial};
use derivative::Derivative;

use crate::{
    fri::{common::*, parameters::FullParameters},
    ldt::Prover,
    poly_utils, utils,
};

use crate::{domain::Domain, parameters::Parameters};
use crate::ldt::WitnessTrait;

#[derive(Derivative)]
#[derivative(Clone(bound = "F: Clone"))]
pub struct Witness<F: FftField, MerkleConfig: Config> {
    pub domain: Domain<F>,
    pub polynomial: DensePolynomial<F>,
    pub merkle_tree: MerkleTree<MerkleConfig>,
    pub folded_evals: Vec<Vec<F>>,
}

impl<F: FftField, MerkleConfig: Config> WitnessTrait<F, MerkleConfig> for Witness<F, MerkleConfig> {
    fn folded_evals(&self) -> &Vec<Vec<F>> {
        &self.folded_evals
    }
    fn merkle_tree(&self) -> &MerkleTree<MerkleConfig> {
        &self.merkle_tree
    }
}
pub struct FriProver<F, MerkleConfig, FSConfig>
where
    F: FftField,
    MerkleConfig: Config,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone,
{
    pub(crate) parameters: FullParameters<F, MerkleConfig, FSConfig>,
}

impl<F, MerkleConfig: Clone, FSConfig> Prover<F, MerkleConfig, FSConfig>
    for FriProver<F, MerkleConfig, FSConfig>
where
    F: FftField + PrimeField + Absorb,
    MerkleConfig: Config<Leaf = Vec<F>>,
    MerkleConfig::InnerDigest: Absorb,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone,
{
    type FullParameter = FullParameters<F, MerkleConfig, FSConfig>;
    type Commitment = Commitment<MerkleConfig>;
    type Witness = Witness<F, MerkleConfig>;
    type Proof = Proof<F, MerkleConfig>;
    type Opening = Opening<F, MerkleConfig>;

    fn new(parameters: Parameters<F, MerkleConfig, FSConfig>) -> Self {
        Self::new_full(parameters.into())
    }

    fn new_full(full_parameters: Self::FullParameter) -> Self {
        Self {
            parameters: full_parameters,
        }
    }

    // TODO: Better name for testing
    fn commit(
        &self,
        witness_polynomial: DensePolynomial<F>,
    ) -> (Commitment<MerkleConfig>, Witness<F, MerkleConfig>) {
        let domain = Domain::<F>::new(
            self.parameters.starting_degree,
            self.parameters.starting_rate,
        )
        .unwrap();
        let evals = witness_polynomial
            .evaluate_over_domain_by_ref(domain.backing_domain)
            .evals;
        let folded_evals = utils::stack_evaluations(evals, self.parameters.folding_factor);
        let merkle_tree = MerkleTree::<MerkleConfig>::new(
            &self.parameters.leaf_hash_params,
            &self.parameters.two_to_one_params,
            &folded_evals,
        )
        .unwrap();

        let initial_commitment = merkle_tree.root();

        (
            Commitment {
                root: initial_commitment,
            },
            Witness {
                domain,
                polynomial: witness_polynomial,
                merkle_tree,
                folded_evals,
            },
        )
    }
    fn prove(&self, witness: Witness<F, MerkleConfig>, metrics: &mut HashMap<String, f64>) -> Proof<F, MerkleConfig> {
        assert!(witness.polynomial.degree() < self.parameters.starting_degree);

        let initial_clone_time = Instant::now();
        let mut g_domain = witness.domain.clone();
        let mut g_poly = witness.polynomial.clone();
        let mut merkle_trees = vec![witness.merkle_tree.clone()];
        let mut folded_evals = vec![witness.folded_evals.clone()];
        metrics.insert("prove_initial_clones".to_string(), initial_clone_time.elapsed().as_secs_f64());

        let sponge_init_time = Instant::now();
        let mut sponge = FSConfig::new(&self.parameters.fiat_shamir_config);
        sponge.absorb(&witness.merkle_tree.root());
        metrics.insert("prove_sponge_init".to_string(), sponge_init_time.elapsed().as_secs_f64());

        // --- Commit phase ---
        let mut commitments = vec![];

        let mut folding_randomness = sponge.squeeze_field_elements(1)[0];
        for round in 0..self.parameters.num_rounds {
            let round_timer = Instant::now();

            let poly_fold_timer = Instant::now();
            // Fold the initial polynomial
            g_poly = poly_utils::folding::poly_fold(
                &g_poly,
                self.parameters.folding_factor,
                folding_randomness,
            );
            metrics.insert(format!("commit_round_{}_poly_fold", round), poly_fold_timer.elapsed().as_secs_f64());


            let interpolation_timer = Instant::now();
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

            let mut g_evaluations = Vec::with_capacity(prev_evals.len());
            for i in 0..prev_evals.len() {
                let interpolated_poly = poly_utils::interpolation::fft_interpolate(
                    generator,
                    coset_offsets[i],
                    generator_inv,
                    coset_offsets_inv[i],
                    size_inv,
                    &prev_evals[i],
                );
                g_evaluations.push(interpolated_poly.evaluate(&folding_randomness));
            }
            metrics.insert(format!("commit_round_{}_interpolation", round), interpolation_timer.elapsed().as_secs_f64());

            let domain_scaling_timer = Instant::now();
            g_domain = g_domain.scale(self.parameters.folding_factor);
            metrics.insert(format!("commit_round_{}_domain_scaling", round), domain_scaling_timer.elapsed().as_secs_f64());

            let eval_folding_timer = Instant::now();
            let g_folded_evaluations = utils::stack_evaluations(g_evaluations, self.parameters.folding_factor);
            metrics.insert(format!("commit_round_{}_eval_folding", round), eval_folding_timer.elapsed().as_secs_f64());

            let merkle_build_timer = Instant::now();
            let g_merkle = MerkleTree::<MerkleConfig>::new(
                &self.parameters.leaf_hash_params,
                &self.parameters.two_to_one_params,
                &g_folded_evaluations,
            ).unwrap();
            metrics.insert(format!("commit_round_{}_merkle_build", round), merkle_build_timer.elapsed().as_secs_f64());

            let g_root = g_merkle.root();
            sponge.absorb(&g_root);
            folding_randomness = sponge.squeeze_field_elements(1)[0];
            commitments.push(g_root);
            merkle_trees.push(g_merkle);
            folded_evals.push(g_folded_evaluations);
            metrics.insert(format!("commit_round_{}_total", round), round_timer.elapsed().as_secs_f64());
        }

        let final_poly_fold_timer = Instant::now();
        g_poly = poly_utils::folding::poly_fold( &g_poly, self.parameters.folding_factor, folding_randomness, );
        metrics.insert("prove_final_poly_fold".to_string(), final_poly_fold_timer.elapsed().as_secs_f64());

        // --- Query phase ---
        let mut folded_evals_len = witness.domain.size() / self.parameters.folding_factor;

        let query_index_gen_timer = Instant::now();
        let query_indexes = utils::dedup( (0..self.parameters.repetitions).map(|_| utils::squeeze_integer(&mut sponge, folded_evals_len)), );
        metrics.insert("query_phase_index_generation".to_string(), query_index_gen_timer.elapsed().as_secs_f64());

        let mut round_proofs = vec![];
        let mut current_query_indexes = query_indexes;
        for round in 0..=self.parameters.num_rounds {
            let round_timer = Instant::now();
            let proof_gen_timer = Instant::now();
            let queries_to_prev_ans = current_query_indexes.iter().map(|&index| folded_evals[round][index].clone()).collect();
            let queries_to_prev_proof = merkle_trees[round].generate_multi_proof(current_query_indexes.clone()).unwrap();
            metrics.insert(format!("query_round_{}_proof_generation", round), proof_gen_timer.elapsed().as_secs_f64());

            let queries_to_prev = (queries_to_prev_ans, queries_to_prev_proof);
            round_proofs.push(RoundProofs { queries_to_prev });

            if round < self.parameters.num_rounds {
                folded_evals_len /= self.parameters.folding_factor;
                current_query_indexes = utils::dedup(current_query_indexes.into_iter().map(|i| i % folded_evals_len));
            }
            metrics.insert(format!("query_round_{}_total", round), round_timer.elapsed().as_secs_f64());
        }

        let pow_timer = Instant::now();
        let pow_nonce = utils::proof_of_work(&mut sponge, self.parameters.pow_bits);
        metrics.insert("prove_pow".to_string(), pow_timer.elapsed().as_secs_f64());

        Proof {
            final_polynomial: g_poly,
            commitments,
            round_proofs,
            pow_nonce,
        }
    }

    fn open_commitment(
        &self,
        witness: &Witness<F, MerkleConfig>,
        indices: Vec<usize>,  // The indices where we want to open
    ) -> Opening<F, MerkleConfig> {
        let mut evals = Vec::new();
        let mut opening_proofs = Vec::new();

        for &index in &indices {
            // Generate a Merkle proof for this evaluation
            let proof = witness.merkle_tree.generate_proof(index).unwrap();
            evals.push(witness.folded_evals[index].clone());
            opening_proofs.push(proof);
        }

        Opening {
            merkle_tree: witness.merkle_tree.clone(),
            opening_proofs,
            evals,
        }
    }
}
