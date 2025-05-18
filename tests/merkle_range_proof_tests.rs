use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use bincode::Encode;
use stir::ark_crypto_primitives::crh::{CRHScheme, TwoToOneCRHScheme};
use stir::ark_crypto_primitives::merkle_tree::{Config, DigestConverter};

#[cfg(test)]
mod range_proof_tests {
    use stir::ark_crypto_primitives::crh::{CRHScheme, TwoToOneCRHScheme};
    use stir::ark_crypto_primitives::merkle_tree::MerkleTree;
    use stir::ark_ff::PrimeField;
    // Field was for LeafNode, PrimeField is sufficient
    use stir::ark_std::test_rng;
    use stir::crypto::fields;
    use stir::crypto::merkle_tree::sha3::{default_config, CompressH, LeafH, MerkleTreeParams};

    type F = fields::Field192;
    // ---------------------------------------------------------------------
    // Test helpers
    // ---------------------------------------------------------------------

    /// Generate deterministic leaves. Each leaf for the Merkle tree is a Vec<F>.
    /// For simplicity in these tests, each Vec<F> contains one field element.
    fn make_leaves_for_tree(n: usize) -> Vec<Vec<F>> {
        (0..n).map(|i| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
            // Each leaf is Vec<F>
            vec![F::from_le_bytes_mod_order(&bytes)]
        }).collect()
    }

    /// Convenience – build a tree of depth *h* whose leaves are
    fn build_tree(height: usize) -> (MerkleTree<MerkleTreeParams<F>>, Vec<Vec<F>>, <LeafH<F> as CRHScheme>::Parameters, <CompressH as TwoToOneCRHScheme>::Parameters) {

        let mut rng = test_rng();
        let (leaf_hash_param, two_to_one_hash_param) = default_config::<F>(&mut rng, 2); // leaf_arity = 2 (often ignored by config)

        // number of leaves is 2^(h-1)
        let leaves = make_leaves_for_tree(2_usize.pow(height as u32));

        // MerkleTree::new expects an iterator over items L where L: AsRef<P::Leaf>.
        // Here P::Leaf is Vec<F>.
        // leaves_data is &[Vec<F>]. Iterating over it yields &Vec<F>.
        // &Vec<F> implements AsRef<Vec<F>>.
        let tree = MerkleTree::<MerkleTreeParams<F>>::new(
            &leaf_hash_param,
            &two_to_one_hash_param,
            &leaves, // Pass the slice directly
        ).expect("tree creation failed");
        (tree, leaves, leaf_hash_param, two_to_one_hash_param)
    }

    // ---------------------------------------------------------------------
    // The actual tests
    // ---------------------------------------------------------------------

    /// Edge-case 1: range of length 1, first leaf.
    #[test]
    fn single_leftmost_leaf() {
        let (tree, leaves, leaf_hash_param, two_to_one_hash_param) = build_tree(4);           // 16 leaves
        let proof = tree.generate_range_proof(0, 0).unwrap();

        let res = proof.verify(
            &leaf_hash_param,
            &two_to_one_hash_param,
            &tree.root(),
            &[leaves[0].clone()],                  // same byte-slice the tree saw
        ).unwrap();

        assert!(res, "single-leaf proof should verify");
    }

    /// Edge-case 2: range of length 1, last leaf.
    #[test]
    fn single_rightmost_leaf() {
        let (tree, leaves, leaf_hash_param, two_to_one_hash_param)  = build_tree(3);          // 8 leaves
        let last  = leaves.len() - 1;
        let proof = tree.generate_range_proof(last, last).unwrap();

        let res = proof.verify(
            &leaf_hash_param,
            &two_to_one_hash_param,
            &tree.root(),
            &[leaves.last().unwrap().clone()],
        ).unwrap();

        assert!(res);
    }

    /// Edge-case 3: the range covers the whole tree – the proof should be empty.
    #[test]
    fn whole_tree() {
        let (tree, leaves, leaf_hash_param, two_to_one_hash_param)  = build_tree(5);          // 32 leaves
        let end   = leaves.len() - 1;
        let proof = tree.generate_range_proof(0, end).unwrap();

        let res = proof.verify(
            &leaf_hash_param,
            &two_to_one_hash_param,
            &tree.root(),
            &leaves,
        ).unwrap();
        assert!(res);
    }

    #[test]
    fn many_ranges_test() {
        let (tree, leaves, leaf_hash_param, two_to_one_hash_param)  = build_tree(5);          // 32 leaves

        for (start, end) in [(1,3), (0,5), (23,31), (25,30), (3, 26), (7, 8), (8, 19)] {
            let proof = tree.generate_range_proof(start, end).unwrap();
            let leaves: Vec<Vec<F>> = (start..=end).map(|i| leaves[i].clone()).collect();

            let res = proof.verify(
                &leaf_hash_param,
                &two_to_one_hash_param,
                &tree.root(),
                &leaves,
            ).unwrap();
            assert!(res);
        }
    }


    /// Central feature: power-of-two-aligned block (4 contiguous leaves).
    #[test]
    fn aligned_block_power_of_two() {
        let (tree, leaves, leaf_hash_param, two_to_one_hash_param)   = build_tree(4);         // 16 leaves
        let proof  = tree.generate_range_proof(4, 7).unwrap(); // 4-leaf block

        // verifier receives those four leaves
        let leaves: Vec<Vec<F>> = (4..=7).map(|i| leaves[i].clone()).collect();

        assert!(
            proof.verify(
                &leaf_hash_param,
                &two_to_one_hash_param,
                &tree.root(),
                &leaves,
            ).unwrap()
        );
    }

    /// Central feature: non-aligned interval `[3, 10]`.
    #[test]
    fn unaligned_interval() {
        let (tree, leaves, leaf_hash_param, two_to_one_hash_param)   = build_tree(4);         // 16 leaves
        let proof  = tree.generate_range_proof(3, 7).unwrap();

        let leaves: Vec<Vec<F>> = (3..=7).map(|i| leaves[i].clone()).collect();

        assert!(
            proof.verify(
                &leaf_hash_param,
                &two_to_one_hash_param,
                &tree.root(),
                &leaves,
            ).unwrap()
        );
    }

    /// Negative test: tamper with one leaf – old proof must *not* verify.
    #[test]
    fn tampered_leaf_must_fail() {
        let (tree, leaves, leaf_hash_param, two_to_one_hash_param)   = build_tree(3);         // 8 leaves
        let proof  = tree.generate_range_proof(2, 5).unwrap();

        // same number of leaves, but replace index 3 with garbage
        let mut leaves: Vec<Vec<F>> = (4..=7).map(|i| leaves[i].clone()).collect();
        let mod_leave = make_leaves_for_tree(1)[0].clone();
        leaves[1] = mod_leave;          // corrupt

        let res = proof.verify(
            &leaf_hash_param,
            &two_to_one_hash_param,
            &tree.root(),
            &leaves,
        ).unwrap();

        assert!(!res, "proof must fail if any covered leaf is altered");
    }

}
