#![allow(clippy::needless_range_loop)]

/// Defines a trait to chain two types of CRHs.
use crate::{
    crh::{CRHScheme, TwoToOneCRHScheme},
    sponge::Absorb,
    Error,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
#[cfg(not(feature = "std"))]
use ark_std::vec::Vec;
use ark_std::{
    borrow::Borrow,
    collections::BTreeSet,
    fmt::Debug,
    hash::{BuildHasherDefault, Hash},
};
use hashbrown::HashMap;
#[cfg(feature = "parallel")]
use rayon::prelude::*;

#[cfg(feature = "r1cs")]
pub mod constraints;

#[cfg(test)]
mod tests;

#[cfg(all(
    target_has_atomic = "8",
    target_has_atomic = "16",
    target_has_atomic = "32",
    target_has_atomic = "64",
    target_has_atomic = "ptr"
))]
type DefaultHasher = ahash::AHasher;

#[cfg(not(all(
    target_has_atomic = "8",
    target_has_atomic = "16",
    target_has_atomic = "32",
    target_has_atomic = "64",
    target_has_atomic = "ptr"
)))]
type DefaultHasher = fnv::FnvHasher;

/// Convert the hash digest in different layers by converting previous layer's output to
/// `TargetType`, which is a `Borrow` to next layer's input.
pub trait DigestConverter<From, To: ?Sized> {
    type TargetType: Borrow<To>;
    fn convert(item: From) -> Result<Self::TargetType, Error>;
}

/// A trivial converter where digest of previous layer's hash is the same as next layer's input.
pub struct IdentityDigestConverter<T> {
    _prev_layer_digest: T,
}

impl<T> DigestConverter<T, T> for IdentityDigestConverter<T> {
    type TargetType = T;
    fn convert(item: T) -> Result<T, Error> {
        Ok(item)
    }
}

/// Convert previous layer's digest to bytes and use bytes as input for next layer's digest.
/// TODO: `ToBytes` trait will be deprecated in future versions.
pub struct ByteDigestConverter<T: CanonicalSerialize> {
    _prev_layer_digest: T,
}

impl<T: CanonicalSerialize> DigestConverter<T, [u8]> for ByteDigestConverter<T> {
    type TargetType = Vec<u8>;

    fn convert(item: T) -> Result<Self::TargetType, Error> {
        // TODO: In some tests, `serialize` is not consistent with constraints. Try fix those.
        Ok(crate::to_uncompressed_bytes!(item)?)
    }
}

/// Merkle tree has two types of hashes.
/// * `LeafHash`: Convert leaf to leaf digest
/// * `TwoToOneHash`: Compress two inner digests to one inner digest
pub trait Config {
    type Leaf: ?Sized + Send; // merkle tree does not store the leaf
                              // leaf layer
    type LeafDigest: Clone
        + Eq
        + Debug
        + Hash
        + Default
        + CanonicalSerialize
        + CanonicalDeserialize
        + Send
        + Sync;

    // transition between leaf layer to inner layer
    type LeafInnerDigestConverter: DigestConverter<
        Self::LeafDigest,
        <Self::TwoToOneHash as TwoToOneCRHScheme>::Input,
    >;
    // inner layer
    type InnerDigest: Clone
        + Eq
        + Debug
        + Hash
        + Default
        + CanonicalSerialize
        + CanonicalDeserialize
        + Send
        + Sync
        + Absorb;

    // Tom's Note: in the future, if we want different hash function, we can simply add more
    // types of digest here and specify a digest converter. Same for constraints.

    /// leaf -> leaf digest
    /// If leaf hash digest and inner hash digest are different, we can create a new
    /// leaf hash which wraps the original leaf hash and convert its output to `Digest`.
    type LeafHash: CRHScheme<Input = Self::Leaf, Output = Self::LeafDigest>;
    /// 2 inner digest -> inner digest
    type TwoToOneHash: TwoToOneCRHScheme<Output = Self::InnerDigest>;
}

pub type TwoToOneParam<P> = <<P as Config>::TwoToOneHash as TwoToOneCRHScheme>::Parameters;
pub type LeafParam<P> = <<P as Config>::LeafHash as CRHScheme>::Parameters;

/// Stores the hashes of a particular path (in order) from root to leaf.
/// For example:
/// ```tree_diagram
///         [A]
///        /   \
///      [B]    C
///     / \   /  \
///    D [E] F    H
///   .. / \ ....
///    [I] J
/// ```
///  Suppose we want to prove I, then `leaf_sibling_hash` is J, `auth_path` is `[C,D]`
#[derive(Derivative, CanonicalSerialize, CanonicalDeserialize)]
#[derivative(
    PartialEq(bound = "P: Config"),
    Clone(bound = "P: Config"),
    Debug(bound = "P: Config"),
    Default(bound = "P: Config")
)]
pub struct Path<P: Config> {
    pub leaf_sibling_hash: P::LeafDigest,
    /// The sibling of path node ordered from higher layer to lower layer (does not include root node).
    pub auth_path: Vec<P::InnerDigest>,
    /// stores the leaf index of the node
    pub leaf_index: usize,
}

impl<P: Config> Path<P> {
    /// The position of on_path node in `leaf_and_sibling_hash` and `non_leaf_and_sibling_hash_path`.
    /// `position[i]` is 0 (false) iff `i`th on-path node from top to bottom is on the left.
    ///
    /// This function simply converts `self.leaf_index` to boolean array in big endian form.
    #[allow(unused)] // this function is actually used when r1cs feature is on
    fn position_list(&'_ self) -> impl '_ + Iterator<Item = bool> {
        (0..self.auth_path.len() + 1)
            .map(move |i| ((self.leaf_index >> i) & 1) != 0)
            .rev()
    }
}

impl<P: Config> Path<P> {
    /// Verify that a leaf is at `self.index` of the merkle tree.
    /// * `leaf_size`: leaf size in number of bytes
    ///
    /// `verify` infers the tree height by setting `tree_height = self.auth_path.len() + 2`
    pub fn verify<L: Borrow<P::Leaf>>(
        &self,
        leaf_hash_params: &LeafParam<P>,
        two_to_one_params: &TwoToOneParam<P>,
        root_hash: &P::InnerDigest,
        leaf: L,
    ) -> Result<bool, crate::Error> {
        // calculate leaf hash
        let claimed_leaf_hash = P::LeafHash::evaluate(&leaf_hash_params, leaf)?;
        // check hash along the path from bottom to root
        let (left_child, right_child) =
            select_left_right_child(self.leaf_index, &claimed_leaf_hash, &self.leaf_sibling_hash)?;

        // leaf layer to inner layer conversion
        let left_child = P::LeafInnerDigestConverter::convert(left_child)?;
        let right_child = P::LeafInnerDigestConverter::convert(right_child)?;

        let mut curr_path_node =
            P::TwoToOneHash::evaluate(&two_to_one_params, left_child, right_child)?;

        // we will use `index` variable to track the position of path
        let mut index = self.leaf_index;
        index >>= 1;

        // Check levels between leaf level and root
        for level in (0..self.auth_path.len()).rev() {
            // check if path node at this level is left or right
            let (left, right) =
                select_left_right_child(index, &curr_path_node, &self.auth_path[level])?;
            // update curr_path_node
            curr_path_node = P::TwoToOneHash::compress(&two_to_one_params, &left, &right)?;
            index >>= 1;
        }

        // check if final hash is root
        if &curr_path_node != root_hash {
            return Ok(false);
        }

        Ok(true)
    }
}

/// Optimized data structure to store multiple nodes proofs.
/// For example:
/// ```tree_diagram
///         [A]
///        /   \
///      [B]    C
///     / \    /  \
///    D [E]  F    H
///  ... / \ / \ ....
///    [I] J L  M
/// ```
///  Suppose we want to prove I and J, then:
///     `leaf_indexes` is: `[2,3]` (indexes in Merkle Tree leaves vector)
///     `leaf_siblings_hashes`: `[J,I]`
///     `auth_paths_prefix_lenghts`: `[0,2]`
///     `auth_paths_suffixes`: `[ [C,D], []]`
///  We can reconstruct the paths incrementally:
///  First, we reconstruct the first path. The prefix length is 0, hence we do not have any prefix encoding.
///  The path is thus `[C,D]`.
///  Once the first path is verified, we can reconstruct the second path.
///  The prefix length of 2 means that the path prefix will be `previous_path[:2] -> [C,D]`.
///  Since the Merkle Tree branch is the same, the authentication path is the same (which means in this case that there is no suffix).
///  The second path is hence `[C,D] + []` (i.e., plus the empty suffix). We can verify the second path as the first one.

#[derive(Derivative, CanonicalSerialize, CanonicalDeserialize)]
#[derivative(
    Clone(bound = "P: Config"),
    Debug(bound = "P: Config"),
    Default(bound = "P: Config")
)]
pub struct MultiPath<P: Config> {
    /// For node i, stores the hash of node i's sibling
    pub leaf_siblings_hashes: Vec<P::LeafDigest>,
    /// For node i path, stores at index i the prefix length of the path, for Incremental encoding
    pub auth_paths_prefix_lenghts: Vec<usize>,
    /// For node i path, stores at index i the suffix of the path for Incremental Encoding (as vector of symbols to be resolved with self.lut). Order is from higher layer to lower layer (does not include root node).
    pub auth_paths_suffixes: Vec<Vec<P::InnerDigest>>,
    /// stores the leaf indexes of the nodes to prove
    pub leaf_indexes: Vec<usize>,
}

impl<P: Config> MultiPath<P> {
    /// Verify that leaves are at `self.leaf_indexes` of the merkle tree.
    /// Note that the order of the leaves hashes should match the leaves respective indexes
    /// * `leaf_size`: leaf size in number of bytes
    ///
    /// `verify` infers the tree height by setting `tree_height = self.auth_paths_suffixes[0].len() + 2`
    pub fn verify<L: Borrow<P::Leaf> + Clone>(
        &self,
        leaf_hash_params: &LeafParam<P>,
        two_to_one_params: &TwoToOneParam<P>,
        root_hash: &P::InnerDigest,
        leaves: impl IntoIterator<Item = L>,
    ) -> Result<bool, crate::Error> {
        let tree_height = self.auth_paths_suffixes[0].len() + 2;
        let mut leaves = leaves.into_iter();

        // LookUp table to speedup computation avoid redundant hash computations
        let mut hash_lut: HashMap<usize, P::InnerDigest, _> =
            HashMap::with_hasher(BuildHasherDefault::<DefaultHasher>::default());

        // init prev path for decoding
        let mut prev_path: Vec<_> = self.auth_paths_suffixes[0].clone();

        for i in 0..self.leaf_indexes.len() {
            let leaf_index = self.leaf_indexes[i];
            let leaf = leaves.next().unwrap();
            let leaf_sibling_hash = &self.leaf_siblings_hashes[i];

            // decode i-th auth path
            let auth_path = prefix_decode_path(
                &prev_path,
                self.auth_paths_prefix_lenghts[i],
                &self.auth_paths_suffixes[i],
            );
            // update prev path for decoding next one
            prev_path = auth_path.clone();

            let claimed_leaf_hash = P::LeafHash::evaluate(&leaf_hash_params, leaf.clone())?;
            let (left_child, right_child) =
                select_left_right_child(leaf_index, &claimed_leaf_hash, &leaf_sibling_hash)?;
            // check hash along the path from bottom to root

            // leaf layer to inner layer conversion
            let left_child = P::LeafInnerDigestConverter::convert(left_child)?;
            let right_child = P::LeafInnerDigestConverter::convert(right_child)?;

            // we will use `index` variable to track the position of path
            let mut index = leaf_index;
            let mut index_in_tree = convert_index_to_last_level(leaf_index, tree_height);
            index >>= 1;
            index_in_tree = parent(index_in_tree).unwrap();

            let mut curr_path_node = hash_lut.entry(index_in_tree).or_insert_with(|| {
                P::TwoToOneHash::evaluate(&two_to_one_params, left_child, right_child).unwrap()
            });

            // Check levels between leaf level and root
            for level in (0..auth_path.len()).rev() {
                // check if path node at this level is left or right
                let (left, right) =
                    select_left_right_child(index, curr_path_node, &auth_path[level])?;
                // update curr_path_node
                index >>= 1;
                index_in_tree = parent(index_in_tree).unwrap();
                curr_path_node = hash_lut.entry(index_in_tree).or_insert_with(|| {
                    P::TwoToOneHash::compress(&two_to_one_params, left, right).unwrap()
                });
            }

            // check if final hash is root
            if curr_path_node != root_hash {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The position of on_path node in `leaf_and_sibling_hash` and `non_leaf_and_sibling_hash_path`.
    /// `position[i]` is 0 (false) iff `i`th on-path node from top to bottom is on the left.
    ///
    /// This function simply converts every index in `self.leaf_indexes` to boolean array in big endian form.
    #[allow(unused)] // this function is actually used when r1cs feature is on
    fn position_list(&'_ self) -> impl '_ + Iterator<Item = Vec<bool>> {
        let path_len = self.auth_paths_suffixes[0].len();

        cfg_into_iter!(self.leaf_indexes.clone())
            .map(move |i| {
                (0..path_len + 1)
                    .map(move |j| ((i >> j) & 1) != 0)
                    .rev()
                    .collect()
            })
            .collect::<Vec<_>>()
            .into_iter()
    }
}

/// `index` is the first `path.len()` bits of
/// the position of tree.
///
/// If the least significant bit of `index` is 0, then `sibling` will be left and `computed` will be right.
/// Otherwise, `sibling` will be right and `computed` will be left.
///
/// Returns: (left, right)
fn select_left_right_child<L: Clone>(
    index: usize,
    computed_hash: &L,
    sibling_hash: &L,
) -> Result<(L, L), crate::Error> {
    let is_left = index & 1 == 0;
    let mut left_child = computed_hash;
    let mut right_child = sibling_hash;
    if !is_left {
        core::mem::swap(&mut left_child, &mut right_child);
    }
    Ok((left_child.clone(), right_child.clone()))
}

/// Defines a merkle tree data structure.
/// This merkle tree has runtime fixed height, and assumes number of leaves is 2^height.
///
/// TODO: add RFC-6962 compatible merkle tree in the future.
/// For this release, padding will not be supported because of security concerns: if the leaf hash and two to one hash uses same underlying
/// CRH, a malicious prover can prove a leaf while the actual node is an inner node. In the future, we can prefix leaf hashes in different layers to
/// solve the problem.
#[derive(Derivative)]
#[derivative(Clone(bound = "P: Config"))]
pub struct MerkleTree<P: Config> {
    /// stores the non-leaf nodes in level order. The first element is the root node.
    /// The ith nodes (starting at 1st) children are at indices `2*i`, `2*i+1`
    non_leaf_nodes: Vec<P::InnerDigest>,
    /// store the hash of leaf nodes from left to right
    leaf_nodes: Vec<P::LeafDigest>,
    /// Store the inner hash parameters
    two_to_one_hash_param: TwoToOneParam<P>,
    /// Store the leaf hash parameters
    leaf_hash_param: LeafParam<P>,
    /// Stores the height of the MerkleTree
    height: usize,
}

impl<P: Config> MerkleTree<P> {
    /// Create an empty merkle tree such that all leaves are zero-filled.
    /// Consider using a sparse merkle tree if you need the tree to be low memory
    pub fn blank(
        leaf_hash_param: &LeafParam<P>,
        two_to_one_hash_param: &TwoToOneParam<P>,
        height: usize,
    ) -> Result<Self, crate::Error> {
        // use empty leaf digest
        let leaf_digests = vec![P::LeafDigest::default(); 1 << (height - 1)];
        Self::new_with_leaf_digest(leaf_hash_param, two_to_one_hash_param, leaf_digests)
    }

    /// Returns a new merkle tree. `leaves.len()` should be power of two.
    pub fn new<L: AsRef<P::Leaf> + Send>(
        leaf_hash_param: &LeafParam<P>,
        two_to_one_hash_param: &TwoToOneParam<P>,
        #[cfg(not(feature = "parallel"))] leaves: impl IntoIterator<Item = L>,
        #[cfg(feature = "parallel")] leaves: impl IntoParallelIterator<Item = L>,
    ) -> Result<Self, crate::Error> {
        let leaf_digests: Vec<_> = cfg_into_iter!(leaves)
            .map(|input| P::LeafHash::evaluate(leaf_hash_param, input.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;

        Self::new_with_leaf_digest(leaf_hash_param, two_to_one_hash_param, leaf_digests)
    }

    pub fn new_with_leaf_digest(
        leaf_hash_param: &LeafParam<P>,
        two_to_one_hash_param: &TwoToOneParam<P>,
        leaf_digests: Vec<P::LeafDigest>,
    ) -> Result<Self, crate::Error> {
        let leaf_nodes_size = leaf_digests.len();
        assert!(
            leaf_nodes_size.is_power_of_two() && leaf_nodes_size > 1,
            "`leaves.len() should be power of two and greater than one"
        );
        let non_leaf_nodes_size = leaf_nodes_size - 1;

        let tree_height = tree_height(leaf_nodes_size);

        let hash_of_empty: P::InnerDigest = P::InnerDigest::default();

        // initialize the merkle tree as array of nodes in level order
        let mut non_leaf_nodes: Vec<P::InnerDigest> = cfg_into_iter!(0..non_leaf_nodes_size)
            .map(|_| hash_of_empty.clone())
            .collect();

        // Compute the starting indices for each non-leaf level of the tree
        let mut index = 0;
        let mut level_indices = Vec::with_capacity(tree_height - 1);
        for _ in 0..(tree_height - 1) {
            level_indices.push(index);
            index = left_child(index);
        }

        // compute the hash values for the non-leaf bottom layer
        {
            let start_index = level_indices.pop().unwrap();
            let upper_bound = left_child(start_index);

            cfg_iter_mut!(non_leaf_nodes[start_index..upper_bound])
                .enumerate()
                .try_for_each(|(i, n)| {
                    // `left_child(current_index)` and `right_child(current_index) returns the position of
                    // leaf in the whole tree (represented as a list in level order). We need to shift it
                    // by `-upper_bound` to get the index in `leaf_nodes` list.

                    // similarly, we need to rescale i by start_index
                    // to get the index outside the slice and in the level-ordered list of nodes

                    let current_index = i + start_index;
                    let left_leaf_index = left_child(current_index) - upper_bound;
                    let right_leaf_index = right_child(current_index) - upper_bound;

                    *n = P::TwoToOneHash::evaluate(
                        two_to_one_hash_param,
                        P::LeafInnerDigestConverter::convert(
                            leaf_digests[left_leaf_index].clone(),
                        )?,
                        P::LeafInnerDigestConverter::convert(
                            leaf_digests[right_leaf_index].clone(),
                        )?,
                    )?;
                    Ok::<(), crate::Error>(())
                })?;
        }

        // compute the hash values for nodes in every other layer in the tree
        level_indices.reverse();
        for &start_index in &level_indices {
            // The layer beginning `start_index` ends at `upper_bound` (exclusive).
            let upper_bound = left_child(start_index);

            let (nodes_at_level, nodes_at_prev_level) =
                non_leaf_nodes[..].split_at_mut(upper_bound);
            // Iterate over the nodes at the current level, and compute the hash of each node
            cfg_iter_mut!(nodes_at_level[start_index..])
                .enumerate()
                .try_for_each(|(i, n)| {
                    // `left_child(current_index)` and `right_child(current_index) returns the position of
                    // leaf in the whole tree (represented as a list in level order). We need to shift it
                    // by `-upper_bound` to get the index in `leaf_nodes` list.

                    // similarly, we need to rescale i by start_index
                    // to get the index outside the slice and in the level-ordered list of nodes
                    let current_index = i + start_index;
                    let left_leaf_index = left_child(current_index) - upper_bound;
                    let right_leaf_index = right_child(current_index) - upper_bound;

                    // need for unwrap as Box<Error> does not implement trait Send
                    *n = P::TwoToOneHash::compress(
                        two_to_one_hash_param,
                        nodes_at_prev_level[left_leaf_index].clone(),
                        nodes_at_prev_level[right_leaf_index].clone(),
                    )?;
                    Ok::<_, crate::Error>(())
                })?;
        }
        Ok(MerkleTree {
            leaf_nodes: leaf_digests,
            non_leaf_nodes,
            height: tree_height,
            leaf_hash_param: leaf_hash_param.clone(),
            two_to_one_hash_param: two_to_one_hash_param.clone(),
        })
    }

    /// Returns the root of the Merkle tree.
    pub fn root(&self) -> P::InnerDigest {
        self.non_leaf_nodes[0].clone()
    }

    /// Returns the height of the Merkle tree.
    pub fn height(&self) -> usize {
        self.height
    }

    /// Given the `index` of a leaf, returns the digest of its leaf sibling
    pub fn get_leaf_sibling_hash(&self, index: usize) -> P::LeafDigest {
        if index & 1 == 0 {
            // leaf is left child
            self.leaf_nodes[index + 1].clone()
        } else {
            // leaf is right child
            self.leaf_nodes[index - 1].clone()
        }
    }

    /// Returns the authentication path from leaf at `index` to root, as a Vec of digests
    fn compute_auth_path(&self, index: usize) -> Vec<P::InnerDigest> {
        // gather basic tree information
        let tree_height = tree_height(self.leaf_nodes.len());

        // Get Leaf hash, and leaf sibling hash,
        let leaf_index_in_tree = convert_index_to_last_level(index, tree_height);

        // path.len() = `tree height - 2`, the two missing elements being the leaf sibling hash and the root
        let mut path = Vec::with_capacity(tree_height - 2);
        // Iterate from the bottom layer after the leaves, to the top, storing all sibling node's hash values.
        let mut current_node = parent(leaf_index_in_tree).unwrap();
        while !is_root(current_node) {
            let sibling_node = sibling(current_node).unwrap();
            path.push(self.non_leaf_nodes[sibling_node].clone());
            current_node = parent(current_node).unwrap();
        }

        debug_assert_eq!(path.len(), tree_height - 2);

        // we want to make path from root to bottom
        path.reverse();
        path
    }

    /// Returns the authentication path from leaf at `index` to root.
    pub fn generate_proof(&self, index: usize) -> Result<Path<P>, crate::Error> {
        let path = self.compute_auth_path(index);
        Ok(Path {
            leaf_index: index,
            auth_path: path,
            leaf_sibling_hash: self.get_leaf_sibling_hash(index),
        })
    }

    /// Returns a MultiPath (multiple authentication paths in compressed form, with Front Incremental Encoding),
    /// from every leaf to root.
    /// Note that for compression efficiency, the indexes are internally sorted.
    /// For sorted indexes, MultiPath contains:
    /// `2*( (num_leaves.log2()-1).pow(2) - (num_leaves.log2()-2) )`
    /// instead of
    /// `num_leaves*(num_leaves.log2()-1)`
    /// When verifying the proof, leaves hashes should be supplied in order, that is:
    /// ```ignore
    /// let ordered_leaves: Vec<_> = self.leaf_indexes.into_iter().map(|i| leaves[i]).collect();
    /// ```
    pub fn generate_multi_proof(
        &self,
        indexes: impl IntoIterator<Item = usize>,
    ) -> Result<MultiPath<P>, crate::Error> {
        // pruned and sorted for encoding efficiency
        let indexes: BTreeSet<usize> = indexes.into_iter().collect();

        //let auth_paths = Vec::with_capacity(indexes.len());
        let mut auth_paths_prefix_lenghts: Vec<usize> = Vec::with_capacity(indexes.len());
        let mut auth_paths_suffixes: Vec<Vec<P::InnerDigest>> = Vec::with_capacity(indexes.len());

        let mut leaf_siblings_hashes = Vec::with_capacity(indexes.len());

        let mut prev_path = Vec::new();

        for index in &indexes {
            leaf_siblings_hashes.push(self.get_leaf_sibling_hash(*index));

            let path = self.compute_auth_path(*index);

            // incremental encoding
            let (prefix_len, suffix) = prefix_encode_path(&prev_path, &path);
            auth_paths_prefix_lenghts.push(prefix_len);
            auth_paths_suffixes.push(suffix);
            prev_path = path;
        }

        Ok(MultiPath {
            leaf_indexes: Vec::from_iter(indexes),
            auth_paths_prefix_lenghts,
            auth_paths_suffixes,
            leaf_siblings_hashes,
        })
    }

    /// Given the index and new leaf, return the hash of leaf and an updated path in order from root to bottom non-leaf level.
    /// This does not mutate the underlying tree.
    fn updated_path<T: Borrow<P::Leaf>>(
        &self,
        index: usize,
        new_leaf: T,
    ) -> Result<(P::LeafDigest, Vec<P::InnerDigest>), crate::Error> {
        // calculate the hash of leaf
        let new_leaf_hash: P::LeafDigest = P::LeafHash::evaluate(&self.leaf_hash_param, new_leaf)?;

        // calculate leaf sibling hash and locate its position (left or right)
        let (leaf_left, leaf_right) = if index & 1 == 0 {
            // leaf on left
            (&new_leaf_hash, &self.leaf_nodes[index + 1])
        } else {
            (&self.leaf_nodes[index - 1], &new_leaf_hash)
        };

        // calculate the updated hash at bottom non-leaf-level
        let mut path_bottom_to_top = Vec::with_capacity(self.height - 1);
        {
            path_bottom_to_top.push(P::TwoToOneHash::evaluate(
                &self.two_to_one_hash_param,
                P::LeafInnerDigestConverter::convert(leaf_left.clone())?,
                P::LeafInnerDigestConverter::convert(leaf_right.clone())?,
            )?);
        }

        // then calculate the updated hash from bottom to root
        let leaf_index_in_tree = convert_index_to_last_level(index, self.height);
        let mut prev_index = parent(leaf_index_in_tree).unwrap();
        while !is_root(prev_index) {
            let (left_child, right_child) = if is_left_child(prev_index) {
                (
                    path_bottom_to_top.last().unwrap(),
                    &self.non_leaf_nodes[sibling(prev_index).unwrap()],
                )
            } else {
                (
                    &self.non_leaf_nodes[sibling(prev_index).unwrap()],
                    path_bottom_to_top.last().unwrap(),
                )
            };
            let evaluated =
                P::TwoToOneHash::compress(&self.two_to_one_hash_param, left_child, right_child)?;
            path_bottom_to_top.push(evaluated);
            prev_index = parent(prev_index).unwrap();
        }

        debug_assert_eq!(path_bottom_to_top.len(), self.height - 1);
        let path_top_to_bottom: Vec<_> = path_bottom_to_top.into_iter().rev().collect();
        Ok((new_leaf_hash, path_top_to_bottom))
    }

    /// Update the leaf at `index` to updated leaf.
    /// ```tree_diagram
    ///         [A]
    ///        /   \
    ///      [B]    C
    ///     / \   /  \
    ///    D [E] F    H
    ///   .. / \ ....
    ///    [I] J
    /// ```
    /// update(3, {new leaf}) would swap the leaf value at `[I]` and cause a recomputation of `[A]`, `[B]`, and `[E]`.
    pub fn update(&mut self, index: usize, new_leaf: &P::Leaf) -> Result<(), crate::Error> {
        assert!(index < self.leaf_nodes.len(), "index out of range");
        let (updated_leaf_hash, mut updated_path) = self.updated_path(index, new_leaf)?;
        self.leaf_nodes[index] = updated_leaf_hash;
        let mut curr_index = convert_index_to_last_level(index, self.height);
        for _ in 0..self.height - 1 {
            curr_index = parent(curr_index).unwrap();
            self.non_leaf_nodes[curr_index] = updated_path.pop().unwrap();
        }
        Ok(())
    }

    /// Update the leaf and check if the updated root is equal to `asserted_new_root`.
    ///
    /// Tree will not be modified if the check fails.
    pub fn check_update<T: Borrow<P::Leaf>>(
        &mut self,
        index: usize,
        new_leaf: &P::Leaf,
        asserted_new_root: &P::InnerDigest,
    ) -> Result<bool, crate::Error> {
        assert!(index < self.leaf_nodes.len(), "index out of range");
        let (updated_leaf_hash, mut updated_path) = self.updated_path(index, new_leaf)?;
        if &updated_path[0] != asserted_new_root {
            return Ok(false);
        }
        self.leaf_nodes[index] = updated_leaf_hash;
        let mut curr_index = convert_index_to_last_level(index, self.height);
        for _ in 0..self.height - 1 {
            curr_index = parent(curr_index).unwrap();
            self.non_leaf_nodes[curr_index] = updated_path.pop().unwrap();
        }
        Ok(true)
    }
}

/// Returns the height of the tree, given the number of leaves.
#[inline]
fn tree_height(num_leaves: usize) -> usize {
    if num_leaves == 1 {
        return 1;
    }

    (ark_std::log2(num_leaves) as usize) + 1
}
/// Returns true iff the index represents the root.
#[inline]
fn is_root(index: usize) -> bool {
    index == 0
}

/// Returns the index of the left child, given an index.
#[inline]
fn left_child(index: usize) -> usize {
    2 * index + 1
}

/// Returns the index of the right child, given an index.
#[inline]
fn right_child(index: usize) -> usize {
    2 * index + 2
}

/// Returns the index of the sibling, given an index.
#[inline]
fn sibling(index: usize) -> Option<usize> {
    if index == 0 {
        None
    } else if is_left_child(index) {
        Some(index + 1)
    } else {
        Some(index - 1)
    }
}

/// Returns true iff the given index represents a left child.
#[inline]
fn is_left_child(index: usize) -> bool {
    index % 2 == 1
}

/// Returns the index of the parent, given an index.
#[inline]
fn parent(index: usize) -> Option<usize> {
    if index > 0 {
        Some((index - 1) >> 1)
    } else {
        None
    }
}

#[inline]
fn convert_index_to_last_level(index: usize, tree_height: usize) -> usize {
    index + (1 << (tree_height - 1)) - 1
}

/// Encodes path with Incremental Encoding by comparing with prev_path
/// Returns the prefix length and the suffix to append during decoding
/// Example:
/// If `prev_path` is vec![C,D] and `path` is vec![C,E] (where C,D,E are hashes)
/// `prefix_encode_path` returns 1,vec![E]

#[inline]
fn prefix_encode_path<T>(prev_path: &Vec<T>, path: &Vec<T>) -> (usize, Vec<T>)
where
    T: Eq + Clone,
{
    let prefix_length = prev_path
        .iter()
        .zip(path.iter())
        .take_while(|(a, b)| a == b)
        .count();

    (prefix_length, path[prefix_length..].to_vec())
}

fn prefix_decode_path<T>(prev_path: &Vec<T>, prefix_len: usize, suffix: &Vec<T>) -> Vec<T>
where
    T: Eq + Clone,
{
    if prefix_len == 0 {
        suffix.clone()
    } else {
        vec![prev_path[0..prefix_len].to_vec(), suffix.clone()].concat()
    }
}

// ========================================================================= //
// Merkle Tree Range Proofs (Batch Proofs)                                   //
// ========================================================================= //

/// # Merkle Tree Range Proofs
///
/// A Merkle range proof, often called a batch proof or multiproof, allows for
/// the efficient verification of a contiguous range of leaves within a Merkle tree.
/// Instead of providing individual Merkle proofs for each leaf in the range,
/// a single, more compact `RangeProof` is generated.
///
/// ## High-Level Idea
///
/// The core idea is to provide:
/// 1.  All the leaves within the specified range `[start, end]`.
/// 2.  A minimal set of sibling hashes from *outside* this range that are
///     necessary to reconstruct the path to the Merkle root.
///
/// The proof generation process involves:
/// -   Iterating upwards from the leaf level.
/// -   At each level, if the current "span" of nodes derived from the initial
///     range has "exposed" left or right edges (i.e., a node at the edge of
///     the span is a right child without its left partner in the span, or a
///     left child without its right partner in the span), the hash of that
///     missing partner (a "boundary sibling") is included in the proof.
/// -   This continues until the span of nodes coalesces under a single common
///     ancestor (the Lowest Common Ancestor, or LCA, of the original range).
/// -   From this LCA upwards, the proof includes the siblings of the nodes
///     that form the direct path from the LCA to the tree root (similar to a
///     standard Merkle path).
///
/// The verification process involves:
/// -   Taking the leaves within the proven range.
/// -   Hashing them pairwise, level by level.
/// -   When a hash operation requires a partner node that is not derivable from
///     the initial range, the verifier takes the corresponding sibling hash
///     from the proof. The `sibling_is_left` flags guide the verifier on
///     whether to place the proof sibling to the left or right in the hash input.
/// -   This process continues until a single root hash is computed, which is
///     then compared against the expected Merkle root of the entire tree.
///
/// This method is significantly more efficient than sending multiple individual
/// proofs, especially for large ranges, as common internal nodes in the paths
/// are effectively shared and not re-proven or re-transmitted.

/// Represents a Merkle proof for a contiguous range of leaves `[start, end]`.
///
/// This structure contains the necessary information for a verifier to
/// confirm that the given leaves in the range `[start, end]` are indeed part of
/// a Merkle tree with a specific root, using a minimal set of additional
/// sibling hashes.
#[derive(Clone, CanonicalSerialize, CanonicalDeserialize, Debug)]
#[cfg_attr(feature = "bincode", derive(Encode, Decode))]
pub struct RangeProof<P: Config> {
    /// The inclusive start index of the leaf range in the original Merkle tree.
    pub start: usize,
    /// The inclusive end index of the leaf range in the original Merkle tree.
    pub end: usize,
    /// A list of sibling hashes required to reconstruct the Merkle root.
    /// These are always `InnerDigest`s. If a required sibling is a leaf,
    /// its `LeafDigest` is converted to an `InnerDigest` by the prover.
    /// The order is crucial: they are ordered as a verifier would encounter
    /// them when climbing the tree from the leaves, level by level, processing
    /// boundary siblings first, then LCA path siblings.
    pub sibling_hashes: Vec<P::InnerDigest>,
    /// For each hash in `sibling_hashes`, this flag indicates if that sibling
    /// was a *left* child relative to the node or subtree being computed by the
    /// verifier.
    /// - `true`: The sibling hash corresponds to a left child.
    /// - `false`: The sibling hash corresponds to a right child.
    pub sibling_is_left: Vec<bool>,
    /// The height of the original Merkle tree from which this proof was generated.
    /// (A tree with 1 leaf has height 1; 2 leaves height 2; 2^k leaves height k+1).
    pub tree_height: usize,
}

impl<P: Config> MerkleTree<P> {
    /// Generates a range proof for the leaves in the inclusive range
    /// `[start_leaf_idx, end_leaf_idx]`.
    ///
    /// The proof allows a verifier, given the leaves in this range, to
    /// reconstruct the Merkle root and verify their inclusion.
    ///
    /// # Arguments
    /// * `start_leaf_idx`: The 0-indexed start of the leaf range (inclusive).
    /// * `end_leaf_idx`: The 0-indexed end of the leaf range (inclusive).
    ///
    /// # Errors
    /// Returns an error if the range is invalid (e.g., out of bounds, start > end).
    ///
    /// # Panics
    /// This function might panic if internal array indexing fails due to
    /// inconsistent tree structure, though this should be caught by range checks.
    pub fn generate_range_proof(
        &self,
        start_leaf_idx: usize,
        end_leaf_idx: usize,
    ) -> Result<RangeProof<P>, Error>
    where
    // Required for converting LeafDigest to InnerDigest for leaf siblings
        Vec<P::InnerDigest>: FromIterator<
            <<P as Config>::LeafInnerDigestConverter as DigestConverter<
                <P as Config>::LeafDigest,
                <<P as Config>::TwoToOneHash as TwoToOneCRHScheme>::Input,
            >>::TargetType,
        >,
        <<P as Config>::LeafInnerDigestConverter as DigestConverter<
            <P as Config>::LeafDigest,
            <<P as Config>::TwoToOneHash as TwoToOneCRHScheme>::Input,
        >>::TargetType: Clone, // Required by the `collect` operation
    {
        let tree_h = self.height(); // Height of the tree (e.g., 1 for 1 leaf, 2 for 2 leaves)
        if start_leaf_idx > end_leaf_idx || end_leaf_idx >= self.leaf_nodes.len() {
            return Err(Error::InvalidParameters(format!(
                "Range proof generation: Range [{},{}] is out of bounds or invalid for a tree with {} leaves.",
                start_leaf_idx,
                end_leaf_idx,
                self.leaf_nodes.len()
            )));
        }

        let mut proof_sibling_hashes: Vec<P::InnerDigest> = Vec::new();
        let mut proof_sibling_is_left: Vec<bool> = Vec::new();

        if start_leaf_idx == end_leaf_idx {
            // Case 1: Range covers a single leaf.
            // Generate a standard Merkle path and adapt it.
            let single_path = self.generate_proof(start_leaf_idx)?;

            // Add the leaf's direct sibling (converted to InnerDigest)
            let leaf_sibling_digest = single_path.leaf_sibling_hash;
            let inner_digest_of_leaf_sibling_tt =
                P::LeafInnerDigestConverter::convert(leaf_sibling_digest)?;
            let collected_sibling: Vec<P::InnerDigest> =
                ark_std::iter::once(inner_digest_of_leaf_sibling_tt).collect();

            if collected_sibling.is_empty() {
                // Should not happen if conversion is successful and returns one item
                return Err(Error::InternalError(
                    "Failed to convert leaf sibling for single leaf range proof".into(),
                ));
            }
            proof_sibling_hashes.push(collected_sibling[0].clone());
            // If start_leaf_idx is odd, it's a right child, so its sibling is left.
            let is_leaf_sibling_left = (start_leaf_idx & 1) != 0;
            proof_sibling_is_left.push(is_leaf_sibling_left);

            // Add inner node siblings from the authentication path (bottom-up)
            let mut current_node_parent_idx_in_level = start_leaf_idx >> 1;
            // single_path.auth_path is ordered from root's child down to leaf's parent's sibling.
            // We need to add them in reverse order (bottom-up for verifier).
            for inner_sibling_hash in single_path.auth_path.iter().rev() {
                proof_sibling_hashes.push(inner_sibling_hash.clone());
                let is_inner_sibling_left = (current_node_parent_idx_in_level & 1) != 0;
                proof_sibling_is_left.push(is_inner_sibling_left);
                current_node_parent_idx_in_level >>= 1;
            }
        } else {
            // Case 2: Range covers multiple leaves.
            let mut current_span_min_idx = start_leaf_idx;
            let mut current_span_max_idx = end_leaf_idx;

            // Iterate for each level of *inputs* to the hashing process.
            // input_level_num = 0 means inputs are leaves.
            // The loop goes up to tree_h - 1 levels of hashing.
            // The highest input_level_num processed will be tree_h - 2,
            // whose outputs are at level tree_h - 1 (the root level).
            for input_level_num in 0..(tree_h - 1) {
                let parent_of_min_idx = current_span_min_idx >> 1;
                let parent_of_max_idx = current_span_max_idx >> 1;

                if parent_of_min_idx == parent_of_max_idx {
                    // The span has coalesced under a common ancestor (LCA).
                    // Now, collect siblings along the path from this LCA's parent up to the root.
                    let lca_parent_level_idx = input_level_num; // Level of the LCA's parent (0-indexed from leaf-parent level)
                    let mut current_path_node_idx_in_its_level = parent_of_min_idx; // Index of LCA in its level

                    // Iterate from the LCA's level up to the level *before* the root.
                    // path_level: 0-indexed from the level of parents-of-leaves.
                    // tree_h - 2 is the path_level for children of the root.
                    for path_level in lca_parent_level_idx..(tree_h - 2) {
                        let sibling_idx_in_level = current_path_node_idx_in_its_level ^ 1;

                        // Depth in non_leaf_nodes array (root is depth 0)
                        // A node at path_level 'k' (0-indexed from M-level/parents-of-leaves)
                        // is at depth 'tree_h - 2 - k' in the non_leaf_nodes array.
                        let depth_of_this_level_in_non_leaf_array = (tree_h - 2) - path_level;
                        let level_offset_in_non_leaf = (1 << depth_of_this_level_in_non_leaf_array) - 1;
                        let sibling_abs_idx = level_offset_in_non_leaf + sibling_idx_in_level;

                        if sibling_abs_idx >= self.non_leaf_nodes.len() {
                            return Err(Error::InternalError(
                                format!("Calculated sibling_abs_idx {} out of bounds for non_leaf_nodes (len {}) at path_level {}. LCA path logic error.",
                                        sibling_abs_idx, self.non_leaf_nodes.len(), path_level)
                            ));
                        }

                        let sibling_hash = self.non_leaf_nodes[sibling_abs_idx].clone();
                        // is_sibling_left is true if the sibling is to the left of the node on path.
                        // If current_path_node_idx_in_its_level is odd (right child), its sibling is left.
                        let is_sibling_left = (current_path_node_idx_in_its_level & 1) != 0;
                        proof_sibling_hashes.push(sibling_hash);
                        proof_sibling_is_left.push(is_sibling_left);
                        current_path_node_idx_in_its_level >>= 1; // Move to parent for the next higher level
                    }
                    break; // All necessary siblings for the coalesced path collected
                }

                // Collect boundary siblings if the span has not yet coalesced.
                let num_nodes_at_input_level = self.leaf_nodes.len() >> input_level_num;

                // Left boundary: if min_idx is a right child, its left sibling is needed.
                if (current_span_min_idx & 1) != 0 {
                    let sibling_idx = current_span_min_idx - 1; // Sibling is to the left
                    let sib_hash = if input_level_num == 0 { // Sibling is a leaf
                        let tt = P::LeafInnerDigestConverter::convert(self.leaf_nodes[sibling_idx].clone())?;
                        ark_std::iter::once(tt).collect::<Vec<P::InnerDigest>>().pop()
                            .ok_or_else(|| Error::InternalError("Conversion of left boundary leaf sibling failed".into()))?
                    } else { // Sibling is an inner node
                        let depth = (tree_h - 1) - input_level_num; // Depth of nodes at current_span_min_idx
                        let offset = (1 << depth) - 1; // Offset to the start of this level in non_leaf_nodes
                        self.non_leaf_nodes[offset + sibling_idx].clone()
                    };
                    proof_sibling_hashes.push(sib_hash);
                    proof_sibling_is_left.push(true); // Sibling is to the left of the path
                }

                // Right boundary: if max_idx is a left child, its right sibling is needed.
                if (current_span_max_idx & 1) == 0 {
                    let sibling_idx = current_span_max_idx + 1; // Sibling is to the right
                    if sibling_idx < num_nodes_at_input_level { // Ensure sibling is within level bounds
                        let sib_hash = if input_level_num == 0 { // Sibling is a leaf
                            let tt = P::LeafInnerDigestConverter::convert(self.leaf_nodes[sibling_idx].clone())?;
                            ark_std::iter::once(tt).collect::<Vec<P::InnerDigest>>().pop()
                                .ok_or_else(|| Error::InternalError("Conversion of right boundary leaf sibling failed".into()))?
                        } else { // Sibling is an inner node
                            let depth = (tree_h - 1) - input_level_num;
                            let offset = (1 << depth) - 1;
                            self.non_leaf_nodes[offset + sibling_idx].clone()
                        };
                        proof_sibling_hashes.push(sib_hash);
                        proof_sibling_is_left.push(false); // Sibling is to the right of the path
                    }
                }
                // Move to the parent level for the next iteration.
                current_span_min_idx >>= 1;
                current_span_max_idx >>= 1;
            }
        }

        Ok(RangeProof {
            start: start_leaf_idx,
            end: end_leaf_idx,
            sibling_hashes: proof_sibling_hashes,
            sibling_is_left: proof_sibling_is_left,
            tree_height: tree_h,
        })
    }
}


impl<P: Config> RangeProof<P>
where
    P::Leaf: Sized + Debug, // Sized for &[P::Leaf], Debug for potential error messages
// Trait bounds for converting LeafDigest to InnerDigest during verification
    Vec<P::InnerDigest>: FromIterator<
        <<P as Config>::LeafInnerDigestConverter as DigestConverter<
            <P as Config>::LeafDigest,
            <<P as Config>::TwoToOneHash as TwoToOneCRHScheme>::Input,
        >>::TargetType,
    >,
    <<P as Config>::LeafInnerDigestConverter as DigestConverter<
        <P as Config>::LeafDigest,
        <<P as Config>::TwoToOneHash as TwoToOneCRHScheme>::Input,
    >>::TargetType: Clone + Debug, // Clone for collect, Debug for potential errors
    P::InnerDigest: Debug, // For error messages if root mismatch
    P::LeafDigest: Debug,  // For error messages during leaf processing
    LeafParam<P>: Clone,   // CRH parameters
    TwoToOneParam<P>: Clone, // TwoToOneCRH parameters
{
    /// Verifies a range proof against a set of leaves purported to be in the
    /// specified range `[self.start, self.end]` and an expected Merkle root.
    ///
    /// # Arguments
    /// * `leaf_hash_params`: Parameters for the leaf hashing scheme.
    /// * `two_to_one_params`: Parameters for the inner node hashing scheme.
    /// * `expected_root_digest`: The expected Merkle root of the entire tree.
    /// * `leaves_in_range`: A slice containing only the leaves that fall within
    ///   the proof's range `[self.start, self.end]`. The order must match the
    ///   original tree's leaf order for this range.
    ///
    /// # Returns
    /// `Ok(true)` if the proof is valid for the given leaves and root.
    /// `Ok(false)` if the proof is invalid.
    /// `Err(Error)` if an issue occurs during verification (e.g., parameter
    /// mismatch, internal error).
    pub fn verify(
        &self,
        leaf_hash_params: &LeafParam<P>,
        two_to_one_params: &TwoToOneParam<P>,
        expected_root_digest: &P::InnerDigest,
        leaves_in_range: &[P::Leaf],
    ) -> Result<bool, Error> {
        // Validate that the number of provided leaves matches the proof's range.
        let expected_num_leaves_in_range = if self.start <= self.end {
            self.end - self.start + 1
        } else if self.start == 0 && self.end == 0 && leaves_in_range.is_empty() {
            // Handles a potential edge case for a proof over an empty range [0,0] if tree was empty.
            // Or if start=0, end=0 means one leaf, but leaves_in_range is empty.
            // This path is generally for an empty or single-leaf tree proof where leaves_in_range might be empty.
            0
        } else {
            return Err(Error::InvalidParameters(format!(
                "RangeProof verification: Proof range start {} > end {} is invalid.", self.start, self.end
            )));
        };

        if leaves_in_range.len() != expected_num_leaves_in_range {
            return Err(Error::InvalidParameters(format!(
                "RangeProof verification: Mismatch in number of leaves. Proof claims range [{},{}] ({} leaves), but {} leaves were provided.",
                self.start, self.end, expected_num_leaves_in_range, leaves_in_range.len()
            )));
        }

        if self.sibling_hashes.len() != self.sibling_is_left.len() {
            return Err(Error::InvalidParameters(
                "RangeProof verification: Mismatch in proof structure (sibling_hashes vs sibling_is_left lengths).".into()
            ));
        }

        // Initialize current_nodes_info with (original_leaf_index, InnerDigest of leaf).
        // These are the base nodes derived from the leaves_in_range.
        let mut current_nodes_info: Vec<(usize, P::InnerDigest)> = Vec::with_capacity(leaves_in_range.len());
        if self.start <= self.end { // Ensure there's a valid range to process
            for (i, leaf_data) in leaves_in_range.iter().enumerate() {
                let original_leaf_idx = self.start + i; // Global index in the original tree
                let leaf_digest = P::LeafHash::evaluate(leaf_hash_params, leaf_data)?;
                let inner_digest_tt = P::LeafInnerDigestConverter::convert(leaf_digest)?;
                let collected_inner_digest: Vec<P::InnerDigest> = ark_std::iter::once(inner_digest_tt).collect();

                current_nodes_info.push((original_leaf_idx, collected_inner_digest.get(0).cloned()
                    .ok_or_else(|| Error::InternalError("Leaf digest conversion yielded no result.".into()))?));
            }
        }

        let mut sibling_proof_idx = 0;
        let tree_h = self.tree_height; // Use height from the proof

        // Iterate for each level of hashing.
        // level_of_inputs = 0 means inputs are leaves (or their InnerDigest equivalents).
        // The loop runs tree_h - 1 times, corresponding to the number of hashing levels.
        for level_of_inputs in 0..(tree_h - 1) {
            if current_nodes_info.is_empty() && sibling_proof_idx == self.sibling_hashes.len() {
                // This can happen if the original range was empty and the tree itself was empty or had a default root.
                // Or if the proof is for a single node that is the root.
                if tree_h == 0 || (tree_h == 1 && current_nodes_info.is_empty()) {
                    return Ok(P::InnerDigest::default() == *expected_root_digest);
                }
                // If not an empty/single-node tree, but current_nodes is empty and all siblings used,
                // it implies the root should have been formed by the last sibling processing step.
                // This state should ideally be caught by the check after the loop.
                // If we are here, it means we expected more levels of hashing.
                return Ok(false); // Not enough levels processed to form the root.
            }

            let mut next_level_nodes_info: Vec<(usize, P::InnerDigest)> = Vec::new();
            let mut list_iter_idx = 0; // Iterator for current_nodes_info

            while list_iter_idx < current_nodes_info.len() {
                let (current_orig_idx, current_hash) = current_nodes_info[list_iter_idx].clone();
                // current_idx_in_level is the index of this node *within its current processing level*
                // in the context of the original tree.
                let current_idx_in_level = current_orig_idx >> level_of_inputs;

                let left_node_hash: P::InnerDigest;
                let right_node_hash: P::InnerDigest;
                // parent_representative_orig_idx tracks the original global index of the
                // leftmost leaf that falls under the subtree of the parent node being computed.
                let parent_representative_orig_idx: usize;

                if (current_idx_in_level & 1) == 0 { // Current node from list is a Left child
                    left_node_hash = current_hash;
                    parent_representative_orig_idx = current_orig_idx;
                    list_iter_idx += 1;

                    // Try to find Right partner for this Left child.
                    if list_iter_idx < current_nodes_info.len() && (current_nodes_info[list_iter_idx].0 >> level_of_inputs) == current_idx_in_level + 1 {
                        // Right partner is the next node in current_nodes_info.
                        right_node_hash = current_nodes_info[list_iter_idx].1.clone();
                        list_iter_idx += 1;
                    } else { // Right partner must come from the proof.
                        if sibling_proof_idx >= self.sibling_hashes.len() {
                            return Ok(false); // Proof ended prematurely.
                        }
                        if self.sibling_is_left[sibling_proof_idx] {
                            return Ok(false); // Proof structure error: expected right sibling, got left.
                        }
                        right_node_hash = self.sibling_hashes[sibling_proof_idx].clone();
                        sibling_proof_idx += 1;
                    }
                } else { // Current node from list is a Right child
                    right_node_hash = current_hash;
                    list_iter_idx += 1;

                    // Left partner must come from the proof.
                    if sibling_proof_idx >= self.sibling_hashes.len() {
                        return Ok(false); // Proof ended prematurely.
                    }
                    if !self.sibling_is_left[sibling_proof_idx] {
                        return Ok(false); // Proof structure error: expected left sibling, got right.
                    }
                    left_node_hash = self.sibling_hashes[sibling_proof_idx].clone();
                    // The parent's representative index is determined by the left child.
                    // This left child (from proof) would cover original indices starting from
                    // (current_idx_in_level - 1) shifted back to the leaf level.
                    parent_representative_orig_idx = (current_idx_in_level - 1) << level_of_inputs;
                    sibling_proof_idx += 1;
                }
                let parent_hash = P::TwoToOneHash::compress(two_to_one_params, &left_node_hash, &right_node_hash)?;
                next_level_nodes_info.push((parent_representative_orig_idx, parent_hash));
            }
            current_nodes_info = next_level_nodes_info;

            // Optimization: If root is formed and all siblings consumed, can return early.
            if current_nodes_info.len() == 1 && sibling_proof_idx == self.sibling_hashes.len() {
                // Check if this level's output is indeed the root level.
                // level_of_inputs is 0-indexed. After tree_h-1 hashing steps, we get the root.
                // So, if level_of_inputs == tree_h - 2, the next_level_nodes_info contains the root.
                if level_of_inputs == tree_h - 2 {
                    return Ok(&current_nodes_info[0].1 == expected_root_digest);
                }
            }
        }

        // After all levels, check the final state.
        // We should have exactly one node left (the computed root) and all proof siblings should have been consumed.
        if current_nodes_info.len() == 1 && sibling_proof_idx == self.sibling_hashes.len() {
            Ok(&current_nodes_info[0].1 == expected_root_digest)
        } else {
            Ok(false) // Proof verification failed (e.g., wrong number of nodes, or siblings left over/not enough)
        }
    }
}
