//! Implements a Data Availability Sampling (DAS) scheme based on the EIP-7594 (PeerDAS)
//! specification. This scheme uses per-cell KZG proofs to ensure data availability,
//! allowing light clients to verify parts of the data without downloading entire blobs.
//!
use crate::das_executor::DataFraction;
use crate::network::SizeMetrics;
use crate::schemes::DASScheme;
use bincode::{Decode, Encode};
use kzg::Fr;
use rust_eth_kzg::{
    constants::{
        BYTES_PER_BLOB, BYTES_PER_CELL, BYTES_PER_COMMITMENT, BYTES_PER_PROOF, CELLS_PER_EXT_BLOB,
        FIELD_ELEMENTS_PER_BLOB,
    },
    generate_insecure_trusted_setup, Cell, CellRef, DASContext, KZGCommitment, KZGProof, Scalar,
    UsePrecomp,
};
use rust_kzg_blst::types::{fr::FsFr, g1::FsG1, kzg_settings::FsKZGSettings};
use std::collections::HashMap;
use std::time::Instant;
// --- Helper Functions ---

/// Converts a single `FsFr` from the `rust-kzg-blst` library to a `bls12_381::Scalar`.
///
/// This function bridges the type difference between the benchmark framework's native
/// field element (`FsFr`) and the type expected by the `rust-eth-kzg` library (`Scalar`).
fn convert_fsfr_to_scalar(fr: &FsFr) -> Scalar {
    let bytes = fr.to_bytes();
    // The EIP-7594 library expects scalars in big-endian format.
    Scalar::from_bytes_be(&bytes).unwrap()
}

// --- Proof Package Definition ---

/// Represents the proof package for the EIP-7594 DAS scheme.
///
/// This structure functions as an Erasure Code Commitment (ECC). It contains all the
/// necessary components for a light client to verify the availability of a data sample.
///
/// ### Framework Correlation:
/// - **Commitment (`com`):** The `commitments` vector contains the KZG commitments to the
///   original data blobs. These are the primary, succinct commitments.
/// - **Encoding (`π`):** The encoding is formed by the sharded data (`cells`) paired with
///   their corresponding `proofs`.
/// - **Position-Binding:** The per-cell `proofs` cryptographically link each `cell` to its
///   original `commitment` at a specific position, ensuring a commitment cannot be opened
///   to two different values at the same position.
#[derive(Clone, Encode, Decode, Debug)]
pub struct KZG7594EthProofPack {
    /// A list of unique KZG commitments for all processed blobs.
    pub commitments: Vec<KZGCommitment>,
    /// Maps each cell in the package back to its parent commitment in the `commitments` vector.
    pub cell_commitment_indices: Vec<u64>,
    /// The original index of each cell within its extended blob (e.g., 0 to 1023).
    pub cell_indices: Vec<u64>,
    /// The erasure-coded data shares (the "encoding"). Stored on the heap via `Box`
    /// to avoid stack overflow with large cell sizes.
    pub cells: Vec<Box<Cell>>,
    /// The KZG proof corresponding to each cell, providing position-binding.
    pub proofs: Vec<KZGProof>,
}

// --- DAS Scheme Implementation ---

/// Implements the DAS scheme based on EIP-7594 (PeerDAS).
pub struct KZG7594Eth {
    ctx: DASContext,
}

impl KZG7594Eth {
    pub fn new() -> Self {
        let setup = generate_insecure_trusted_setup(FIELD_ELEMENTS_PER_BLOB, 65);
        Self {
            ctx: DASContext::new(&setup, UsePrecomp::No),
        }
    }
}

impl DASScheme<KZG7594EthProofPack> for KZG7594Eth {
    fn name(&self) -> &'static str {
        "KZG7594Eth"
    }

    /// Generates the commitments, proofs, and sharded data (cells) for the given input.
    ///
    /// This function implements the `Com` (Commit) algorithm of the Erasure Code Commitment scheme.
    /// It performs the following steps:
    /// 1.  **Data Preparation**: Flattens the input data and converts it to the `Scalar` type
    ///     required by the underlying cryptographic library.
    /// 2.  **Standardization**: Chunks the data into standard 4096-element blobs, as required
    ///     by the EIP-7594 specification.
    /// 3.  **Proof Generation**: For each blob, it computes a KZG commitment, performs 2x erasure
    ///     coding to get an extended set of evaluations, and generates a KZG proof for each
    ///     resulting cell.
    /// 4.  **Packaging**: Bundles all artifacts into a "full" package for archival and a "fractional"
    ///     package for sampling verification.
    fn prove(
        &self,
        input_data: &Vec<Vec<FsFr>>,
        _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        _ts: &FsKZGSettings,
        data_fraction: &DataFraction,
    ) -> (
        Vec<FsG1>,
        Vec<FsG1>,
        KZG7594EthProofPack,
        Vec<FsG1>,
        Vec<FsG1>,
        KZG7594EthProofPack,
        HashMap<String, f64>,
    ) {
        let mut metrics = HashMap::new();

        let data_prep_time = Instant::now();
        // 1. Prepare and standardize the input data.
        // Make the scalars vector mutable to add padding.
        let mut scalars: Vec<Scalar> = input_data
            .iter()
            .flat_map(|row| row.iter().map(convert_fsfr_to_scalar))
            .collect();

        // 1. Calculate how many padding elements are needed to reach a full block.
        let remainder = scalars.len() % FIELD_ELEMENTS_PER_BLOB;
        if remainder != 0 {
            let padding_needed = FIELD_ELEMENTS_PER_BLOB - remainder;
            // 2. Extend the data with zero elements.
            scalars.extend(vec![Scalar::from(0u64); padding_needed]);
        }

        // 3. Chunk the data. Since the length is now a multiple of the blob size,
        // this will include all original data plus the new padding.
        let eth_blobs: Vec<_> = scalars.chunks(FIELD_ELEMENTS_PER_BLOB).collect();

        // 2. Initialize vectors to store all generated artifacts.
        let mut all_commitments = Vec::new();
        let mut all_cell_commitment_indices = Vec::new();
        let mut all_cell_indices = Vec::new();
        let mut all_cells: Vec<Box<Cell>> = Vec::new();
        let mut all_proofs = Vec::new();

        metrics.insert(
            "data_preparation".to_string(),
            data_prep_time.elapsed().as_secs_f64(),
        );

        // 3. Process each blob to generate its commitment, cells, and proofs.
        for (blob_idx, blob_scalars) in eth_blobs.iter().enumerate() {
            let blob_bytes: Vec<u8> = blob_scalars.iter().flat_map(|s| s.to_bytes_be()).collect();
            let blob_bytes_arr: [u8; BYTES_PER_BLOB] =
                blob_bytes.try_into().expect("Blob size is incorrect");

            // Generate the commitment and the full set of cells and proofs for the blob.
            let commitment = self
                .ctx
                .blob_to_kzg_commitment(&blob_bytes_arr, &mut metrics)
                .expect("Failed to create commitment");

            let (cells, proofs) = self
                .ctx
                .compute_cells_and_kzg_proofs(&blob_bytes_arr, &mut metrics)
                .expect("Failed to compute cells and proofs");

            let artifact_storage_time = Instant::now();
            // Store the generated artifacts.
            all_commitments.push(commitment);
            all_cells.extend(cells.into_iter().map(Box::new)); // Box cells to store them on the heap.
            all_proofs.extend_from_slice(&proofs);

            // Create index mappings for each new cell.
            for cell_idx in 0..CELLS_PER_EXT_BLOB {
                all_cell_commitment_indices.push(blob_idx as u64);
                all_cell_indices.push(cell_idx as u64);
            }
            *metrics.entry("artifact_storage".to_string()).or_insert(0.0) +=
                artifact_storage_time.elapsed().as_secs_f64();
        }

        let packaging_time = Instant::now();
        // 4. Assemble the full proof package.
        let full_pack = KZG7594EthProofPack {
            commitments: all_commitments.clone(),
            cell_commitment_indices: all_cell_commitment_indices,
            cell_indices: all_cell_indices,
            cells: all_cells.clone(),
            proofs: all_proofs.clone(),
        };

        // 5. Assemble the fractional proof package for sampling.
        let total_sharded_bytes = all_cells.len() * BYTES_PER_CELL;
        let num_fractional_bytes = data_fraction.calculate(total_sharded_bytes);
        // Convert byte count to cell count, rounding up to not miss partial data.
        let num_fractional_cells = (num_fractional_bytes + BYTES_PER_CELL - 1) / BYTES_PER_CELL;
        let num_fractional_cells = num_fractional_cells.min(all_cells.len());

        let fractional_pack = KZG7594EthProofPack {
            commitments: all_commitments, // Verifier needs all unique commitments.
            cell_commitment_indices: full_pack.cell_commitment_indices[..num_fractional_cells]
                .to_vec(),
            cell_indices: full_pack.cell_indices[..num_fractional_cells].to_vec(),
            cells: full_pack.cells[..num_fractional_cells].to_vec(),
            proofs: full_pack.proofs[..num_fractional_cells].to_vec(),
        };
        metrics.insert(
            "packaging".to_string(),
            packaging_time.elapsed().as_secs_f64(),
        );

        // The DASScheme trait requires returning Vec<FsG1>, but this scheme's artifacts are
        // byte-based and stored in the pack, so we return empty vectors.
        (
            Vec::new(),
            Vec::new(),
            full_pack,
            Vec::new(),
            Vec::new(),
            fractional_pack,
            metrics,
        )
    }

    /// Verifies a batch of cell proofs against their corresponding commitments.
    ///
    /// This function implements the `Ver` (Verify) algorithm of the Erasure Code Commitment
    /// scheme. It's the core operation a light client performs to check a data sample.
    ///
    /// It reconstructs the expected input for the `verify_cell_kzg_proof_batch` API and
    /// returns `true` if all proofs in the package are valid.
    fn verify(
        &self,
        _c: Vec<FsG1>,
        _p: Vec<FsG1>,
        pack: &KZG7594EthProofPack,
        _cf: &dyn Fn(&[FsFr], &FsG1) -> FsFr,
        _ts: &FsKZGSettings,
    ) -> bool {
        if pack.cells.is_empty() {
            return true;
        }

        // The verifier API expects a list of commitments that is the same length as the
        // list of cells. We construct this "expanded" list using our commitment indices.
        let expanded_commitments: Vec<&KZGCommitment> = pack
            .cell_commitment_indices
            .iter()
            .map(|&idx| &pack.commitments[idx as usize])
            .collect();

        // The verifier expects references. We get a `&Cell` from our `&Box<Cell>`.
        let cell_refr: Vec<CellRef> = pack.cells.iter().map(|b| b.as_ref().as_ref()).collect();
        let proofs_refr: Vec<&KZGProof> = pack.proofs.iter().collect();

        // Pass the properly structured data to the verifier.
        let verification_result = self.ctx.verify_cell_kzg_proof_batch(
            expanded_commitments,
            &pack.cell_indices,
            cell_refr,
            proofs_refr,
        );

        verification_result.is_ok()
    }

    /// Calculates the size in bytes for the components of the full and fractional proof packages.
    fn size_metrics(
        &self,
        _c: &Vec<FsG1>,
        _p: &Vec<FsG1>,
        full: &KZG7594EthProofPack,
        _fc: &Vec<FsG1>,
        _fp: &Vec<FsG1>,
        frac: &KZG7594EthProofPack,
    ) -> SizeMetrics {
        let full_commitment_size = full.commitments.len() * BYTES_PER_COMMITMENT;
        let full_proof_size = full.proofs.len() * BYTES_PER_PROOF;
        let full_sharded_size = full.cells.len() * BYTES_PER_CELL;

        let frac_commitment_size = frac.commitments.len() * BYTES_PER_COMMITMENT;
        let frac_proof_size = frac.proofs.len() * BYTES_PER_PROOF;
        let frac_sharded_size = frac.cells.len() * BYTES_PER_CELL;

        SizeMetrics::new(
            full_commitment_size,
            full_proof_size,
            full_sharded_size,
            frac_commitment_size,
            frac_proof_size,
            frac_sharded_size,
        )
    }
}
