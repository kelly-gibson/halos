//! Fixed-depth, zero-allocation, domain-separated BLAKE3 binary Merkle tree
//! for `halos-vfs-svc` (`VFS-SPEC §2.3, §5.2`).
//!
//! Domain-separation tags:
//! - `0xFF`: empty tree root (`hash_domain(0xFF, &[])`).
//! - `0x00`: leaf hash (`hash_domain(0x00, &[leaf_digest])`).
//! - `0x01`: internal node (`hash_domain(0x01, &[&left, &right])`).
//! - `0x02`: final root commitment binding `leaf_count` as LE `u32`
//!   (`hash_domain(0x02, &[&leaf_count.to_le_bytes(), &tree_root])`).

use halos_abi::storage::{VFS_MAX_PROOF_DEPTH, VfsProofStep};
use halos_abi::wire::{WireCodec, WireError, WireReader, WireWriter};

use crate::crypto::{Digest, ZERO_DIGEST, ct_eq_32, hash_domain};

/// Maximum Merkle tree depth supported by fixed-size inclusion proofs (`2^16 = 65,536` leaves).
pub const MAX_MERKLE_DEPTH: usize = VFS_MAX_PROOF_DEPTH;

/// Maximum number of leaves addressable by a [`MerkleProof`].
pub const MAX_MERKLE_LEAVES: usize = 1usize << MAX_MERKLE_DEPTH;

/// Domain-separation tag for an empty Merkle tree root.
pub const TAG_EMPTY: u8 = 0xFF;
/// Domain-separation tag for a leaf hash.
pub const TAG_LEAF: u8 = 0x00;
/// Domain-separation tag for an internal binary node.
pub const TAG_NODE: u8 = 0x01;
/// Domain-separation tag for the final `leaf_count`-bound root commitment.
pub const TAG_ROOT: u8 = 0x02;

/// Single-source proof step shared with `halos-abi::VfsProofStep`.
pub type ProofStep = VfsProofStep;

/// Zeroed unused proof step slot.
pub const EMPTY_PROOF_STEP: ProofStep = ProofStep {
    sibling: ZERO_DIGEST,
    is_right: false,
};

/// Fixed-capacity Merkle inclusion proof (zero heap allocation).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MerkleProof {
    /// Active proof steps are stored in `steps[..len as usize]`.
    pub steps: [ProofStep; MAX_MERKLE_DEPTH],
    /// Number of valid steps (`0..=MAX_MERKLE_DEPTH`).
    pub len: u8,
    /// Total number of leaves in the committed tree.
    pub leaf_count: u32,
}

impl MerkleProof {
    /// Empty proof placeholder.
    pub const EMPTY: Self = Self {
        steps: [EMPTY_PROOF_STEP; MAX_MERKLE_DEPTH],
        len: 0,
        leaf_count: 0,
    };

    /// Returns the active slice of proof steps, or `None` if `self.len > MAX_MERKLE_DEPTH`.
    #[inline]
    pub fn active_steps(&self) -> Option<&[ProofStep]> {
        let len = usize::from(self.len);
        if len > MAX_MERKLE_DEPTH {
            return None;
        }
        Some(&self.steps[..len])
    }
}

impl WireCodec for MerkleProof {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_bounded_slice(&self.steps, u32::from(self.len), MAX_MERKLE_DEPTH)?;
        w.write_u32(self.leaf_count)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let mut steps = [EMPTY_PROOF_STEP; MAX_MERKLE_DEPTH];
        let count = r.read_bounded_array(&mut steps)?;
        let leaf_count = r.read_u32()?;
        let len = u8::try_from(count).map_err(|_| WireError::CountExceedsMax {
            count,
            max: u32::from(u8::MAX),
        })?;
        Ok(Self {
            steps,
            len,
            leaf_count,
        })
    }
}

/// Returns the canonical height `ceil(log2(leaf_count))` for a non-empty tree.
#[inline]
pub const fn tree_depth(leaf_count: usize) -> usize {
    if leaf_count <= 1 {
        0
    } else {
        (leaf_count - 1).ilog2() as usize + 1
    }
}

/// Returns the canonical empty-tree Merkle root (`hash_domain(0xFF, &[])`).
#[must_use]
pub const fn empty_root() -> Digest {
    hash_domain(TAG_EMPTY, &[])
}

/// Hashes a single leaf digest with domain separation tag `0x00`.
#[must_use]
#[inline]
pub const fn hash_leaf(leaf: &Digest) -> Digest {
    hash_domain(TAG_LEAF, &[leaf])
}

/// Hashes two child digests with domain separation tag `0x01`.
#[must_use]
#[inline]
pub const fn hash_node(left: &Digest, right: &Digest) -> Digest {
    hash_domain(TAG_NODE, &[left, right])
}

/// Binds `leaf_count` and the raw binary `tree_root` under tag `0x02`.
#[must_use]
#[inline]
pub const fn commit_root(leaf_count: u32, tree_root: &Digest) -> Digest {
    let count_bytes = leaf_count.to_le_bytes();
    hash_domain(TAG_ROOT, &[&count_bytes, tree_root])
}

fn raw_subtree_root(leaves: &[Digest], target_height: usize) -> Digest {
    let mut stack = [ZERO_DIGEST; MAX_MERKLE_DEPTH + 1];
    let mut count: usize = 0;

    for leaf in leaves {
        let mut node = hash_leaf(leaf);
        let mut level = 0usize;
        let mut idx = count;
        while (idx & 1) == 1 {
            node = hash_node(&stack[level], &node);
            idx >>= 1;
            level += 1;
        }
        stack[level] = node;
        count += 1;
    }

    let lowest = count.trailing_zeros() as usize;
    let mut acc = stack[lowest];
    let mut level = lowest;
    while level < target_height {
        if ((count >> level) & 1) == 1 && level != lowest {
            acc = hash_node(&stack[level], &acc);
        } else {
            acc = hash_node(&acc, &acc);
        }
        level += 1;
    }

    acc
}

/// Computes the canonical `leaf_count`-bound Merkle root for `leaves`.
#[must_use]
pub fn compute_root(leaves: &[Digest]) -> Option<Digest> {
    if leaves.is_empty() {
        return Some(empty_root());
    }
    if leaves.len() > MAX_MERKLE_LEAVES {
        return None;
    }
    let depth = tree_depth(leaves.len());
    let tree_root = raw_subtree_root(leaves, depth);
    let leaf_count = u32::try_from(leaves.len()).ok()?;
    Some(commit_root(leaf_count, &tree_root))
}

/// Builds a fixed-capacity Merkle inclusion proof for `leaves[leaf_index]`.
#[must_use]
pub fn build_proof(leaves: &[Digest], leaf_index: usize) -> Option<MerkleProof> {
    let n = leaves.len();
    if n == 0 || n > MAX_MERKLE_LEAVES || leaf_index >= n {
        return None;
    }

    let depth = tree_depth(n);
    let mut steps = [EMPTY_PROOF_STEP; MAX_MERKLE_DEPTH];
    let mut current = hash_leaf(&leaves[leaf_index]);

    for (level, step_slot) in steps.iter_mut().enumerate().take(depth) {
        let node_idx = leaf_index >> level;
        let sib_idx = node_idx ^ 1;
        let is_right = (node_idx & 1) == 0;

        let span = 1usize << level;
        let sib_start = sib_idx << level;
        let sibling = if sib_start >= n {
            current
        } else {
            let sib_end = (sib_start + span).min(n);
            raw_subtree_root(&leaves[sib_start..sib_end], level)
        };

        *step_slot = ProofStep { sibling, is_right };
        current = if is_right {
            hash_node(&current, &sibling)
        } else {
            hash_node(&sibling, &current)
        };
    }

    Some(MerkleProof {
        steps,
        len: u8::try_from(depth).ok()?,
        leaf_count: u32::try_from(n).ok()?,
    })
}

/// Verifies a [`MerkleProof`] against `leaf_digest` and `expected_root` in constant time,
/// enforcing canonical non-malleable right-padded branch invariants (`N-2`).
#[must_use]
pub fn verify_proof(leaf_digest: &Digest, proof: &MerkleProof, expected_root: &Digest) -> bool {
    let leaf_count = proof.leaf_count as usize;
    if leaf_count == 0 || leaf_count > MAX_MERKLE_LEAVES {
        return false;
    }
    let expected_depth = tree_depth(leaf_count);
    if usize::from(proof.len) != expected_depth {
        return false;
    }
    let Some(steps) = proof.active_steps() else {
        return false;
    };

    let mut leaf_index = 0usize;
    for (level, step) in steps.iter().enumerate() {
        if !step.is_right {
            leaf_index |= 1usize << level;
        }
    }
    if leaf_index >= leaf_count {
        return false;
    }

    let mut current = hash_leaf(leaf_digest);
    for (level, step) in steps.iter().enumerate() {
        let node_idx = leaf_index >> level;
        let sib_idx = node_idx ^ 1;
        let sib_start = sib_idx << level;
        if sib_start >= leaf_count && !ct_eq_32(&step.sibling, &current) {
            return false;
        }
        current = if step.is_right {
            hash_node(&current, &step.sibling)
        } else {
            hash_node(&step.sibling, &current)
        };
    }
    let computed = commit_root(proof.leaf_count, &current);
    ct_eq_32(&computed, expected_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_proofs_valid_and_forged_right_padded_proofs_rejected() {
        let leaves: [Digest; 9] = [
            [0x10; 32], [0x21; 32], [0x32; 32], [0x43; 32], [0x54; 32], [0x65; 32], [0x76; 32],
            [0x87; 32], [0x98; 32],
        ];
        // Exhaustive positive check across leaf counts 1..=9 and every leaf index.
        for n in 1..=leaves.len() {
            let root = compute_root(&leaves[..n]).expect("root");
            for idx in 0..n {
                let proof = build_proof(&leaves[..n], idx).expect("proof");
                assert!(verify_proof(&leaves[idx], &proof, &root));
            }
        }

        // Negative 1: 3-leaf tree — flip level-0 `is_right` on leaf 2 so reconstructed
        // `leaf_index == 3 >= leaf_count (3)` while hash chain still matches `root`!
        let root3 = compute_root(&leaves[..3]).unwrap();
        let mut forged_idx3 = build_proof(&leaves[..3], 2).unwrap();
        assert!(forged_idx3.steps[0].is_right);
        forged_idx3.steps[0].is_right = false;
        assert!(!verify_proof(&leaves[2], &forged_idx3, &root3));

        // Negative 2: 5-leaf tree — flip level-1 `is_right` on leaf 4 so reconstructed
        // `leaf_index == 6 >= leaf_count (5)` while hash chain still matches `root`!
        let root5 = compute_root(&leaves[..5]).unwrap();
        let mut forged_idx5 = build_proof(&leaves[..5], 4).unwrap();
        assert!(forged_idx5.steps[1].is_right);
        forged_idx5.steps[1].is_right = false;
        assert!(!verify_proof(&leaves[4], &forged_idx5, &root5));

        // Negative 3: Non-canonical sibling on a right-padded branch (`sib_start >= leaf_count`)
        // whose hash chain matches `forged_root` yet `step.sibling != current`!
        let left_subtree = hash_node(&hash_leaf(&leaves[0]), &hash_leaf(&leaves[1]));
        let fake_sib = [0xEEu8; 32];
        let forged_root = commit_root(
            3,
            &hash_node(&left_subtree, &hash_node(&hash_leaf(&leaves[2]), &fake_sib)),
        );
        let mut non_canonical = MerkleProof::EMPTY;
        non_canonical.leaf_count = 3;
        non_canonical.len = 2;
        non_canonical.steps[0] = ProofStep {
            sibling: fake_sib,
            is_right: true,
        };
        non_canonical.steps[1] = ProofStep {
            sibling: left_subtree,
            is_right: false,
        };
        assert!(!verify_proof(&leaves[2], &non_canonical, &forged_root));
    }
}
