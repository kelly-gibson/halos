//! Fixed-depth, zero-allocation, domain-separated BLAKE3 binary Merkle tree.
//!
//! Domain-separation tags:
//! - `0xFF`: empty tree root (`hash_domain(0xFF, &[])`).
//! - `0x00`: leaf hash (`hash_domain(0x00, &[leaf_digest])`).
//! - `0x01`: internal node (`hash_domain(0x01, &[&left, &right])`).
//! - `0x02`: final root commitment binding `leaf_count` as LE `u32`
//!   (`hash_domain(0x02, &[&leaf_count.to_le_bytes(), &tree_root])`).
//!
//! Binding `leaf_count` under tag `0x02` closes both:
//! - trailing-duplicate malleability (`[A, B, C]` vs `[A, B, C, C]`), and
//! - subtree-as-leaf second-preimage forgery.

use halos_abi::wire::{WireCodec, WireError, WireReader, WireWriter};

use crate::crypto::{Digest, ZERO_DIGEST, hash_domain};

/// Maximum Merkle tree depth supported by fixed-size inclusion proofs (`2^16 = 65,536` leaves).
pub const MAX_MERKLE_DEPTH: usize = 16;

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

/// One sibling step in a fixed-capacity [`MerkleProof`].
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct ProofStep {
    /// Sibling node digest at this level.
    pub sibling: Digest,
    /// `true` if `sibling` sits on the right (`H(current || sibling)`),
    /// `false` if `sibling` sits on the left (`H(sibling || current)`).
    pub is_right: bool,
}

impl ProofStep {
    /// Zeroed unused proof step slot.
    pub const EMPTY: Self = Self {
        sibling: ZERO_DIGEST,
        is_right: false,
    };
}

impl WireCodec for ProofStep {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_bytes(&self.sibling)?;
        w.write_u8(u8::from(self.is_right))
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let sibling = r.read_bytes::<32>()?;
        let is_right = match r.read_u8()? {
            0 => false,
            1 => true,
            other => return Err(WireError::InvalidDiscriminant(u32::from(other))),
        };
        Ok(Self { sibling, is_right })
    }
}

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
        steps: [ProofStep::EMPTY; MAX_MERKLE_DEPTH],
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
        let mut steps = [ProofStep::EMPTY; MAX_MERKLE_DEPTH];
        let count = r.read_bounded_array(&mut steps)?;
        let leaf_count = r.read_u32()?;
        Ok(Self {
            steps,
            len: count as u8,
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
        (usize::BITS - (leaf_count - 1).leading_zeros()) as usize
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

/// Computes the raw binary Merkle root of a non-empty `leaves` slice reduced
/// to exactly `target_height` levels using odd-node duplication.
///
/// Requires `1 <= leaves.len() <= (1 << target_height)` and `target_height <= MAX_MERKLE_DEPTH`.
fn raw_subtree_root(leaves: &[Digest], target_height: usize) -> Digest {
    debug_assert!(!leaves.is_empty());
    debug_assert!(target_height <= MAX_MERKLE_DEPTH);
    debug_assert!(leaves.len() <= (1usize << target_height));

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

    // Lowest set bit of `count` holds the rightmost unmerged subtree.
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
///
/// Returns `None` if `leaves.len() > MAX_MERKLE_LEAVES`.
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
    Some(commit_root(leaves.len() as u32, &tree_root))
}

/// Builds a fixed-capacity Merkle inclusion proof for `leaves[leaf_index]`.
///
/// Returns `None` if `leaves` is empty, `leaves.len() > MAX_MERKLE_LEAVES`, or
/// `leaf_index >= leaves.len()`.
#[must_use]
pub fn build_proof(leaves: &[Digest], leaf_index: usize) -> Option<MerkleProof> {
    let n = leaves.len();
    if n == 0 || n > MAX_MERKLE_LEAVES || leaf_index >= n {
        return None;
    }

    let depth = tree_depth(n);
    let mut steps = [ProofStep::EMPTY; MAX_MERKLE_DEPTH];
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
        len: depth as u8,
        leaf_count: n as u32,
    })
}

/// Verifies a [`MerkleProof`] against `leaf_digest` and `expected_root`.
///
/// Rejects empty trees, out-of-range lengths, and any depth mismatch relative to
/// `proof.leaf_count`.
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

    let mut current = hash_leaf(leaf_digest);
    for step in steps {
        current = if step.is_right {
            hash_node(&current, &step.sibling)
        } else {
            hash_node(&step.sibling, &current)
        };
    }
    commit_root(proof.leaf_count, &current) == *expected_root
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hash;

    /// Independent bottom-up reference implementation using fixed-size buffers
    /// for cross-checking `raw_subtree_root` and `build_proof` across all small leaf counts.
    fn ref_root(leaves: &[Digest]) -> Digest {
        if leaves.is_empty() {
            return empty_root();
        }
        let mut level = [ZERO_DIGEST; 64];
        let mut len = leaves.len();
        for (i, l) in leaves.iter().enumerate() {
            level[i] = hash_leaf(l);
        }
        while len > 1 {
            let mut next_len = 0;
            let mut i = 0;
            while i < len {
                let left = level[i];
                let right = if i + 1 < len { level[i + 1] } else { left };
                level[next_len] = hash_node(&left, &right);
                next_len += 1;
                i += 2;
            }
            len = next_len;
        }
        commit_root(leaves.len() as u32, &level[0])
    }

    #[test]
    fn streaming_root_and_proofs_match_reference_for_0_to_33_leaves() {
        let mut all = [ZERO_DIGEST; 33];
        for (i, slot) in all.iter_mut().enumerate() {
            *slot = hash(&(i as u32).to_le_bytes());
        }

        for n in 0..=33 {
            let leaves = &all[..n];
            let got_root = compute_root(leaves).expect("within MAX_MERKLE_LEAVES");
            let exp_root = ref_root(leaves);
            assert_eq!(got_root, exp_root, "root mismatch at n={n}");

            for idx in 0..n {
                let proof = build_proof(leaves, idx).expect("valid index");
                assert!(
                    verify_proof(&leaves[idx], &proof, &got_root),
                    "proof failed at n={n}, idx={idx}"
                );
                let wrong = hash(b"tampered");
                assert!(!verify_proof(&wrong, &proof, &got_root));
            }
            assert!(build_proof(leaves, n).is_none());
        }
    }
}
