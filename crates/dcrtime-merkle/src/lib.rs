// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2015-2020 The Decred developers
// Copyright (c) 2013-2016 The btcsuite developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! SHA-256 sorted binary Merkle tree construction and partial Merkle tree
//! authentication branch generation and verification for `dcrtime`.
//!
//! Wire-compatible with `github.com/decred/dcrtime/merkle` and `api/v1` /
//! `api/v2` JSON representations (`NumLeaves`, `Hashes`, `Flags`), while
//! fixing upstream `VerifyAuthPath` edge cases:
//!
//! - exact integer tree height calculation capped at [`MAX_MERKLE_LEAVES`];
//! - bounds-checked flag and hash consumption with typed errors instead of
//!   panics;
//! - strict trailing flag byte and unused high-bit validation;
//! - explicit leaf-membership verification via [`verify_digest_inclusion`] so
//!   an unmatched root-only branch can never forge inclusion.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as Sha2Digest, Sha256};

/// Byte length of a SHA-256 digest.
pub const DIGEST_SIZE: usize = 32;

/// Maximum leaf count accepted when verifying an untrusted Merkle branch.
pub const MAX_MERKLE_LEAVES: u32 = 1_048_576;

/// A 32-byte SHA-256 digest.
pub type Digest = [u8; DIGEST_SIZE];

/// Errors returned while validating a Merkle authentication [`Branch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MerkleError {
    /// The branch has zero leaves or zero hashes.
    Empty,
    /// The branch declares more leaves than [`MAX_MERKLE_LEAVES`].
    TooManyLeaves(u32),
    /// The traversal ran out of flag bits before completing the tree.
    TruncatedFlags,
    /// The traversal ran out of hashes before completing the tree.
    TruncatedHashes,
    /// Two sibling nodes had identical hashes (malleability rejection).
    EquivalentSiblingHashes,
    /// Extra flag bytes or non-zero trailing flag bits were left unconsumed.
    UnconsumedFlags,
    /// Extra hashes were left unconsumed after extracting the root.
    UnconsumedHashes,
    /// The verified branch does not include the expected leaf digest.
    DigestNotIncluded,
    /// The computed Merkle root does not match the expected anchored root.
    RootMismatch,
}

impl fmt::Display for MerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty merkle branch"),
            Self::TooManyLeaves(n) => {
                write!(
                    f,
                    "merkle branch exceeds safety limit ({n} > {MAX_MERKLE_LEAVES} leaves)"
                )
            }
            Self::TruncatedFlags => f.write_str("merkle branch truncated: ran out of flag bits"),
            Self::TruncatedHashes => f.write_str("merkle branch truncated: ran out of hashes"),
            Self::EquivalentSiblingHashes => f.write_str("equivalent hashes"),
            Self::UnconsumedFlags => f.write_str("did not consume all flag bits"),
            Self::UnconsumedHashes => f.write_str("did not consume all hashes"),
            Self::DigestNotIncluded => {
                f.write_str("merkle branch does not prove inclusion of the requested digest")
            }
            Self::RootMismatch => f.write_str("computed merkle root does not match expected root"),
        }
    }
}

impl std::error::Error for MerkleError {}

/// A partial Merkle tree authentication branch compatible with upstream
/// `merkle.Branch` and `v2.MerkleBranch`.
///
/// JSON wire encoding matches Go's `encoding/json`:
/// - `NumLeaves`: `u32`
/// - `Hashes`: `null` when empty, or array of 32-element byte arrays
/// - `Flags`: `null` when empty, or standard Base64 string
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Branch {
    /// Total number of leaves in the Merkle tree.
    pub num_leaves: u32,
    /// Ordered 32-byte leaf and sibling hashes along the depth-first traversal.
    pub hashes: Vec<Digest>,
    /// LSB-first depth-first traversal bitmap.
    pub flags: Vec<u8>,
}

impl Branch {
    /// Returns `true` when this branch carries no leaves or hashes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.num_leaves == 0 || self.hashes.is_empty()
    }
}

impl Serialize for Branch {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("Branch", 3)?;
        st.serialize_field("NumLeaves", &self.num_leaves)?;
        if self.hashes.is_empty() {
            st.serialize_field("Hashes", &None::<&[Digest]>)?;
        } else {
            st.serialize_field("Hashes", &self.hashes)?;
        }
        if self.flags.is_empty() {
            st.serialize_field("Flags", &None::<&str>)?;
        } else {
            let encoded = BASE64_STD.encode(&self.flags);
            st.serialize_field("Flags", &encoded)?;
        }
        st.end()
    }
}

struct FlexibleDigest(Digest);

impl<'de> Deserialize<'de> for FlexibleDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DigestVisitor;

        impl<'de> Visitor<'de> for DigestVisitor {
            type Value = FlexibleDigest;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 32-byte array or a 64-character hex string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                let bytes = value.as_bytes();
                if bytes.len() != 64 {
                    return Err(E::custom("expected 64 hex characters"));
                }
                let mut out = [0u8; DIGEST_SIZE];
                for (i, slot) in out.iter_mut().enumerate() {
                    let hi = hex_nibble(bytes[i.saturating_mul(2)])
                        .ok_or_else(|| E::custom("invalid hex digit"))?;
                    let lo = hex_nibble(bytes[i.saturating_mul(2).saturating_add(1)])
                        .ok_or_else(|| E::custom("invalid hex digit"))?;
                    *slot = (hi << 4) | lo;
                }
                Ok(FlexibleDigest(out))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; DIGEST_SIZE];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element::<u8>()?
                        .ok_or_else(|| de::Error::invalid_length(idx, &"32 bytes"))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(de::Error::custom("digest array exceeds 32 bytes"));
                }
                Ok(FlexibleDigest(out))
            }
        }

        deserializer.deserialize_any(DigestVisitor)
    }
}

/// Maximum flag byte length possible for a valid branch up to
/// [`MAX_MERKLE_LEAVES`] leaves (`ceil((2 * MAX_MERKLE_LEAVES - 1) / 8)`).
const MAX_FLAG_BYTES: usize = ((MAX_MERKLE_LEAVES as usize)
    .saturating_mul(2)
    .saturating_sub(1))
.div_ceil(8);
/// Maximum base64 length encoding [`MAX_FLAG_BYTES`] bytes.
const MAX_FLAG_BASE64_LEN: usize = MAX_FLAG_BYTES.div_ceil(3).saturating_mul(4);
/// Maximum number of hashes a structurally valid partial Merkle branch up to
/// [`MAX_MERKLE_LEAVES`] leaves can consume (each consumed hash covers at least
/// one leaf of the tree).
const MAX_BRANCH_HASHES: usize = MAX_MERKLE_LEAVES as usize;

struct FlexibleHashes(Vec<Digest>);

impl<'de> Deserialize<'de> for FlexibleHashes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HashesVisitor;

        impl<'de> Visitor<'de> for HashesVisitor {
            type Value = FlexibleHashes;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("null or sequence of 32-byte digests")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleHashes(Vec::new()))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleHashes(Vec::new()))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<FlexibleDigest>()? {
                    if out.len() >= MAX_BRANCH_HASHES {
                        return Err(de::Error::custom("hashes exceed maximum allowed length"));
                    }
                    out.push(item.0);
                }
                Ok(FlexibleHashes(out))
            }
        }

        deserializer.deserialize_any(HashesVisitor)
    }
}

struct FlexibleFlags(Vec<u8>);

impl<'de> Deserialize<'de> for FlexibleFlags {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FlagsVisitor;

        impl<'de> Visitor<'de> for FlagsVisitor {
            type Value = FlexibleFlags;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("null, base64 string, or byte array")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleFlags(Vec::new()))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleFlags(Vec::new()))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.is_empty() {
                    return Ok(FlexibleFlags(Vec::new()));
                }
                if value.len() > MAX_FLAG_BASE64_LEN {
                    return Err(E::custom("flags exceed maximum allowed length"));
                }
                let decoded = BASE64_STD
                    .decode(value)
                    .map_err(|err| E::custom(format!("invalid base64 flags: {err}")))?;
                if decoded.len() > MAX_FLAG_BYTES {
                    return Err(E::custom("flags exceed maximum allowed length"));
                }
                Ok(FlexibleFlags(decoded))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(b) = seq.next_element::<u8>()? {
                    if out.len() >= MAX_FLAG_BYTES {
                        return Err(de::Error::custom("flags exceed maximum allowed length"));
                    }
                    out.push(b);
                }
                Ok(FlexibleFlags(out))
            }
        }

        deserializer.deserialize_any(FlagsVisitor)
    }
}

impl<'de> Deserialize<'de> for Branch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BranchVisitor;

        impl<'de> Visitor<'de> for BranchVisitor {
            type Value = Branch;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct Branch")
            }

            fn visit_map<V: MapAccess<'de>>(self, mut map: V) -> Result<Self::Value, V::Error> {
                let mut num_leaves: u32 = 0;
                let mut hashes: Vec<Digest> = Vec::new();
                let mut flags: Vec<u8> = Vec::new();

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "NumLeaves" | "numleaves" | "num_leaves" => {
                            num_leaves = map.next_value()?;
                        }
                        "Hashes" | "hashes" => {
                            let opt: Option<FlexibleHashes> = map.next_value()?;
                            hashes = opt.map(|h| h.0).unwrap_or_default();
                        }
                        "Flags" | "flags" => {
                            let opt: Option<FlexibleFlags> = map.next_value()?;
                            flags = opt.map(|f| f.0).unwrap_or_default();
                        }
                        _ => {
                            let _: de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(Branch {
                    num_leaves,
                    hashes,
                    flags,
                })
            }
        }

        deserializer.deserialize_map(BranchVisitor)
    }
}

/// Output of a structurally verified partial Merkle branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBranch {
    /// Computed SHA-256 Merkle root.
    pub root: Digest,
    /// Leaf digests explicitly matched (`height == 0 && flag == 1`) during
    /// branch extraction.
    pub matched_leaves: Vec<Digest>,
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

fn sha256_pair(left: &Digest, right: &Digest) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    let out = hasher.finalize();
    let mut digest = [0u8; DIGEST_SIZE];
    digest.copy_from_slice(&out);
    digest
}

fn calc_tree_width(num_leaves: u32, height: u32) -> u32 {
    if height >= 32 {
        return u32::from(num_leaves > 0);
    }
    let width = (u64::from(num_leaves)
        .saturating_add(1u64 << height)
        .saturating_sub(1))
        >> height;
    u32::try_from(width).unwrap_or(u32::MAX)
}

fn tree_height(num_leaves: u32) -> u32 {
    let mut height = 0u32;
    while calc_tree_width(num_leaves, height) > 1 {
        height = height.saturating_add(1);
    }
    height
}

fn max_tree_nodes(num_leaves: u32) -> usize {
    let height = tree_height(num_leaves);
    let mut total = 0usize;
    for h in 0..=height {
        let w = usize::try_from(calc_tree_width(num_leaves, h)).unwrap_or(usize::MAX);
        total = total.saturating_add(w);
    }
    total
}

/// Precomputed sorted SHA-256 binary Merkle tree supporting `O(log n)`
/// authentication-path extraction across many target digests without
/// re-sorting or re-hashing the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTree {
    num_leaves: u32,
    levels: Vec<Vec<Digest>>,
}

impl MerkleTree {
    /// Builds a [`MerkleTree`] from arbitrarily ordered `leaves`.
    ///
    /// Returns `None` when `leaves` is empty or exceeds `u32::MAX` entries.
    #[must_use]
    pub fn from_leaves(leaves: &[Digest]) -> Option<Self> {
        if leaves.is_empty() {
            return None;
        }
        let mut sorted = leaves.to_vec();
        sorted.sort_unstable();
        Self::from_sorted_vec(sorted)
    }

    /// Builds a [`MerkleTree`] from `leaves` that are expected to already be
    /// sorted lexicographically (such as stored `FlushRecord.hashes`), falling
    /// back to sorting a copy if out of order.
    ///
    /// Returns `None` when `leaves` is empty or exceeds `u32::MAX` entries.
    #[must_use]
    pub fn from_sorted_leaves(leaves: &[Digest]) -> Option<Self> {
        if leaves.is_empty() {
            return None;
        }
        let mut sorted = leaves.to_vec();
        if !sorted.windows(2).all(|w| w[0] <= w[1]) {
            sorted.sort_unstable();
        }
        Self::from_sorted_vec(sorted)
    }

    fn from_sorted_vec(sorted: Vec<Digest>) -> Option<Self> {
        if sorted.is_empty() {
            return None;
        }
        let num_leaves = u32::try_from(sorted.len()).ok()?;
        let height = usize::try_from(tree_height(num_leaves)).ok()?;
        let mut levels = Vec::with_capacity(height.saturating_add(1));
        levels.push(sorted);

        while let Some(prev) = levels.last() {
            if prev.len() <= 1 {
                break;
            }
            let mut next = Vec::with_capacity(prev.len().div_ceil(2));
            let mut i = 0usize;
            while i < prev.len() {
                let left = &prev[i];
                let right = prev.get(i.saturating_add(1)).unwrap_or(left);
                next.push(sha256_pair(left, right));
                i = i.saturating_add(2);
            }
            levels.push(next);
        }

        Some(Self { num_leaves, levels })
    }

    /// Returns the number of leaves in this tree.
    #[must_use]
    pub const fn num_leaves(&self) -> u32 {
        self.num_leaves
    }

    /// Returns the sorted leaf slice.
    #[must_use]
    pub fn sorted_leaves(&self) -> &[Digest] {
        &self.levels[0]
    }

    /// Returns the SHA-256 Merkle root of this tree.
    #[must_use]
    pub fn root(&self) -> Digest {
        self.levels
            .last()
            .and_then(|top| top.first())
            .copied()
            .unwrap_or([0u8; DIGEST_SIZE])
    }

    /// Extracts a Merkle authentication [`Branch`] for `target` in `O(log n)`
    /// time using the precomputed tree levels.
    ///
    /// Output is byte-identical to [`auth_path`] on the same leaf set.
    #[must_use]
    pub fn auth_path(&self, target: &Digest) -> Branch {
        let leaves = &self.levels[0];
        let match_start = u64::try_from(leaves.partition_point(|h| h < target)).unwrap_or(u64::MAX);
        let match_end = u64::try_from(leaves.partition_point(|h| h <= target)).unwrap_or(u64::MAX);

        let top_height = self.levels.len().saturating_sub(1);
        let mut bits = Vec::with_capacity(top_height.saturating_mul(2).saturating_add(1));
        let mut hashes = Vec::with_capacity(top_height.saturating_add(1));
        self.traverse_and_build(
            top_height,
            0,
            match_start,
            match_end,
            &mut bits,
            &mut hashes,
        );

        let flag_len = bits.len().div_ceil(8);
        let mut flags = vec![0u8; flag_len];
        for (i, &bit) in bits.iter().enumerate() {
            flags[i / 8] |= bit << (i % 8);
        }

        Branch {
            num_leaves: self.num_leaves,
            hashes,
            flags,
        }
    }

    fn traverse_and_build(
        &self,
        height: usize,
        pos: usize,
        match_start: u64,
        match_end: u64,
        bits: &mut Vec<u8>,
        hashes: &mut Vec<Digest>,
    ) {
        let shift = u32::try_from(height).unwrap_or(63);
        let pos_u64 = u64::try_from(pos).unwrap_or(u64::MAX);
        let start = pos_u64.checked_shl(shift).unwrap_or(u64::MAX);
        let end = pos_u64
            .saturating_add(1)
            .checked_shl(shift)
            .unwrap_or(u64::MAX);
        let is_parent = u8::from(match_start < match_end && start < match_end && match_start < end);
        bits.push(is_parent);

        if height == 0 || is_parent == 0 {
            hashes.push(self.levels[height][pos]);
            return;
        }

        let child_h = height.saturating_sub(1);
        let left_pos = pos.saturating_mul(2);
        self.traverse_and_build(child_h, left_pos, match_start, match_end, bits, hashes);

        let right_pos = left_pos.saturating_add(1);
        if right_pos < self.levels[child_h].len() {
            self.traverse_and_build(child_h, right_pos, match_start, match_end, bits, hashes);
        }
    }
}

/// Builds a sorted SHA-256 binary Merkle tree stored as a linear array.
///
/// Inputs are sorted lexicographically so the resulting tree is independent of
/// input order. The Merkle root is the last element of the returned vector, or
/// the vector is empty when `hashes` is empty.
#[must_use]
pub fn tree(hashes: &[Digest]) -> Vec<Option<Digest>> {
    if hashes.is_empty() {
        return Vec::new();
    }

    let mut sorted = hashes.to_vec();
    sorted.sort_unstable();

    let next_pot = sorted.len().next_power_of_two();
    let array_size = next_pot.saturating_mul(2).saturating_sub(1);
    let mut merkles: Vec<Option<Digest>> = vec![None; array_size];
    for (i, h) in sorted.into_iter().enumerate() {
        merkles[i] = Some(h);
    }

    let mut offset = next_pot;
    let mut i = 0usize;
    while i < array_size.saturating_sub(1) {
        let left = merkles[i];
        let right = merkles[i.saturating_add(1)];
        merkles[offset] = match (left, right) {
            (None, _) => None,
            (Some(l), None) => Some(sha256_pair(&l, &l)),
            (Some(l), Some(r)) => Some(sha256_pair(&l, &r)),
        };
        offset = offset.saturating_add(1);
        i = i.saturating_add(2);
    }

    merkles
}

/// Computes only the SHA-256 Merkle root of `hashes`, returning `None` when
/// `hashes` is empty.
#[must_use]
pub fn root(hashes: &[Digest]) -> Option<Digest> {
    let nodes = tree(hashes);
    nodes.last().copied().flatten()
}

struct AuthPathBuilder<'a> {
    num_leaves: u32,
    match_start: u64,
    match_end: u64,
    bits: Vec<u8>,
    all_hashes: &'a [Digest],
    final_hashes: Vec<Digest>,
}

impl AuthPathBuilder<'_> {
    fn calc_hash(&self, height: u32, pos: u32) -> Digest {
        if height == 0 {
            return self.all_hashes[usize::try_from(pos).unwrap_or(0)];
        }
        let child_h = height.saturating_sub(1);
        let left_pos = pos.saturating_mul(2);
        let left = self.calc_hash(child_h, left_pos);
        let right_pos = left_pos.saturating_add(1);
        let right = if right_pos < calc_tree_width(self.num_leaves, child_h) {
            self.calc_hash(child_h, right_pos)
        } else {
            left
        };
        sha256_pair(&left, &right)
    }

    fn traverse_and_build(&mut self, height: u32, pos: u32) {
        let start = u64::from(pos).checked_shl(height).unwrap_or(u64::MAX);
        let end = u64::from(pos.saturating_add(1))
            .checked_shl(height)
            .unwrap_or(u64::MAX);
        let is_parent = u8::from(
            self.match_start < self.match_end && start < self.match_end && self.match_start < end,
        );
        self.bits.push(is_parent);

        if height == 0 || is_parent == 0 {
            let h = self.calc_hash(height, pos);
            self.final_hashes.push(h);
            return;
        }

        let child_h = height.saturating_sub(1);
        let left_pos = pos.saturating_mul(2);
        self.traverse_and_build(child_h, left_pos);

        let right_pos = left_pos.saturating_add(1);
        if right_pos < calc_tree_width(self.num_leaves, child_h) {
            self.traverse_and_build(child_h, right_pos);
        }
    }
}

/// Generates a Merkle authentication [`Branch`] for `target` within `leaves`.
///
/// Sorts a copy of `leaves` lexicographically so the generated path always
/// matches [`tree`] and [`root`] regardless of caller slice order. Returns
/// `None` when `leaves` is empty.
#[must_use]
pub fn auth_path(leaves: &[Digest], target: &Digest) -> Option<Branch> {
    if leaves.is_empty() {
        return None;
    }
    let num_leaves = u32::try_from(leaves.len()).ok()?;
    let mut sorted = leaves.to_vec();
    sorted.sort_unstable();

    let match_start = u64::try_from(sorted.partition_point(|h| h < target)).unwrap_or(u64::MAX);
    let match_end = u64::try_from(sorted.partition_point(|h| h <= target)).unwrap_or(u64::MAX);
    let height = tree_height(num_leaves);
    let top_h = usize::try_from(height).unwrap_or(0);
    let mut builder = AuthPathBuilder {
        num_leaves,
        match_start,
        match_end,
        bits: Vec::with_capacity(top_h.saturating_mul(2).saturating_add(1)),
        all_hashes: &sorted,
        final_hashes: Vec::with_capacity(top_h.saturating_add(1)),
    };

    builder.traverse_and_build(height, 0);

    let flag_len = builder.bits.len().div_ceil(8);
    let mut flags = vec![0u8; flag_len];
    for (i, &bit) in builder.bits.iter().enumerate() {
        flags[i / 8] |= bit << (i % 8);
    }

    Some(Branch {
        num_leaves,
        hashes: builder.final_hashes,
        flags,
    })
}

struct BranchVerifier<'a> {
    num_leaves: u32,
    flags: &'a [u8],
    in_hashes: &'a [Digest],
    bits_used: usize,
    hash_used: usize,
    matched_leaves: Vec<Digest>,
}

impl BranchVerifier<'_> {
    fn extract(&mut self, height: u32, pos: u32) -> Result<Digest, MerkleError> {
        let byte = *self
            .flags
            .get(self.bits_used / 8)
            .ok_or(MerkleError::TruncatedFlags)?;
        let parent_of_match = (byte >> (self.bits_used % 8)) & 0x01;
        self.bits_used = self.bits_used.saturating_add(1);

        if height == 0 || parent_of_match == 0 {
            let &hash = self
                .in_hashes
                .get(self.hash_used)
                .ok_or(MerkleError::TruncatedHashes)?;
            self.hash_used = self.hash_used.saturating_add(1);
            if height == 0 && parent_of_match == 1 {
                self.matched_leaves.push(hash);
            }
            return Ok(hash);
        }

        let child_h = height.saturating_sub(1);
        let left_pos = pos.checked_mul(2).ok_or(MerkleError::TruncatedFlags)?;
        let left = self.extract(child_h, left_pos)?;
        let width_below = calc_tree_width(self.num_leaves, child_h);
        let right_pos = left_pos.saturating_add(1);
        if right_pos < width_below {
            let right = self.extract(child_h, right_pos)?;
            if left == right {
                return Err(MerkleError::EquivalentSiblingHashes);
            }
            Ok(sha256_pair(&left, &right))
        } else {
            Ok(sha256_pair(&left, &left))
        }
    }
}

/// Verifies the structural integrity of `branch` and returns its computed
/// Merkle root together with all matched leaf digests.
///
/// # Errors
///
/// Returns a [`MerkleError`] if the branch is empty, exceeds
/// [`MAX_MERKLE_LEAVES`], is truncated, contains duplicate sibling hashes, or
/// has unconsumed flag bits or hashes.
pub fn verify_auth_path(branch: &Branch) -> Result<VerifiedBranch, MerkleError> {
    if branch.num_leaves == 0 || branch.hashes.is_empty() {
        return Err(MerkleError::Empty);
    }
    if branch.num_leaves > MAX_MERKLE_LEAVES {
        return Err(MerkleError::TooManyLeaves(branch.num_leaves));
    }
    let max_flag_bytes = max_tree_nodes(branch.num_leaves).div_ceil(8);
    if branch.flags.len() > max_flag_bytes {
        return Err(MerkleError::UnconsumedFlags);
    }

    let mut verifier = BranchVerifier {
        num_leaves: branch.num_leaves,
        flags: &branch.flags,
        in_hashes: &branch.hashes,
        bits_used: 0,
        hash_used: 0,
        matched_leaves: Vec::new(),
    };

    let height = tree_height(branch.num_leaves);
    let root = verifier.extract(height, 0)?;

    let expected_flag_bytes = verifier.bits_used.div_ceil(8);
    if branch.flags.len() != expected_flag_bytes {
        return Err(MerkleError::UnconsumedFlags);
    }
    let rem_bits = verifier.bits_used % 8;
    if rem_bits != 0 {
        let last_byte = branch.flags[expected_flag_bytes.saturating_sub(1)];
        if (last_byte >> rem_bits) != 0 {
            return Err(MerkleError::UnconsumedFlags);
        }
    }
    if verifier.hash_used != branch.hashes.len() {
        return Err(MerkleError::UnconsumedHashes);
    }

    Ok(VerifiedBranch {
        root,
        matched_leaves: verifier.matched_leaves,
    })
}

/// Verifies that `branch` is structurally valid, proves inclusion of
/// `expected_digest`, and evaluates to `expected_root`.
///
/// # Errors
///
/// Returns [`MerkleError::DigestNotIncluded`] if `expected_digest` is not
/// among the branch's matched leaves, [`MerkleError::RootMismatch`] if the
/// computed root differs from `expected_root`, or any structural error from
/// [`verify_auth_path`].
pub fn verify_digest_inclusion(
    branch: &Branch,
    expected_digest: &Digest,
    expected_root: &Digest,
) -> Result<Digest, MerkleError> {
    let verified = verify_auth_path(branch)?;
    if !verified.matched_leaves.contains(expected_digest) {
        return Err(MerkleError::DigestNotIncluded);
    }
    if verified.root != *expected_root {
        return Err(MerkleError::RootMismatch);
    }
    Ok(verified.root)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "bounded test loop indices")]
mod tests {
    use super::*;

    fn decode_hex_32(s: &str) -> Digest {
        assert_eq!(s.len(), 64);
        let b = s.as_bytes();
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(b[i * 2]).expect("hex");
            let lo = hex_nibble(b[i * 2 + 1]).expect("hex");
            *slot = (hi << 4) | lo;
        }
        out
    }

    fn sha256_bytes(data: &[u8]) -> Digest {
        let mut h = Sha256::new();
        h.update(data);
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    #[test]
    fn upstream_merkle_vectors() {
        let left_vec =
            decode_hex_32("360f84035942243c6a36537ae2f8673485e6c04455a0a85a0db19690f2541480");
        let right_vec =
            decode_hex_32("27042f4e6eca7d0b2a7ee4026df2ecfa51d3339e6d122aa099118ecd8563bad9");
        let root_vec =
            decode_hex_32("b0b3e798e388f85158a9eb6c5053b81e76aa77e7a780d21cebb8e127517227dc");

        let left = sha256_bytes(b"left");
        let right = sha256_bytes(b"right");
        assert_eq!(left, left_vec);
        assert_eq!(right, right_vec);

        // right < left lexicographically, so right || left is hashed.
        assert_eq!(sha256_pair(&right, &left), root_vec);

        assert_eq!(root(&[left, right]), Some(root_vec));
        assert_eq!(root(&[right, left]), Some(root_vec));
    }

    #[test]
    fn upstream_auth_path_sort() {
        let count = 32_769u64;
        let mut hashes1 = Vec::with_capacity(count as usize);
        let mut hashes2 = Vec::with_capacity(count as usize);
        for i in 0..count {
            let mut h1 = [0u8; 32];
            h1[..8].copy_from_slice(&(count - i - 1).to_le_bytes());
            hashes1.push(h1);

            let mut h2 = [0u8; 32];
            h2[..8].copy_from_slice(&i.to_le_bytes());
            hashes2.push(h2);
        }
        let mt1 = tree(&hashes1);
        let mt2 = tree(&hashes2);
        assert_eq!(mt1.len(), mt2.len());
        assert_eq!(mt1[..count as usize], mt2[..count as usize]);
        assert_eq!(mt1.last(), mt2.last());
    }

    #[test]
    fn upstream_auth_path_all_sizes_1_to_255() {
        for count in 1..255usize {
            let mut hashes = Vec::with_capacity(count);
            for i in 0..count {
                let mut h = [0u8; 32];
                h[0] = i as u8;
                hashes.push(h);
            }
            let expected_root = root(&hashes).expect("root");
            for leaf in &hashes {
                let branch = auth_path(&hashes, leaf).expect("branch");
                let verified = verify_auth_path(&branch).expect("verify");
                assert_eq!(verified.root, expected_root);
                assert_eq!(verified.matched_leaves, vec![*leaf]);
                assert_eq!(
                    verify_digest_inclusion(&branch, leaf, &expected_root).expect("inclusion"),
                    expected_root
                );
            }
        }
    }

    #[test]
    fn upstream_auth_path_invalid_and_non_member_rejected() {
        let count = 1_025u64;
        let mut hashes = Vec::with_capacity(count as usize);
        for i in 0..count {
            let mut h = [0u8; 32];
            h[..8].copy_from_slice(&(count - i - 1).to_le_bytes());
            hashes.push(h);
        }
        let expected_root = root(&hashes).expect("root");

        let mut missing = [0u8; 32];
        missing[..8].copy_from_slice(&count.to_le_bytes());
        let branch = auth_path(&hashes, &missing).expect("branch");
        assert_eq!(branch.hashes.len(), 1);
        assert_eq!(branch.hashes[0], expected_root);

        // Low-level structural check computes the root with zero matched leaves.
        let verified = verify_auth_path(&branch).expect("structural");
        assert_eq!(verified.root, expected_root);
        assert!(verified.matched_leaves.is_empty());

        // Inclusion verification rejects non-member root-only branch!
        assert_eq!(
            verify_digest_inclusion(&branch, &missing, &expected_root),
            Err(MerkleError::DigestNotIncluded)
        );
    }

    #[test]
    fn upstream_auth_path_empty() {
        assert!(tree(&[]).is_empty());
        assert_eq!(root(&[]), None);
        assert_eq!(auth_path(&[], &[1u8; 32]), None);
        assert_eq!(
            verify_auth_path(&Branch::default()),
            Err(MerkleError::Empty)
        );
    }

    #[test]
    fn hardened_branch_rejection_cases() {
        let a = sha256_bytes(b"a");
        let b = sha256_bytes(b"b");
        let c = sha256_bytes(b"c");
        let r = root(&[a, b, c]).expect("root");
        let valid = auth_path(&[a, b, c], &a).expect("branch");
        assert_eq!(verify_digest_inclusion(&valid, &a, &r), Ok(r));

        // 1. Truncated flags
        let mut trunc_flags = valid.clone();
        trunc_flags.flags.clear();
        assert_eq!(
            verify_auth_path(&trunc_flags),
            Err(MerkleError::TruncatedFlags)
        );

        // 2. Truncated hashes
        let mut trunc_hashes = valid.clone();
        trunc_hashes.hashes.pop();
        assert_eq!(
            verify_auth_path(&trunc_hashes),
            Err(MerkleError::TruncatedHashes)
        );

        // 3. Extra trailing zero byte in flags
        let mut extra_byte = valid.clone();
        extra_byte.flags.push(0);
        assert_eq!(
            verify_auth_path(&extra_byte),
            Err(MerkleError::UnconsumedFlags)
        );

        // 4. Non-zero unused high bit in final flag byte
        let mut dirty_high_bit = valid.clone();
        if let Some(last) = dirty_high_bit.flags.last_mut() {
            *last |= 0x80;
        }
        assert_eq!(
            verify_auth_path(&dirty_high_bit),
            Err(MerkleError::UnconsumedFlags)
        );

        // 5. Extra unconsumed hash
        let mut extra_hash = valid.clone();
        extra_hash.hashes.push([0xAA; 32]);
        assert_eq!(
            verify_auth_path(&extra_hash),
            Err(MerkleError::UnconsumedHashes)
        );

        // 6. Equivalent sibling hashes
        let dup_siblings = Branch {
            num_leaves: 2,
            hashes: vec![a, a],
            flags: vec![0b0000_0011],
        };
        assert_eq!(
            verify_auth_path(&dup_siblings),
            Err(MerkleError::EquivalentSiblingHashes)
        );

        // 7. Exceeds MAX_MERKLE_LEAVES
        let huge = Branch {
            num_leaves: MAX_MERKLE_LEAVES + 1,
            hashes: vec![a],
            flags: vec![0x01],
        };
        assert_eq!(
            verify_auth_path(&huge),
            Err(MerkleError::TooManyLeaves(MAX_MERKLE_LEAVES + 1))
        );

        // 8. Oversized flags vector rejected immediately before any expansion
        let bloated_flags = Branch {
            num_leaves: 1,
            hashes: vec![a],
            flags: vec![0u8; 1024 * 1024],
        };
        assert_eq!(
            verify_auth_path(&bloated_flags),
            Err(MerkleError::UnconsumedFlags)
        );
    }

    #[test]
    fn merkle_tree_auth_path_matches_legacy_for_all_sizes_and_edge_cases() {
        for count in 1..=128usize {
            let mut hashes = Vec::with_capacity(count);
            for i in 0..count {
                let mut h = [0u8; 32];
                h[0] = (count - i) as u8; // unsorted descending input
                h[1] = (i % 7) as u8;
                hashes.push(h);
            }
            let mt = MerkleTree::from_leaves(&hashes).expect("tree");
            assert_eq!(mt.root(), root(&hashes).expect("root"));
            let mt_presorted =
                MerkleTree::from_sorted_leaves(mt.sorted_leaves()).expect("presorted");
            assert_eq!(mt, mt_presorted);
            // Unsorted input to from_sorted_leaves must still produce the identical tree.
            let mt_fallback = MerkleTree::from_sorted_leaves(&hashes).expect("fallback");
            assert_eq!(mt, mt_fallback);

            for leaf in &hashes {
                let expected = auth_path(&hashes, leaf).expect("legacy");
                let actual = mt.auth_path(leaf);
                assert_eq!(actual, expected, "count={count}");
            }
            let missing = [0xFFu8; 32];
            assert_eq!(
                mt.auth_path(&missing),
                auth_path(&hashes, &missing).expect("missing")
            );
        }

        // Duplicate leaf handling parity
        let a = sha256_bytes(b"dup-a");
        let b = sha256_bytes(b"dup-b");
        let c = sha256_bytes(b"dup-c");
        let leaves = vec![c, a, b, a];
        let mt = MerkleTree::from_leaves(&leaves).expect("dup tree");
        for target in [a, b, c, sha256_bytes(b"absent")] {
            assert_eq!(
                mt.auth_path(&target),
                auth_path(&leaves, &target).expect("dup")
            );
        }
    }

    #[test]
    fn json_wire_compatibility_with_go_dcrtime() {
        // Empty branch matches Go `{"NumLeaves":0,"Hashes":null,"Flags":null}`.
        let empty = Branch::default();
        let json_empty = serde_json::to_string(&empty).expect("serialize empty");
        assert_eq!(json_empty, r#"{"NumLeaves":0,"Hashes":null,"Flags":null}"#);
        let parsed_empty: Branch = serde_json::from_str(&json_empty).expect("deserialize empty");
        assert_eq!(parsed_empty, empty);

        // Real proof from upstream cmd/dcrtime_checker/README.md
        let sample = r#"{"NumLeaves":3,"Hashes":[[127,70,80,89,228,171,127,105,76,251,211,241,162,43,49,165,124,141,27,134,120,100,70,162,253,181,237,147,238,244,53,98],[209,114,25,24,177,172,201,175,93,182,41,71,167,174,82,115,139,124,76,85,226,209,24,156,80,107,235,114,209,7,149,23]],"Flags":"DQ=="}"#;
        let branch: Branch = serde_json::from_str(sample).expect("parse README sample");
        let digest =
            decode_hex_32("d1721918b1acc9af5db62947a7ae52738b7c4c55e2d1189c506beb72d1079517");
        let expected_root =
            decode_hex_32("fe9680ca605b6af488b8ded0d5ef28506758745eedca56c220d6b7c89226c85c");
        assert_eq!(
            verify_digest_inclusion(&branch, &digest, &expected_root),
            Ok(expected_root)
        );
        let re_encoded = serde_json::to_string(&branch).expect("re-encode");
        assert_eq!(re_encoded, sample);
    }

    #[test]
    fn max_flag_bytes_matches_documented_formula_and_rejects_oversized_flags() {
        let expected = max_tree_nodes(MAX_MERKLE_LEAVES).div_ceil(8);
        assert_eq!(
            MAX_FLAG_BYTES, expected,
            "MAX_FLAG_BYTES must equal ceil((2 * MAX_MERKLE_LEAVES - 1) / 8)"
        );

        let exact_b64 = BASE64_STD.encode(vec![0u8; expected]);
        let ok_json = format!(r#"{{"NumLeaves":1,"Hashes":null,"Flags":"{exact_b64}"}}"#);
        let parsed: Branch = serde_json::from_str(&ok_json).expect("exact limit must deserialize");
        assert_eq!(parsed.flags.len(), expected);

        let over_b64 = BASE64_STD.encode(vec![0u8; expected.saturating_add(1)]);
        let bad_json = format!(r#"{{"NumLeaves":1,"Hashes":null,"Flags":"{over_b64}"}}"#);
        assert!(
            serde_json::from_str::<Branch>(&bad_json).is_err(),
            "flags exceeding MAX_FLAG_BYTES must fail deserialization"
        );
    }

    #[test]
    fn branch_deserialize_rejects_oversized_hashes_array() {
        use std::io::{self, Read};

        struct OversizedHashesReader {
            prefix: &'static [u8],
            prefix_pos: usize,
            remaining: usize,
            item: &'static [u8],
            item_pos: usize,
            emitted_first: bool,
            suffix: &'static [u8],
            suffix_pos: usize,
        }

        impl Read for OversizedHashesReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.prefix_pos < self.prefix.len() {
                    let n = (self.prefix.len() - self.prefix_pos).min(buf.len());
                    buf[..n].copy_from_slice(&self.prefix[self.prefix_pos..self.prefix_pos + n]);
                    self.prefix_pos += n;
                    return Ok(n);
                }
                if self.remaining > 0 {
                    let mut written = 0usize;
                    while written < buf.len() && self.remaining > 0 {
                        let slice = if self.emitted_first {
                            self.item
                        } else {
                            &self.item[1..]
                        };
                        let avail = slice.len() - self.item_pos;
                        let n = avail.min(buf.len() - written);
                        buf[written..written + n]
                            .copy_from_slice(&slice[self.item_pos..self.item_pos + n]);
                        written += n;
                        self.item_pos += n;
                        if self.item_pos == slice.len() {
                            self.item_pos = 0;
                            self.emitted_first = true;
                            self.remaining -= 1;
                        }
                    }
                    return Ok(written);
                }
                if self.suffix_pos < self.suffix.len() {
                    let n = (self.suffix.len() - self.suffix_pos).min(buf.len());
                    buf[..n].copy_from_slice(&self.suffix[self.suffix_pos..self.suffix_pos + n]);
                    self.suffix_pos += n;
                    return Ok(n);
                }
                Ok(0)
            }
        }

        let reader = OversizedHashesReader {
            prefix: br#"{"NumLeaves":1,"Hashes":["#,
            prefix_pos: 0,
            remaining: MAX_BRANCH_HASHES.saturating_add(1),
            item: br#","0000000000000000000000000000000000000000000000000000000000000000""#,
            item_pos: 0,
            emitted_first: false,
            suffix: br#"],"Flags":"AQ=="}"#,
            suffix_pos: 0,
        };
        let err = serde_json::from_reader::<_, Branch>(reader)
            .expect_err("oversized Hashes array must fail deserialization");
        assert!(
            err.to_string()
                .contains("hashes exceed maximum allowed length"),
            "unexpected error: {err}"
        );
    }
}
