//! HALOS v0.5.0 zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` BLAKE3
//! cryptographic hash, keyed MAC, and key-derivation crate.
//!
//! Pure scalar 32-bit ARX implementation matching the official BLAKE3
//! specification with zero external dependencies, zero heap allocation, and
//! full `const fn` support.

#![no_std]
#![forbid(unsafe_code)]

use core::fmt;

/// Default BLAKE3 output length in bytes (256 bits).
pub const OUT_LEN: usize = 32;

/// Key length in bytes for [`Hasher::new_keyed`] and [`keyed_hash`] (256 bits).
pub const KEY_LEN: usize = 32;

const BLOCK_LEN: usize = 64;
const BLOCK_LEN_U32: u32 = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

const IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
const fn g(
    state: &mut [u32; 16],
    i0: usize,
    i1: usize,
    i2: usize,
    i3: usize,
    mx: u32,
    my: u32,
) {
    state[i0] = state[i0].wrapping_add(state[i1]).wrapping_add(mx);
    state[i3] = (state[i3] ^ state[i0]).rotate_right(16);
    state[i2] = state[i2].wrapping_add(state[i3]);
    state[i1] = (state[i1] ^ state[i2]).rotate_right(12);
    state[i0] = state[i0].wrapping_add(state[i1]).wrapping_add(my);
    state[i3] = (state[i3] ^ state[i0]).rotate_right(8);
    state[i2] = state[i2].wrapping_add(state[i3]);
    state[i1] = (state[i1] ^ state[i2]).rotate_right(7);
}

#[inline]
const fn round(state: &mut [u32; 16], msg: &[u32; 16]) {
    g(state, 0, 4, 8, 12, msg[0], msg[1]);
    g(state, 1, 5, 9, 13, msg[2], msg[3]);
    g(state, 2, 6, 10, 14, msg[4], msg[5]);
    g(state, 3, 7, 11, 15, msg[6], msg[7]);
    g(state, 0, 5, 10, 15, msg[8], msg[9]);
    g(state, 1, 6, 11, 12, msg[10], msg[11]);
    g(state, 2, 7, 8, 13, msg[12], msg[13]);
    g(state, 3, 4, 9, 14, msg[14], msg[15]);
}

const fn compress_cv(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 8] {
    let bytes = counter.to_le_bytes();
    let ctr_lo = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let ctr_hi = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let mut s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        IV[0], IV[1], IV[2], IV[3], ctr_lo, ctr_hi, block_len, flags,
    ];
    let mut m = *block_words;
    let mut r = 0;
    while r < 7 {
        round(&mut s, &m);
        if r < 6 {
            let mut permuted = [0u32; 16];
            let mut i = 0;
            while i < 16 {
                permuted[i] = m[MSG_PERMUTATION[i]];
                i += 1;
            }
            m = permuted;
        }
        r += 1;
    }
    [
        s[0] ^ s[8], s[1] ^ s[9], s[2] ^ s[10], s[3] ^ s[11],
        s[4] ^ s[12], s[5] ^ s[13], s[6] ^ s[14], s[7] ^ s[15],
    ]
}

const fn words_from_le<const N: usize>(bytes: &[u8]) -> [u32; N] {
    let mut out = [0u32; N];
    let mut i = 0;
    while i < N {
        let b = i * 4;
        out[i] = u32::from_le_bytes([bytes[b], bytes[b + 1], bytes[b + 2], bytes[b + 3]]);
        i += 1;
    }
    out
}

const fn words_to_le_32(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        let le = words[i].to_le_bytes();
        let b = i * 4;
        out[b] = le[0];
        out[b + 1] = le[1];
        out[b + 2] = le[2];
        out[b + 3] = le[3];
        i += 1;
    }
    out
}

const fn parent_cv(left: &[u32; 8], right: &[u32; 8], key: &[u32; 8], flags: u32) -> [u32; 8] {
    let mut block_words = [0u32; 16];
    let mut i = 0;
    while i < 8 {
        block_words[i] = left[i];
        block_words[i + 8] = right[i];
        i += 1;
    }
    compress_cv(key, &block_words, 0, BLOCK_LEN_U32, flags | PARENT)
}

#[derive(Clone)]
struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl ChunkState {
    const fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            cv: key_words,
            chunk_counter,
            block: [0u8; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    const fn len(&self) -> usize {
        BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    const fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 { CHUNK_START } else { 0 }
    }

    const fn update_range(&mut self, input: &[u8], mut offset: usize, mut remaining: usize) {
        while remaining > 0 {
            if self.block_len as usize == BLOCK_LEN {
                let words = words_from_le::<16>(&self.block);
                self.cv = compress_cv(
                    &self.cv,
                    &words,
                    self.chunk_counter,
                    BLOCK_LEN_U32,
                    self.flags | self.start_flag(),
                );
                self.blocks_compressed += 1;
                self.block = [0u8; BLOCK_LEN];
                self.block_len = 0;
            }
            let want = BLOCK_LEN - (self.block_len as usize);
            let take = if want < remaining { want } else { remaining };
            let mut i = 0;
            while i < take {
                self.block[(self.block_len as usize) + i] = input[offset + i];
                i += 1;
            }
            assert!(take <= BLOCK_LEN);
            self.block_len += take.to_le_bytes()[0];
            offset += take;
            remaining -= take;
        }
    }

    const fn compress(&self, extra_flags: u32) -> [u32; 8] {
        let block_words = words_from_le::<16>(&self.block);
        compress_cv(
            &self.cv,
            &block_words,
            self.chunk_counter,
            self.block_len as u32,
            self.flags | self.start_flag() | CHUNK_END | extra_flags,
        )
    }
}

/// Streaming pure-Rust BLAKE3 hasher supporting standard hashing, keyed MACs,
/// and domain-separated key derivation. Key material is redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct Hasher {
    chunk: ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
}

impl Default for Hasher {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hasher")
            .field("flags", &self.chunk.flags)
            .field("cv_stack_len", &self.cv_stack_len)
            .finish_non_exhaustive()
    }
}

impl Hasher {
    #[inline]
    const fn new_internal(key_words: [u32; 8], flags: u32) -> Self {
        Self {
            chunk: ChunkState::new(key_words, 0, flags),
            key_words,
            cv_stack: [[0u32; 8]; 54],
            cv_stack_len: 0,
        }
    }

    /// Creates a new standard BLAKE3 hasher.
    #[must_use]
    pub const fn new() -> Self {
        Self::new_internal(IV, 0)
    }

    /// Creates a new keyed BLAKE3 hasher (MAC mode) using a 256-bit `key`.
    #[must_use]
    pub const fn new_keyed(key: &[u8; KEY_LEN]) -> Self {
        Self::new_internal(words_from_le::<8>(key), KEYED_HASH)
    }

    /// Creates a new BLAKE3 key-derivation hasher bound to `context`.
    #[must_use]
    pub const fn new_derive_key(context: &str) -> Self {
        let context_key = hash_with_flags(&IV, context.as_bytes(), DERIVE_KEY_CONTEXT);
        Self::new_internal(words_from_le::<8>(&context_key), DERIVE_KEY_MATERIAL)
    }

    /// Absorbs `input` bytes into the running BLAKE3 state.
    pub const fn update(&mut self, input: &[u8]) {
        let flags = self.chunk.flags;
        let mut pos = 0;
        while pos < input.len() {
            if self.chunk.len() == CHUNK_LEN {
                let mut cv = self.chunk.compress(0);
                let total_chunks = self.chunk.chunk_counter + 1;
                let mut merge = total_chunks;
                while merge & 1 == 0 {
                    self.cv_stack_len -= 1;
                    let left = self.cv_stack[self.cv_stack_len as usize];
                    cv = parent_cv(&left, &cv, &self.key_words, flags);
                    merge >>= 1;
                }
                self.cv_stack[self.cv_stack_len as usize] = cv;
                self.cv_stack_len += 1;
                self.chunk = ChunkState::new(self.key_words, total_chunks, flags);
            }
            let want = CHUNK_LEN - self.chunk.len();
            let rem = input.len() - pos;
            let take = if want < rem { want } else { rem };
            self.chunk.update_range(input, pos, take);
            pos += take;
        }
    }

    /// Finalizes the BLAKE3 hash and returns the 32-byte digest without mutating `self`.
    #[must_use]
    pub const fn finalize(&self) -> [u8; OUT_LEN] {
        let mut rem = self.cv_stack_len as usize;
        if rem == 0 {
            return words_to_le_32(&self.chunk.compress(ROOT));
        }
        let mut cv = self.chunk.compress(0);
        let flags = self.chunk.flags;
        while rem > 1 {
            rem -= 1;
            cv = parent_cv(&self.cv_stack[rem], &cv, &self.key_words, flags);
        }
        words_to_le_32(&parent_cv(
            &self.cv_stack[0],
            &cv,
            &self.key_words,
            flags | ROOT,
        ))
    }
}

#[inline(never)]
const fn hash_streaming(key: [u32; 8], input: &[u8], flags: u32) -> [u8; OUT_LEN] {
    let mut h = Hasher::new_internal(key, flags);
    h.update(input);
    h.finalize()
}

#[inline]
const fn hash_with_flags(key: &[u32; 8], input: &[u8], flags: u32) -> [u8; OUT_LEN] {
    if input.len() <= CHUNK_LEN {
        let mut chunk = ChunkState::new(*key, 0, flags);
        chunk.update_range(input, 0, input.len());
        words_to_le_32(&chunk.compress(ROOT))
    } else {
        hash_streaming(*key, input, flags)
    }
}

#[inline(never)]
const fn hash_domain_streaming(tag: u8, parts: &[&[u8]]) -> [u8; OUT_LEN] {
    let mut h = Hasher::new();
    h.update(&[tag]);
    let mut i = 0;
    while i < parts.len() {
        h.update(parts[i]);
        i += 1;
    }
    h.finalize()
}

/// Computes the one-shot 256-bit BLAKE3 hash of `input`.
#[must_use]
#[inline]
pub const fn hash(input: &[u8]) -> [u8; OUT_LEN] {
    hash_with_flags(&IV, input, 0)
}

/// Computes the one-shot 256-bit keyed BLAKE3 MAC of `input` under `key`.
///
/// Inputs of at most 1,024 bytes execute on a compact single-chunk fast path
/// without allocating a [`Hasher`] on the stack.
#[must_use]
#[inline]
pub const fn keyed_hash(key: &[u8; KEY_LEN], input: &[u8]) -> [u8; OUT_LEN] {
    let key_words = words_from_le::<8>(key);
    hash_with_flags(&key_words, input, KEYED_HASH)
}

/// Derives a 256-bit key from `key_material` bound to `context`.
#[must_use]
#[inline]
pub const fn derive_key(context: &str, key_material: &[u8]) -> [u8; OUT_LEN] {
    let context_key = hash_with_flags(&IV, context.as_bytes(), DERIVE_KEY_CONTEXT);
    let key_words = words_from_le::<8>(&context_key);
    hash_with_flags(&key_words, key_material, DERIVE_KEY_MATERIAL)
}

/// Computes a domain-separated BLAKE3 hash: `BLAKE3(tag || parts[0] || ...)`.
#[must_use]
pub const fn hash_domain(tag: u8, parts: &[&[u8]]) -> [u8; OUT_LEN] {
    let mut total = 1usize;
    let mut p = 0;
    while p < parts.len() {
        let part = parts[p];
        if part.len() > CHUNK_LEN - total {
            return hash_domain_streaming(tag, parts);
        }
        total += part.len();
        p += 1;
    }
    let mut chunk = ChunkState::new(IV, 0, 0);
    chunk.update_range(&[tag], 0, 1);
    let mut p = 0;
    while p < parts.len() {
        let part = parts[p];
        chunk.update_range(part, 0, part.len());
        p += 1;
    }
    words_to_le_32(&chunk.compress(ROOT))
}
