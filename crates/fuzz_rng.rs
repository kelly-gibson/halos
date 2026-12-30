//! Shared deterministic zero-dependency PRNG & byte-mutation helper for HALOS
//! adversarial fuzz harnesses (`[SIMPLIFY-4]`).

pub struct XorShift64(pub u64);

impl XorShift64 {
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            usize::from_le_bytes(self.next_u64().to_le_bytes()) % bound
        }
    }

    pub fn flip_bits(&mut self, buf: &mut [u8], max_flips: usize) {
        if buf.is_empty() || max_flips == 0 {
            return;
        }
        let flips = 1 + self.next_usize(max_flips);
        for _ in 0..flips {
            let i = self.next_usize(buf.len());
            buf[i] ^= 1u8 << self.next_usize(8);
        }
    }

    pub fn random_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len);
        let mut out = vec![0u8; len];
        for b in &mut out {
            *b = (self.next_u64() & 0xFF) as u8;
        }
        out
    }
}
