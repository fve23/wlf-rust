//! BigU: decimal/binary rendering of persistent planes and composed
//! vectors.

// ---------------------------------------------------------------------------
// Arbitrary-precision unsigned integer (u64 limbs, LSB-first).  The
// official render prints persistent planes / composed vectors as decimal
// bignums (multi-word kind-10 nets up to 512 bits, 1600-bit packed
// vectors); BigU mirrors that.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BigU(Vec<u64>);

impl BigU {
    /// `int.from_bytes(bytes, 'big')`.
    pub fn from_be(bytes: &[u8]) -> BigU {
        let mut limbs: Vec<u64> = Vec::new();
        let mut i = bytes.len();
        while i > 0 {
            let s = i.saturating_sub(8);
            let mut w = 0u64;
            for b in &bytes[s..i] {
                w = (w << 8) | *b as u64;
            }
            limbs.push(w);
            i = s;
        }
        BigU(limbs).norm()
    }

    /// Binary chars MSB-first, exactly `n` bits.
    pub fn from_bin_str(s: &str) -> BigU {
        let mut limbs: Vec<u64> = Vec::new();
        let cs: Vec<char> = s.chars().collect();
        for chunk in cs.rchunks(64) {
            let mut w = 0u64;
            for c in chunk {
                w = (w << 1) | if *c == '1' { 1 } else { 0 };
            }
            limbs.push(w);
        }
        BigU(limbs).norm()
    }

    fn norm(mut self) -> BigU {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
        self
    }

    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|l| *l == 0)
    }

    pub fn bit(&self, i: usize) -> bool {
        self.0.get(i / 64).is_some_and(|l| (l >> (i % 64)) & 1 == 1)
    }

    /// `v & ((1 << n) - 1)`.
    pub fn mask_keep(&self, n: usize) -> BigU {
        let mut out: Vec<u64> = Vec::new();
        for (j, l) in self.0.iter().enumerate() {
            let base = j * 64;
            if base >= n {
                break;
            }
            let keep = (n - base).min(64);
            out.push(if keep == 64 { *l } else { l & ((1u128 << keep) - 1) as u64 });
        }
        BigU(out).norm()
    }

    /// `v >> n`.
    pub fn shr_bits(&self, n: usize) -> BigU {
        let lw = n / 64;
        let sh = n % 64;
        let mut out = Vec::new();
        for j in lw..self.0.len() {
            let mut w = self.0[j] >> sh;
            if sh > 0 && j + 1 < self.0.len() {
                w |= self.0[j + 1] << (64 - sh);
            }
            out.push(w);
        }
        BigU(out).norm()
    }

    /// `v << n`.
    pub fn shl_bits(&self, n: usize) -> BigU {
        if self.is_zero() {
            return BigU::default();
        }
        let lw = n / 64;
        let sh = n % 64;
        let mut out = vec![0u64; lw];
        let mut carry = 0u64;
        for &l in &self.0 {
            out.push((l << sh) | carry);
            carry = if sh > 0 { l >> (64 - sh) } else { 0 };
        }
        if carry != 0 {
            out.push(carry);
        }
        BigU(out).norm()
    }

    /// `self >> (32 * j)` as u32.
    pub fn word(&self, j: usize) -> u32 {
        (self.shr_bits(32 * j).0.first().copied().unwrap_or(0) & 0xFFFF_FFFF) as u32
    }

    /// Replace bits `[start, start + width)` with `v` (`width <= 64`).
    pub fn set_bits(&mut self, start: usize, width: usize, v: u64) {
        let need = (start + width + 63) / 64;
        if self.0.len() < need {
            self.0.resize(need, 0);
        }
        let mut i = 0;
        let mut pos = start;
        let mut val = v;
        let mut left = width;
        loop {
            let bitoff = pos % 64;
            let room = (64 - bitoff).min(left);
            let mask = (((1u128 << room) - 1) as u64) << bitoff;
            self.0[pos / 64] = (self.0[pos / 64] & !mask) | ((val & mask >> bitoff) << bitoff);
            left -= room;
            if left == 0 {
                let _ = i;
                break;
            }
            val >>= room;
            pos += room;
            i += 1;
        }
        *self = self.clone().norm();
    }

    /// Clear the bits of `m` in the low 64 bits (`m < 2^64`).
    pub fn clear_low(&mut self, m: u64) {
        if self.0.is_empty() {
            self.0.push(0);
        }
        self.0[0] &= !m;
    }

    /// OR a small value into the low bits.
    pub fn or_low(&mut self, v: u64) {
        if self.0.is_empty() {
            self.0.push(0);
        }
        self.0[0] |= v;
    }

    pub fn add(&self, o: &BigU) -> BigU {
        let n = self.0.len().max(o.0.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u128;
        for j in 0..n {
            let a = *self.0.get(j).unwrap_or(&0) as u128;
            let b = *o.0.get(j).unwrap_or(&0) as u128;
            let s = a + b + carry;
            out.push(s as u64);
            carry = s >> 64;
        }
        if carry != 0 {
            out.push(carry as u64);
        }
        BigU(out).norm()
    }

    /// `self - o` (assumes `self >= o`).
    pub fn sub(&self, o: &BigU) -> BigU {
        let mut out = Vec::with_capacity(self.0.len());
        let mut borrow = 0i128;
        for j in 0..self.0.len() {
            let a = self.0[j] as i128;
            let b = *o.0.get(j).unwrap_or(&0) as i128;
            let mut d = a - b - borrow;
            if d < 0 {
                d += 1i128 << 64;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(d as u64);
        }
        BigU(out).norm()
    }

    /// `self >= (1 << n)`.
    pub fn ge_pow(&self, n: usize) -> bool {
        let lw = n / 64;
        let sh = n % 64;
        if self.0.len() > lw + 1 {
            return true;
        }
        if self.0.len() == lw + 1 {
            return self.0[lw] >= (1u64 << sh);
        }
        false
    }

    /// `format(v, '0{n}b')`: binary chars MSB-first.
    pub fn to_bin(&self, n: usize) -> String {
        let mut s = String::with_capacity(n);
        for i in (0..n).rev() {
            s.push(if self.bit(i) { '1' } else { '0' });
        }
        s
    }

    /// Binary chars MSB-first with x/z unknown bits (z = val1+unk1 renders
    /// 'x': real-file census finds no 'z' from the unk plane).
    pub fn to_bin_unk(&self, unk: &BigU, n: usize) -> String {
        let mut s = String::with_capacity(n);
        for i in (0..n).rev() {
            s.push(if unk.bit(i) {
                'x'
            } else if self.bit(i) {
                '1'
            } else {
                '0'
            });
        }
        s
    }

    /// Unsigned decimal string (schoolbook divmod by 10 on limbs).
    pub fn to_dec(&self) -> String {
        if self.is_zero() {
            return "0".into();
        }
        let mut limbs = self.0.clone();
        let mut digits: Vec<u8> = Vec::new();
        while limbs.iter().any(|l| *l != 0) {
            let mut rem: u128 = 0;
            for l in limbs.iter_mut().rev() {
                let cur = (rem << 64) | *l as u128;
                *l = (cur / 10) as u64;
                rem = cur % 10;
            }
            digits.push(rem as u8);
        }
        digits.iter().rev().map(|d| (b'0' + d) as char).collect()
    }

    /// Signed two's-complement decimal over `n` bits (render10w signed net).
    pub fn signed_dec(&self, n: usize) -> String {
        let v = self.mask_keep(n);
        if v.ge_pow(n - 1) {
            let mag = BigU(vec![1u64; 1]).shl_bits(n).sub(&v);
            format!("-{}", mag.to_dec())
        } else {
            v.to_dec()
        }
    }
}

fn pow2(n: usize) -> BigU {
    let mut limbs = vec![0u64; n / 64 + 1];
    limbs[n / 64] = 1u64 << (n % 64);
    BigU(limbs).norm()
}
// ---------------------------------------------------------------------------
// BigU complement ops (composite word slots): `self & ~(m << sh)`,
// `self | (v << sh)`, `self & other`.
// ---------------------------------------------------------------------------

impl BigU {
    pub fn from_u64(v: u64) -> BigU {
        if v == 0 {
            BigU::default()
        } else {
            BigU(vec![v]).norm()
        }
    }

    pub fn and(&self, o: &BigU) -> BigU {
        let n = self.0.len().min(o.0.len());
        let out: Vec<u64> = (0..n).map(|j| self.0[j] & o.0[j]).collect();
        BigU(out).norm()
    }

    pub fn and_not_shift(&self, mask: &BigU, sh: usize) -> BigU {
        let mut out = self.0.clone();
        let lw = sh / 64;
        let s = sh % 64;
        for (i, &m) in mask.0.iter().enumerate() {
            let lo = lw + i;
            if lo < out.len() {
                out[lo] &= !(m << s);
            }
            if s > 0 && lo + 1 < out.len() {
                out[lo + 1] &= !(m >> (64 - s));
            }
        }
        BigU(out).norm()
    }

    pub fn or_shift(&self, v: &BigU, sh: usize) -> BigU {
        if v.is_zero() {
            return self.clone();
        }
        let lw = sh / 64;
        let s = sh % 64;
        let need = lw + v.0.len() + 1;
        let mut out = self.0.clone();
        if out.len() < need {
            out.resize(need, 0);
        }
        let mut carry = 0u64;
        for (i, &l) in v.0.iter().enumerate() {
            out[lw + i] |= (l << s) | carry;
            carry = if s > 0 { l >> (64 - s) } else { 0 };
        }
        if carry != 0 {
            out[lw + v.0.len()] |= carry;
        }
        BigU(out).norm()
    }
}

/// `(1 << n) - 1`.
pub(crate) fn mask_bits(n: usize) -> BigU {
    if n == 0 {
        return BigU::default();
    }
    pow2(n).sub(&BigU::from_u64(1))
}

pub(crate) fn be_int(bytes: &[u8]) -> u64 {
    let mut v: u64 = 0;
    for b in bytes {
        v = (v << 8) | *b as u64;
    }
    v
}
