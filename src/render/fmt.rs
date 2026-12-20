//! Display formatting: MVL9/enum chars, strength names, signed decimals,
//! C `%g`, kind-10 word render.

use super::bigu::BigU;
use super::layout::Row;

/// Child-row value chars (enum display): code 2 prints
/// HiZ in the parent composition as 'z'.
pub fn char(c: u8) -> char {
    match c {
        0 | 8 => '0',
        1 | 9 => '1',
        2 | 0xA => 'z',
        3 | 0xB => 'x',
        0xE => '-',
        0xF => 'u',
        _ => '?',
    }
}

/// Child-line render for a 1-bit row: strength names (code 2 = HiZ, NOT StZ).
pub fn st(c: u8) -> &'static str {
    match c {
        0 | 8 => "St0",
        1 | 9 => "St1",
        2 | 0xA => "HiZ",
        3 | 0xB => "StX",
        0xE => "St-",
        0xF => "StX",
        _ => "?",
    }
}

/// VHDL std_logic MVL9 literal table (CONTEXT TYPE_ENUM index 0..8).
pub const MVL9: [char; 9] = ['U', 'X', '0', '1', 'Z', 'W', 'L', 'H', '-'];

/// Official display time = signed-32 wrap of the raw stream time.
pub fn disp_time(t: u64) -> i64 {
    (((t as u128 + 0x8000_0000) % 0x1_0000_0000) as i64) - 0x8000_0000
}

/// Signed-decimal render of a composed bit string (signed nets): two's
/// complement over width; ANY x/z bit -> bare 'x'.
pub fn dec_bits(s: &str) -> String {
    if !s.chars().all(|c| c == '0' || c == '1') {
        return "x".into();
    }
    if s.len() <= 127 {
        let v = u128::from_str_radix(s, 2).unwrap_or(0) as i128;
        let v = if s.starts_with('1') {
            v - (1i128 << s.len())
        } else {
            v
        };
        return v.to_string();
    }
    // width > 127: decimal bignum
    let mut acc = String::from("0");
    for c in s.chars() {
        acc = dec_double_add(&acc, c == '1');
    }
    if s.starts_with('1') {
        let mut p = String::from("1"); // 2^len
        for _ in 0..s.len() {
            p = dec_double_add(&p, false);
        }
        let mag = dec_sub(&p, &acc);
        format!("-{mag}")
    } else {
        acc
    }
}

/// decimal string: `2*acc + bit`
fn dec_double_add(acc: &str, bit: bool) -> String {
    let mut out = String::new();
    let mut carry = bit as u8;
    for c in acc.bytes().rev() {
        let d = (c - b'0') * 2 + carry;
        out.push((b'0' + d % 10) as char);
        carry = d / 10;
    }
    if carry > 0 {
        out.push((b'0' + carry) as char);
    }
    out.chars().rev().collect()
}

/// decimal string difference `a - b` (requires `a >= b`).
fn dec_sub(a: &str, b: &str) -> String {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0i16;
    for i in 0..a.len() {
        let av = (a[a.len() - 1 - i] - b'0') as i16;
        let bv = if i < b.len() {
            (b[b.len() - 1 - i] - b'0') as i16
        } else {
            0
        };
        let mut d = av - bv - borrow;
        borrow = 0;
        if d < 0 {
            d += 10;
            borrow = 1;
        }
        out.push(b'0' + d as u8);
    }
    while out.len() > 1 && *out.last().unwrap() == b'0' {
        out.pop();
    }
    out.into_iter().rev().map(|c| c as char).collect()
}

/// probe col-7 cell `N;lab0;lab1;...` (kind-3 TYPE_ENUM literal array):
/// labels with quotes stripped, None when the cell is not a table.
pub fn enum_labels(spec: &str) -> Option<Vec<String>> {
    let parts: Vec<&str> = spec.split(';').collect();
    let n: usize = parts.first()?.parse().ok()?;
    let labs: Vec<String> = parts[1..]
        .iter()
        .take(n)
        .map(|x| x.trim_matches('\'').to_string())
        .collect();
    (n > 0 && labs.len() == n).then_some(labs)
}

/// kind-3 element value -> official render (literal index). Built-in
/// std_logic prints the bare MVL9 char (out-of-range -> MVL9[b & 3]); a
/// user-defined TYPE_ENUM prints the label (out-of-range = bare decimal).
pub fn enum_char(b: u8, labels: Option<&Vec<String>>) -> String {
    if let Some(labs) = labels {
        if let Some(l) = labs.get(b as usize) {
            return l.clone();
        }
        if labs.iter().all(|l| l.chars().count() == 1) {
            return MVL9[(b & 3) as usize].to_string(); // MVL9 seed fallback
        }
        return b.to_string();
    }
    MVL9
        .get(b as usize)
        .map(|c| c.to_string())
        .unwrap_or_else(|| MVL9[(b & 3) as usize].to_string())
}
/// C `%g` with default precision 6 (round-to-even, matching the official
/// formatter): the official kind-15 REAL printer.
pub fn fmt_g(v: f64) -> String {
    if v.is_nan() {
        return "nan".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "inf" } else { "-inf" }.into();
    }
    if v == 0.0 {
        return if v.is_sign_negative() { "-0" } else { "0" }.into();
    }
    let s = format!("{:.5e}", v);
    let (mant, ex) = s.split_once('e').unwrap();
    let exp: i32 = ex.parse().unwrap();
    let neg = mant.starts_with('-');
    let digits: String = mant.chars().filter(|c| *c != '.' && *c != '-').collect();
    let digits = digits.trim_end_matches('0').to_string();
    let sign = if neg { "-" } else { "" };
    if exp < -4 || exp >= 6 {
        let m = if digits.len() > 1 {
            format!("{}.{}", &digits[..1], &digits[1..])
        } else {
            digits.clone()
        };
        format!("{}{}e{}{:02}", sign, m, if exp < 0 { '-' } else { '+' }, exp.abs())
    } else if exp >= 0 {
        let expu = exp as usize;
        let digits0 = if digits.len() > expu + 1 {
            digits.clone()
        } else {
            format!("{}{}", digits, "0".repeat(expu + 1 - digits.len()))
        };
        let ip = &digits0[..=expu];
        let fp = &digits0[expu + 1..];
        if fp.is_empty() {
            format!("{sign}{ip}")
        } else {
            format!("{sign}{ip}.{fp}")
        }
    } else {
        format!("{}0.{}{}", sign, "0".repeat((-exp) as usize - 1), digits)
    }
}
/// Official render string for a persistent kind-10 value.
pub(crate) fn render10w(row: &Row, val: &BigU, unk: &BigU) -> String {
    if row.sym & 0x100_0000 != 0 {
        return val.to_dec(); // integer-flag rows: unsigned decimal
    }
    let ln = row.len.max(0) as usize;
    let v = val.mask_keep(ln);
    let u = unk.mask_keep(ln);
    if row.sgn == 1 && ln > 1 {
        if !u.is_zero() {
            return "x".into(); // %d of unknown = 'x'
        }
        return v.signed_dec(ln);
    }
    if !u.is_zero() {
        return v.to_bin_unk(&u, ln);
    }
    v.to_bin(ln)
}

/// element/leaf render of a composite word value (unknown bits -> x).
pub(crate) fn mem_bits(v: &BigU, u: &BigU, bits: usize) -> String {
    let vm = v.mask_keep(bits);
    let um = u.mask_keep(bits);
    if !um.is_zero() {
        return vm.to_bin_unk(&um, bits);
    }
    vm.to_bin(bits)
}
/// CHAR table with the seed-fill default (unknown code -> `'0'`).
pub(crate) fn char0(c: u8) -> char {
    match c {
        0 | 8 => '0',
        1 | 9 => '1',
        2 | 0xA => 'z',
        3 | 0xB => 'x',
        0xE => '-',
        0xF => 'u',
        _ => '0',
    }
}
