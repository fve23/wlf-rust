//! Legacy VHDL renderer (kind-1 array parents + kind-3 enum elements).

use super::fmt::{disp_time, enum_char};
use super::Line;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use super::layout::Row;
use crate::events::{parse_stream, Event, StreamState};
use crate::header::Header;

// ---------------------------------------------------------------------------
// Legacy VHDL renderer (kind-1 array parents + kind-3 enum elements)
// ---------------------------------------------------------------------------
/// Mirror of the merged seed+write pair rule on the legacy path
/// : a delta-0-only group with >= 2 records
/// = seed-fill (op 0x2c, or the abs8 seed-fill family whose raw byte is a
/// seed code 0x00/0x10/0x11) + a real WRITE, printing iff last != first.
fn legacy_pair(evs: &[(u8, Vec<u8>)]) -> bool {
    evs.len() >= 2
        && (evs.iter().any(|(op, _)| *op == 0x2c)
            || (evs[0].1.first().is_some_and(|b| matches!(b, 0x00 | 0x10 | 0x11))
                && evs[0].1 != evs[evs.len() - 1].1))
}

/// Stream-render a kind-1/kind-3 VHDL array design: element lines print
/// the TYPE_ENUM literal per (time, archive) last-wins, parent lines
/// compose all children at each live time, once per time. Checkpoint
/// snapshot sweeps (legacy writer) refresh the plane silently.
pub fn render_legacy(
    h: &Header,
    payload: &[u8],
    segments: &[(usize, usize)],
    rows: &[Row],
    pair_ok: bool,
) -> (BTreeSet<Line>, usize) {
    let mut elem_paths: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    let mut parent_paths: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    let mut int_paths: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    let mut labels_by_arch: HashMap<u32, Vec<String>> = HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        match (r.kind, r.sub) {
            (1, s) if s > 0 => parent_paths.entry(r.arch).or_default().push(i),
            (3, _) => {
                elem_paths.entry(r.arch).or_default().push(i);
                if let Some(labs) = &r.labels {
                    labels_by_arch.entry(r.arch).or_insert_with(|| labs.clone());
                }
            }
            (0, _) => int_paths.entry(r.arch).or_default().push(i),
            _ => {}
        }
    }
    // child arch -> (base, [(index, arch)]) composition plan
    let mut parent_of: BTreeMap<u32, (u32, Vec<(i64, u32)>)> = BTreeMap::new();
    for r in rows {
        if r.kind != 1 || r.sub == 0 {
            continue;
        }
        let base = r.arch;
        let up = r.lft >= r.rgh;
        let plan: Vec<(i64, u32)> = (0..r.sub)
            .map(|j| (if up { r.lft - j as i64 } else { r.lft + j as i64 }, base + j))
            .collect();
        for j in 0..r.sub {
            parent_of.insert(base + j, (base, plan.clone()));
        }
    }

    let end_cut: (u64, u64) = (h.end_time, 65535);
    let mut cur: HashMap<u32, String> = HashMap::new(); // child arch -> char
    let mut vals = 0usize;
    let mut got: BTreeSet<Line> = BTreeSet::new();
    let mut state = StreamState::default();
    let num_arch = (h.num_signals + 1) as u64;

    let snap_min = 256usize.max((h.num_signals as i64 - 16).max(0) as usize);
    let legacy_snap = h.version < 0x6e;
    let pairp = pair_ok && h.compression_version.unwrap_or(0) == 1;

    let flush_bucket =
        |bt: u64,
         tev: &Vec<(u32, u8, u64, Vec<u8>, u8)>,
         cur: &mut HashMap<u32, String>,
         got: &mut BTreeSet<Line>| {
            // checkpoint snapshot sweep detection: runs of CONSECUTIVE +1
            // archives covering all num_signals (silent plane refresh)
            let mut snap = vec![false; tev.len()];
            if legacy_snap {
                let mut i = 0usize;
                let n = tev.len();
                while i < n {
                    let mut j = i;
                    while j + 1 < n && tev[j + 1].0 == tev[j].0 + 1 {
                        j += 1;
                    }
                    if j - i + 1 >= snap_min {
                        for s in snap[i..=j].iter_mut() {
                            *s = true;
                        }
                        i = j + 1;
                    } else {
                        i += 1;
                    }
                }
            }
            let mut lastv: HashMap<u32, u8> = HashMap::new();
            let mut live: HashSet<u32> = HashSet::new();
            let mut intv: HashMap<u32, i128> = HashMap::new();
            let mut real: HashSet<u32> = HashSet::new();
            let mut d0grp: BTreeMap<u32, Vec<(u8, Vec<u8>)>> = BTreeMap::new();
            for (i, (an, _fmt, d, rw, op)) in tev.iter().enumerate() {
                if int_paths.contains_key(an) {
                    if snap[i] {
                        continue; // snapshot integer: silent
                    }
                    let mut acc: i128 = 0;
                    for b in rw {
                        acc = (acc << 8) | *b as i128;
                    }
                    if (rw[0] & 0x80) != 0 {
                        acc -= 1i128 << (rw.len() * 8);
                    }
                    intv.insert(*an, acc);
                    if *d > 0 {
                        live.insert(*an);
                    }
                    continue;
                }
                lastv.insert(*an, rw[0]);
                if *d == 0 {
                    d0grp.entry(*an).or_default().push((*op, rw.clone()));
                }
                if !snap[i] {
                    real.insert(*an);
                    if *d > 0 {
                        live.insert(*an);
                    }
                }
            }
            for (a, v) in intv {
                if bt == 0 && !live.contains(&a) {
                    continue; // delta-0 seed phase: silent
                }
                for &pi in int_paths.get(&a).map(Vec::as_slice).unwrap_or(&[]) {
                    got.insert((disp_time(bt), rows[pi].path.clone(), v.to_string()));
                }
            }
            for (a, v) in lastv {
                let ch = enum_char(v, labels_by_arch.get(&a));
                cur.insert(a, ch);
                if !real.contains(&a) {
                    continue;
                }
                if bt == 0 && !live.contains(&a) {
                    if !(pairp && legacy_pair(d0grp.get(&a).map(Vec::as_slice).unwrap_or(&[])))
                    {
                        continue;
                    }
                }
                if let Some(ps) = elem_paths.get(&a) {
                    for &pi in ps {
                        got.insert((disp_time(bt), rows[pi].path.clone(), cur[&a].clone()));
                    }
                }
            }
            let mut seen: HashSet<u32> = HashSet::new();
            for a in live {
                let Some((base, plan)) = parent_of.get(&a) else {
                    continue;
                };
                if !seen.insert(*base) {
                    continue;
                }
                let comp: String = plan
                    .iter()
                    .map(|(_i, x)| cur.get(x).cloned().unwrap_or_else(|| "U".into()))
                    .collect();
                if let Some(ps) = parent_paths.get(base) {
                    for &pi in ps {
                        got.insert((disp_time(bt), rows[pi].path.clone(), comp.clone()));
                    }
                }
            }
        };

    let mut bt: Option<u64> = None;
    let mut bucket: Vec<(u32, u8, u64, Vec<u8>, u8)> = Vec::new();
    let mut cut = false;
    'segs: for &(off, ln) in segments {
        let end = off + ln;
        let mut p = off;
        while p < end {
            let (ev, np) = parse_stream(payload, p, end, num_arch, &mut state, false);
            p = np;
            if ev.is_empty() {
                break;
            }
            for e in &ev {
                if let Event::Val(v) = e {
                    if v.fmt == 0 {
                        continue;
                    }
                    if (v.time, v.delta) >= end_cut {
                        cut = true;
                        break;
                    }
                    vals += 1;
                    let t = v.time;
                    match bt {
                        None => bt = Some(t),
                        Some(b) if b != t => {
                            flush_bucket(b, &bucket, &mut cur, &mut got);
                            bucket.clear();
                            bt = Some(t);
                        }
                        _ => {}
                    }
                    bucket.push((v.an as u32, v.fmt, v.delta, v.raw.clone(), v.op));
                }
            }
            if cut {
                break 'segs;
            }
            match ev.last().unwrap() {
                Event::Eop { .. } | Event::Exit { .. } | Event::Msg { .. }
                | Event::Unknown { .. }
                | Event::Truncated { .. } => {
                    break 'segs;
                }
                _ => {}
            }
        }
    }
    if let Some(b) = bt {
        flush_bucket(b, &bucket, &mut cur, &mut got);
    }
    (got, vals)
}
