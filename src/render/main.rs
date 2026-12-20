//! Renderer core: `Cfg`/`St` models, decode prepass, per-(time, archive)
//! main loop, event handlers, flushes, post loops.

use super::bigu::{be_int, mask_bits, BigU};
use super::decode::*;
use super::fmt::*;
use super::layout::*;
use super::{Inputs, Line, Rendered};
use crate::file::DataStream;
use crate::header::Header;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

// ---------------------------------------------------------------------------
// Immutable renderer configuration (`Cfg`) and the mutable render state
// (`St`).
// ---------------------------------------------------------------------------

/// Immutable render configuration (maps, layouts, gates).
#[allow(dead_code)] // amap/na_main: kept for audit
struct Cfg {
    rows: Vec<Row>,
    parents: Vec<usize>,
    amap: HashMap<u32, Vec<usize>>,
    an2rows: HashMap<u32, Vec<usize>>,
    child_of: HashMap<u32, Vec<(usize, usize)>>,
    parent_by_top: HashMap<u32, Vec<usize>>,
    kids_by_parent: HashMap<String, Vec<(usize, u32)>>,
    word_of: HashMap<u32, (usize, usize)>,
    array_children: HashMap<String, Vec<(usize, u32, usize)>>,
    word_parent_rows: HashMap<u32, Vec<usize>>,
    kind1_parents: HashMap<String, usize>,
    word_child_set: HashSet<(String, u32)>,
    mem_parents: HashMap<String, MemParent>,
    mem_arch: HashMap<u32, (String, usize, usize, usize)>,
    packed_parents: HashMap<String, PackedParent>,
    packed_arch: HashMap<u32, String>,
    bl_parents: HashMap<String, BlParent>,
    bl_arch: HashMap<u32, (String, usize, usize)>,
    real_archs: HashSet<u32>,
    enum_by_arch: HashMap<u32, Vec<String>>,
    want: HashSet<String>,
    na_main: u64,
    writer100: bool,
    mti_new: bool,
    pair_ok: bool,
    seedish_print: bool,
    plain: bool,
    legacy_bytes: bool,
    end_t: u64,
    end_d: u64,
    version: u16,
}

/// Mutable render state (persistent planes, dirty marks, composed planes).
struct St {
    got: BTreeSet<Line>,
    pv10: HashMap<u32, BigU>,
    pu10: HashMap<u32, BigU>,
    wunset: HashSet<(u32, usize)>,
    wclean: HashSet<(u32, usize)>,
    par_fires: HashSet<(u64, u32)>,
    wprint: HashSet<(u64, u32)>,
    has_seed: HashMap<u32, u8>,
    seed_conv: HashMap<u32, u8>,
    nseed: HashMap<u32, usize>,
    wrote_any: HashSet<u32>,
    appliedc: HashMap<(String, u32), u8>,
    pseed: HashMap<String, char>,
    pval: HashMap<String, Vec<char>>,
    plw: HashMap<String, BTreeMap<u64, String>>,
    p0write: HashSet<String>,
    vec_dirty: HashMap<u32, (u64, u64)>,
    mem_dirty: HashMap<String, BTreeMap<usize, (u64, u64)>>,
    mem_etime: HashMap<String, u64>,
    pk_dirty: HashMap<String, (u64, u64)>,
    blv: HashMap<u32, u8>,
    bl_dirty: HashMap<String, BTreeMap<usize, (u64, u64)>>,
    bl_etime: HashMap<String, u64>,
    estab_done: HashSet<u32>,
}
/// Net-write segment classification (owner = parent owning >= 2 segment kids).
struct Segs {
    nval: HashMap<u32, usize>,
    pcnt: HashMap<u32, HashMap<String, usize>>,
    owner: HashMap<u32, String>,
}
fn t_end_ok(cfg: &Cfg, t: u64, d: u64) -> bool {
    !(t > cfg.end_t || (t == cfg.end_t && d > cfg.end_d))
}
/// child line SCOPING (segment owner rules, `seg_ok`).
fn seg_ok(cfg: &Cfg, e: &Ev, ppath: &str, segs: &Segs) -> bool {
    let _ = cfg;
    let s = e.seg;
    if segs.nval.get(&s).copied().unwrap_or(0) == 1 {
        return true;
    }
    if segs
        .pcnt
        .get(&s)
        .and_then(|m| m.get(ppath))
        .copied()
        .unwrap_or(0)
        >= 2
    {
        return true;
    }
    segs.owner.get(&s).is_none()
}

/// Composition char from a child seed (`seed_char`).
fn seed_char(st: &St, a: u32, path: &str) -> char {
    match st.has_seed.get(&a) {
        None => st.pseed.get(path).copied().unwrap_or('0'),
        Some(sd) => {
            if st.nseed.get(&a).copied().unwrap_or(0) == 1 && st.wrote_any.contains(&a) {
                char(*st.seed_conv.get(&a).unwrap_or(sd))
            } else {
                char(*sd)
            }
        }
    }
}

/// `(parent base, slot j)` when a row is a registered word element (`_wc`).
fn wc(cfg: &Cfg, row: &Row) -> Option<(u32, usize)> {
    let l = row.path.find('[')?;
    let parent = &row.path[..l];
    let ch = cfg.array_children.get(parent)?;
    for (i, a2, _w) in ch {
        if *a2 == row.arch {
            let pr_i = *cfg.kind1_parents.get(parent)?;
            let pr = &cfg.rows[pr_i];
            return Some((pr.arch, pr.sub as usize - 1 - wpos(pr, *i as i64) as usize));
        }
    }
    None
}
// ---------------------------------------------------------------------------
// Layout-model event handlers + flush passes (element/parent composition).
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn mem_event(
    cfg: &Cfg,
    arena: &[Ev],
    st: &mut St,
    t: u64,
    a: u32,
    path: &str,
    pos: usize,
    ni: usize,
    e1s: Option<&Vec<usize>>,
    evs: Option<&Vec<usize>>,
) {
    let e1: &[usize] = e1s.map(|v| v.as_slice()).unwrap_or(&[]);
    let ev: &[usize] = evs.map(|v| v.as_slice()).unwrap_or(&[]);
    if e1.is_empty() && ev.is_empty() {
        return;
    }
    let bits = cfg.mem_parents[path].elems[pos].1[ni].0;
    for &i in e1.iter().chain(ev) {
        let e = &arena[i];
        let (val, unk) = match e.fmt() {
            1 => {
                let raw = e.raw();
                if raw.len() == 1 {
                    let code = raw[0] >> 4;
                    if bits == 1 {
                        // 1-bit leaf: fmt1 carries the VIO code (0/1/z/x)
                        ((code & 1) as u64, if code >= 2 { 1u64 } else { 0u64 })
                    } else {
                        // wider leaf: value in the code nibble (0x10 nibble -> 0001)
                        ((code & 0xF) as u64, 0u64)
                    }
                } else {
                    (be_int(raw) & 0xFFFF_FFFF, 0u64)
                }
            }
            4 => {
                let (v4, u4) = fmt4_pair(e);
                (v4 as u64, u4 as u64)
            }
            _ => (tail4(e) as u64, 0u64),
        };
        st.pv10.insert(a, BigU::from_u64(val as u64));
        st.pu10.insert(a, BigU::from_u64(unk as u64));
    }
    if cfg.writer100 && !(e1.iter().chain(ev).any(|&i| arena[i].delta() > 0)) {
        return; // seed phase: stored, silent
    }
    let last = &arena[*ev.last().or(e1.last()).unwrap()];
    if !t_end_ok(cfg, t, last.delta()) {
        return;
    }
    st.mem_dirty
        .entry(path.to_string())
        .or_default()
        .insert(pos, (t, last.delta()));
}

fn pk_event(
    cfg: &Cfg,
    arena: &[Ev],
    st: &mut St,
    t: u64,
    a: u32,
    e1s: Option<&Vec<usize>>,
    evs: Option<&Vec<usize>>,
) {
    let e1: &[usize] = e1s.map(|v| v.as_slice()).unwrap_or(&[]);
    let ev: &[usize] = evs.map(|v| v.as_slice()).unwrap_or(&[]);
    if e1.is_empty() && ev.is_empty() {
        return;
    }
    for &i in e1.iter().chain(ev) {
        let e = &arena[i];
        let (val, unk) = match e.fmt() {
            4 => fmt4_pair(e),
            1 if e.raw().len() == 1 => ((e.raw()[0] >> 4) as u32, 0u32),
            _ => (tail4(e), 0),
        };
        st.pv10.insert(a, BigU::from_u64(val as u64));
        st.pu10.insert(a, BigU::from_u64(unk as u64));
    }
    if cfg.writer100 && !(e1.iter().chain(ev).any(|&i| arena[i].delta() > 0)) {
        return; // seed phase: stored, silent
    }
    let last = &arena[*ev.last().or(e1.last()).unwrap()];
    if t_end_ok(cfg, t, last.delta()) {
        if let Some(p) = cfg.packed_arch.get(&a) {
            st.pk_dirty.insert(p.clone(), (t, last.delta()));
        }
    }
}

fn bl_event(
    cfg: &Cfg,
    arena: &[Ev],
    st: &mut St,
    t: u64,
    a: u32,
    path: &str,
    pos: usize,
    e1s: Option<&Vec<usize>>,
    evs: Option<&Vec<usize>>,
) {
    let e1: &[usize] = e1s.map(|v| v.as_slice()).unwrap_or(&[]);
    let ev: &[usize] = evs.map(|v| v.as_slice()).unwrap_or(&[]);
    if e1.is_empty() && ev.is_empty() {
        return;
    }
    for &i in e1.iter().chain(ev) {
        let e = &arena[i];
        if !e.raw().is_empty() {
            st.blv.insert(a, e.raw()[0]);
        }
    }
    if cfg.writer100 && !(e1.iter().chain(ev).any(|&i| arena[i].delta() > 0)) {
        return; // seed phase: stored, silent
    }
    let last = &arena[*ev.last().or(e1.last()).unwrap()];
    if !t_end_ok(cfg, t, last.delta()) {
        return;
    }
    st.bl_dirty
        .entry(path.to_string())
        .or_default()
        .insert(pos, (t, last.delta()));
}

fn mem_elem_tokens(st: &St, mp: &MemParent, pos: usize) -> Vec<String> {
    let (_eidx, netl, toks) = &mp.elems[pos];
    let mut nvals: Vec<BigU> = Vec::new();
    let mut nunks: Vec<BigU> = Vec::new();
    for (_bits, archs) in netl {
        let mut v = BigU::default();
        let mut u = BigU::default();
        for (k, a2) in archs.iter().enumerate() {
            if let Some(w) = st.pv10.get(a2) {
                v = v.add(&w.shl_bits(32 * k));
            }
            if let Some(w) = st.pu10.get(a2) {
                u = u.add(&w.shl_bits(32 * k));
            }
        }
        nvals.push(v);
        nunks.push(u);
    }
    toks.iter()
        .map(|(bits, net, off)| {
            mem_bits(
                &nvals[*net].shr_bits(*off),
                &nunks[*net].shr_bits(*off),
                *bits,
            )
        })
        .collect()
}

fn mem_parent_str(st: &St, mp: &MemParent) -> String {
    let mut parts: Vec<String> = Vec::new();
    for pos in 0..mp.n {
        let toks = mem_elem_tokens(st, mp, pos);
        parts.push(if toks.len() > 1 {
            format!("{{{}}}", toks.join(" "))
        } else {
            toks.into_iter().next().unwrap()
        });
    }
    parts.join(" ")
}

fn flush_mem(cfg: &Cfg, st: &mut St, t: Option<u64>) {
    let paths: Vec<String> = st.mem_dirty.keys().cloned().collect();
    for path in paths {
        let mp = match cfg.mem_parents.get(&path) {
            Some(m) => m.clone(),
            None => continue,
        };
        let positions: Vec<usize> = st.mem_dirty[&path].keys().copied().collect();
        for pos in positions {
            let (tt, dd) = st.mem_dirty[&path][&pos];
            if Some(tt) == t {
                continue;
            }
            if let Some(d) = st.mem_dirty.get_mut(&path) {
                d.remove(&pos);
            }
            if !t_end_ok(cfg, tt, dd) {
                continue;
            }
            let eidx = mp.elems[pos].0;
            let toks = mem_elem_tokens(st, &mp, pos);
            st.got
                .insert((disp_time(tt), format!("{path}[{eidx}]"), toks.join(" ")));
            if st.mem_etime.get(&path) != Some(&tt) {
                let line = mem_parent_str(st, &mp);
                st.got.insert((disp_time(tt), path.clone(), line));
                st.mem_etime.insert(path.clone(), tt);
            }
        }
    }
    let pk: Vec<(String, (u64, u64))> = st.pk_dirty.iter().map(|(k, v)| (k.clone(), *v)).collect();
    for (path, (tt, dd)) in pk {
        if Some(tt) == t {
            continue;
        }
        st.pk_dirty.remove(&path);
        if !t_end_ok(cfg, tt, dd) {
            continue;
        }
        let pkp = match cfg.packed_parents.get(&path) {
            Some(p) => p,
            None => continue,
        };
        let base = cfg.rows[pkp.row].arch;
        let mut v = BigU::default();
        let mut u = BigU::default();
        for k in 0..pkp.slots {
            if let Some(w) = st.pv10.get(&(base + k as u32)) {
                v = v.add(&w.shl_bits(32 * k));
            }
            if let Some(w) = st.pu10.get(&(base + k as u32)) {
                u = u.add(&w.shl_bits(32 * k));
            }
        }
        let line = match &pkp.groups {
            Some(groups) => groups
                .iter()
                .map(|(a0, a1)| {
                    let inner: Vec<String> = pkp.tokens[*a0..*a1]
                        .iter()
                        .map(|(bits, off)| mem_bits(&v.shr_bits(*off), &u.shr_bits(*off), *bits))
                        .collect();
                    format!("{{{}}}", inner.join(" "))
                })
                .collect::<Vec<String>>()
                .join(" "),
            None => pkp
                .tokens
                .iter()
                .map(|(bits, off)| mem_bits(&v.shr_bits(*off), &u.shr_bits(*off), *bits))
                .collect::<Vec<String>>()
                .join(" "),
        };
        st.got.insert((disp_time(tt), path.clone(), line));
    }
}

fn bl_elem_str(cfg: &Cfg, st: &St, bp: &BlParent, pos: usize) -> String {
    let base = cfg.rows[bp.row].arch;
    let l = bp.lanes;
    let mut chars = Vec::new();
    for j in (0..bp.w).rev() {
        let (k, b) = (j / 8, j % 8);
        let vb = st
            .blv
            .get(&(base + (bp.stride * pos + k) as u32))
            .copied()
            .unwrap_or(0);
        let ub = st
            .blv
            .get(&(base + (bp.stride * pos + l + k) as u32))
            .copied()
            .unwrap_or(0);
        if (ub >> b) & 1 == 1 {
            chars.push('x'); // full-byte unknown plane renders 'x'
        } else {
            chars.push(if (vb >> b) & 1 == 1 { '1' } else { '0' });
        }
    }
    chars.into_iter().collect()
}

fn bl_parent_str(cfg: &Cfg, st: &St, bp: &BlParent) -> String {
    (0..bp.n)
        .map(|pos| bl_elem_str(cfg, st, bp, pos))
        .collect::<Vec<String>>()
        .join(" ")
}

fn flush_bl(cfg: &Cfg, st: &mut St, t: Option<u64>) {
    let paths: Vec<String> = st.bl_dirty.keys().cloned().collect();
    for path in paths {
        let bp = match cfg.bl_parents.get(&path) {
            Some(b) => *b,
            None => continue,
        };
        let positions: Vec<usize> = st.bl_dirty[&path].keys().copied().collect();
        for pos in positions {
            let (tt, dd) = st.bl_dirty[&path][&pos];
            if Some(tt) == t {
                continue;
            }
            if let Some(d) = st.bl_dirty.get_mut(&path) {
                d.remove(&pos);
            }
            if !t_end_ok(cfg, tt, dd) {
                continue;
            }
            let eidx = if bp.lft <= bp.rgh {
                bp.lft + pos as i64
            } else {
                bp.lft - pos as i64
            };
            let el = bl_elem_str(cfg, st, &bp, pos);
            st.got.insert((disp_time(tt), format!("{path}[{eidx}]"), el));
            if st.bl_etime.get(&path) != Some(&tt) {
                let line = bl_parent_str(cfg, st, &bp);
                st.got.insert((disp_time(tt), path.clone(), line));
                st.bl_etime.insert(path.clone(), tt);
            }
        }
    }
}

fn flush_vec(cfg: &Cfg, st: &mut St, t: Option<u64>) {
    let bases: Vec<u32> = st.vec_dirty.keys().copied().collect();
    for b in bases {
        let (tt, d) = match st.vec_dirty.get(&b) {
            Some(x) => *x,
            None => continue,
        };
        if Some(tt) == t {
            continue;
        }
        st.vec_dirty.remove(&b);
        if !t_end_ok(cfg, tt, d) {
            continue;
        }
        // stored-event lines for the multi-word kind-10 vectors at the base
        for &ri in cfg.an2rows.get(&b).map(|v| v.as_slice()).unwrap_or(&[]) {
            let row = &cfg.rows[ri];
            if row.kind == 10 && !cfg.word_child_set.contains(&(row.path.clone(), row.arch)) {
                let pv = st.pv10.get(&b).cloned().unwrap_or_default();
                let un = st.pu10.get(&b).cloned().unwrap_or_default();
                st.got
                    .insert((disp_time(tt), row.path.clone(), render10w(row, &pv, &un)));
            }
        }
        // element lines for registered 32-bit word children printing at tt
        for &pi in cfg
            .word_parent_rows
            .get(&b)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
        {
            let pr = &cfg.rows[pi];
            let kids: Vec<(usize, u32, usize)> = cfg
                .array_children
                .get(&pr.path)
                .cloned()
                .unwrap_or_default();
            for (_i, wa, _wb) in kids {
                if !st.wprint.contains(&(tt, wa)) {
                    continue;
                }
                for &ri in cfg.an2rows.get(&wa).map(|v| v.as_slice()).unwrap_or(&[]) {
                    let row = &cfg.rows[ri];
                    if row.kind != 10 || row.arch != wa {
                        continue;
                    }
                    let m = mask_bits(row.len as usize);
                    let (v, uk) = match cfg.word_of.get(&wa) {
                        Some(&(_r0, j)) => (
                            st.pv10
                                .get(&b)
                                .cloned()
                                .unwrap_or_default()
                                .shr_bits(32 * j)
                                .and(&m),
                            st.pu10
                                .get(&b)
                                .cloned()
                                .unwrap_or_default()
                                .shr_bits(32 * j)
                                .and(&m),
                        ),
                        None => (
                            st.pv10.get(&wa).cloned().unwrap_or_default().and(&m),
                            st.pu10.get(&wa).cloned().unwrap_or_default().and(&m),
                        ),
                    };
                    st.got
                        .insert((disp_time(tt), row.path.clone(), render10w(row, &v, &uk)));
                }
            }
        }
        // Verilog memory parent (words MSB-first, unset-seed word = 'x'*32)
        for &pi in cfg
            .word_parent_rows
            .get(&b)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
        {
            let pr = &cfg.rows[pi];
            if !cfg.want.contains(&pr.path) || !st.par_fires.contains(&(tt, b)) {
                continue;
            }
            let mut kids: Vec<(usize, u32, usize)> = cfg
                .array_children
                .get(&pr.path)
                .cloned()
                .unwrap_or_default();
            kids.sort_by_key(|(i, _a, _w)| wpos(pr, *i as i64));
            let mut parts: Vec<String> = Vec::new();
            for (_i, wa, wb) in kids {
                let j = pr.sub as usize - 1 - wpos(pr, _i as i64) as usize;
                if st.wunset.contains(&(b, j)) && !st.wclean.contains(&(b, j)) {
                    parts.push("x".repeat(wb));
                    continue;
                }
                let m0 = mask_bits(wb);
                let (v, uk) = match cfg.word_of.get(&wa) {
                    Some(_) => (
                        st.pv10
                            .get(&b)
                            .cloned()
                            .unwrap_or_default()
                            .shr_bits(32 * j)
                            .and(&m0),
                        st.pu10
                            .get(&b)
                            .cloned()
                            .unwrap_or_default()
                            .shr_bits(32 * j)
                            .and(&m0),
                    ),
                    None => (
                        st.pv10.get(&wa).cloned().unwrap_or_default().and(&m0),
                        st.pu10.get(&wa).cloned().unwrap_or_default().and(&m0),
                    ),
                };
                parts.push(mem_bits(&v, &uk, wb));
            }
            st.got.insert((disp_time(tt), pr.path.clone(), parts.join(" ")));
        }
    }
}

// ---------------------------------------------------------------------------
// Main renderer: layout builders, decode + segment classification, seed
// prepass, per-(time, archive) main loop, flushes, post loops.
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_main(
    h: &Header,
    ds: &DataStream,
    input: &Inputs,
    writer100: bool,
    mti_new: bool,
    pair_ok: bool,
    legacy_bytes: bool,
) -> Rendered {
    let cfg = build_cfg(h, input, writer100, mti_new, pair_ok, legacy_bytes);
    // ---- decode the whole stream with the official end-cut ----
    let end_cut: (u64, u64) = (h.end_time, 65535);
    let mut d = decode_stream(&ds.payload, &ds.segments, cfg.na_main, end_cut);
    let vals = d.vals;
    let kind11_children = build_kind11_index(&cfg);
    let segs = build_segs(&cfg, &d);
    let mut st = init_st(&cfg);
    seed_prepass(&cfg, &d, &mut st);
    plain_mirror(&cfg, &mut d, &kind11_children);
    // ---- main loop: stored-event lines + composition (stream order) ----
    let seed_archs: HashSet<u32> = d
        .keys
        .keys()
        .filter(|k| k.0 == 0u64)
        .map(|&(_, a)| a)
        .collect();
    let archives = cfg.an2rows.len();
    for &key in &d.order {
        let t = key.0;
        flush_vec(&cfg, &mut st, Some(t));
        flush_mem(&cfg, &mut st, Some(t));
        flush_bl(&cfg, &mut st, Some(t));
        handle_key(&cfg, &d, &segs, &mut st, key, &seed_archs);
    }
    flush_vec(&cfg, &mut st, None);
    flush_mem(&cfg, &mut st, None);
    post_lines(&cfg, &kind11_children, &mut st);
    Rendered {
        lines: st.got,
        vals,
        archives,
    }
}

/// One `(time, archive)` key of the main loop (loop body; `return` means
/// "continue to the next key").
#[allow(clippy::too_many_arguments)]
fn handle_key(
    cfg: &Cfg,
    d: &Decoded,
    segs: &Segs,
    st: &mut St,
    key: (u64, u32),
    seed_archs: &HashSet<u32>,
) {
    let (t, a) = key;
    let e1o: Option<&Vec<usize>> = d.f1seq.get(&key);
    let evo: Option<&Vec<usize>> = d.evv.get(&key);
    if let Some((path, pos, ni, _w)) = cfg.mem_arch.get(&a) {
        mem_event(cfg, &d.arena, st, t, a, path, *pos, *ni, e1o, evo);
        return;
    }
    if cfg.packed_arch.contains_key(&a) {
        pk_event(cfg, &d.arena, st, t, a, e1o, evo);
        return;
    }
    if let Some((path, pos, _k)) = cfg.bl_arch.get(&a) {
        bl_event(cfg, &d.arena, st, t, a, path, *pos, e1o, evo);
        return;
    }
    let rs: &[usize] = cfg.an2rows.get(&a).map(|v| v.as_slice()).unwrap_or(&[]);
    if rs.is_empty() && !cfg.word_of.contains_key(&a) {
        return;
    }
    let c: &[(usize, usize)] = cfg.child_of.get(&a).map(|v| v.as_slice()).unwrap_or(&[]);
    let ps: &[usize] = cfg.parent_by_top.get(&a).map(|v| v.as_slice()).unwrap_or(&[]);
    if cfg.real_archs.contains(&a) {
        render_real(cfg, st, t, evo, &d.arena, rs);
        return;
    }
    // ---- fmt1 events ----
    if let Some(e1idx) = e1o {
        if !e1idx.is_empty() {
            fmt1_children(cfg, d, segs, st, t, a, e1idx, c);
            if t == 0 {
                handle_t0_fmt1(cfg, d, st, a, e1idx, rs, c);
            } else {
                handle_gt_fmt1(cfg, d, st, a, e1idx, rs, seed_archs);
            }
        }
    }
    // ---- kind-19 SV enum rows (fmt2/4 payload = 4-byte BE index) ----
    if let Some(labels) = cfg.enum_by_arch.get(&a) {
        if let Some(evidx) = evo {
            if !evidx.is_empty() {
                enum19_line(cfg, d, st, t, evidx, rs, labels);
            }
        }
    }
    // ---- kind-10 vector chunks (fmt2/3/4), persistent value ----
    if let Some(fl) = ev_flags(cfg, d, evo, t) {
        let evidx = evo.unwrap();
        if fmt24_word(cfg, d, st, t, a, evidx, &fl) {
            return; // word model owns the key
        }
        fmt24_rows(cfg, st, t, a, rs, &fl);
        // ---- vector write to 1-bit child archs (bit = LSB, last-wins) ----
        vector_child_bits(cfg, d, segs, st, t, evidx, c, &fl);
        // ---- kind-11 parent vector write (fmt2/3/4 bits MSB-first) ----
        vector_parent_bits(cfg, d, st, t, evidx, ps, &fl);
    }
}

/// kind-15 Verilog REAL rows: last-wins `'%g'` line per (time, archive).
fn render_real(
    cfg: &Cfg,
    st: &mut St,
    t: u64,
    evs: Option<&Vec<usize>>,
    arena: &[Ev],
    rs: &[usize],
) {
    let Some(evidx) = evs else { return };
    let writes: Vec<usize> = evidx.iter().copied().collect();
    let Some(&li) = writes.last() else { return };
    let e = &arena[li];
    let rb = e.raw();
    let v: Option<f64> = if e.fmt() == 3 && rb.len() >= 8 {
        Some(f64::from_bits(be_int(&rb[..8])))
    } else if e.fmt() != 1 && rb.len() >= 4 {
        Some(f32::from_bits(be4(e, 0, 4)) as f64)
    } else {
        None
    };
    let Some(v) = v else { return };
    if t == 0 {
        let dplus = writes.iter().any(|&i| arena[i].delta() > 0);
        if cfg.writer100 {
            if !dplus {
                return; // seed phase, silent
            }
        } else if !dplus && v == 0.0 {
            return; // zero seed = unset
        }
    }
    if !t_end_ok(cfg, t, e.delta()) {
        return;
    }
    let s = fmt_g(v);
    for &ri in rs {
        if cfg.rows[ri].kind == 15 {
            st.got.insert((disp_time(t), cfg.rows[ri].path.clone(), s.clone()));
        }
    }
}

/// t=0 unified seed rule for fmt1 groups (non-child 1-bit + kind-10 rows).
fn handle_t0_fmt1(
    cfg: &Cfg,
    d: &Decoded,
    st: &mut St,
    a: u32,
    e1idx: &[usize],
    rs: &[usize],
    c: &[(usize, usize)],
) {
    let arena = &d.arena;
    let mut v: u8 = 0;
    let mut emit: Option<u8> = None;
    let mut wrote = false;
    let mut seedn: usize = 0;
    let mut known = false;
    for &i in e1idx {
        let e = &arena[i];
        if seed1(e, cfg.legacy_bytes) {
            seedn += 1;
            v = seed_code(e, cfg.legacy_bytes);
            known = matches!(code_of(e, cfg.legacy_bytes), 0 | 1);
        } else {
            wrote = true;
            v = seed_code(e, cfg.legacy_bytes);
        }
    }
    let dplus = e1idx.iter().any(|&i| arena[i].delta() > 0);
    if wrote || known || seedn >= 2 {
        emit = Some(v);
    }
    let merged1 = (!cfg.writer100)
        && cfg.plain
        && cfg.version >= 170
        && e1idx.len() == 1
        && wrote
        && arena[e1idx[0]].delta() == 0
        && !seed1(&arena[e1idx[0]], cfg.legacy_bytes)
        && code_of(&arena[e1idx[0]], cfg.legacy_bytes) == 0;
    let d0w: Vec<usize> = e1idx
        .iter()
        .copied()
        .filter(|&i| arena[i].delta() == 0 && !seed1(&arena[i], cfg.legacy_bytes))
        .collect();
    let pair1 = !cfg.plain
        && cfg.pair_ok
        && d0w.len() >= 2
        && (d0w.iter().any(|&i| arena[i].op() == 0x2c)
            || (arena[d0w[0]]
                .raw()
                .first()
                .is_some_and(|b| matches!(*b, 0x00 | 0x10 | 0x11))
                && code_of(&arena[*d0w.last().unwrap()], cfg.legacy_bytes)
                    != code_of(&arena[d0w[0]], cfg.legacy_bytes)));
    let emit10 = !cfg.writer100 || dplus || pair1 || (merged1 && cfg.mti_new);
    let last_delta = arena[*e1idx.last().unwrap()].delta();
    let Some(emitv) = emit else { return };
    if !emit10 || !t_end_ok(cfg, t0_time(arena, e1idx), last_delta) {
        return;
    }
    for &ri in rs {
        let row = &cfg.rows[ri];
        if cfg.plain
            && seedn >= 2
            && !c.is_empty()
            && row.path.contains('[')
            && !known
        {
            let written = c.iter().any(|(par_i, _i2)| {
                let pp = &cfg.rows[*par_i].path;
                row.path.starts_with(&format!("{pp}[")) && st.p0write.contains(pp)
            });
            if !written {
                continue;
            }
        }
        if row.kind == 10 {
            let ln = row.len.max(0) as usize;
            let m: u64 = (1u64 << ln.min(4)) - 1;
            let mut cur = st.pv10.get(&a).cloned().unwrap_or_default();
            cur.clear_low(m);
            cur.or_low((v as u64) & m);
            let mut un = st.pu10.get(&a).cloned().unwrap_or_default();
            un.clear_low(m);
            st.pv10.insert(a, cur.clone());
            st.pu10.insert(a, un.clone());
            if emit10 {
                st.got
                    .insert((disp_time(0), row.path.clone(), render10w(row, &cur, &un)));
            }
        } else if row.len == 1 {
            if row.sub > 0 {
                let Some(lb) = row.path.rfind('[') else { continue };
                let pp = row.path[..lb].to_string();
                let mut code: Option<u8> = st.appliedc.get(&(pp.clone(), a)).copied();
                if code.is_none() {
                    if st.wrote_any.contains(&a) {
                        code = Some(*st.seed_conv.get(&a).unwrap_or(&0));
                    } else if matches!(st.has_seed.get(&a), Some(0) | Some(1)) {
                        code = st.has_seed.get(&a).copied();
                    }
                }
                if let Some(code) = code {
                    st.got
                        .insert((disp_time(0), row.path.clone(), crate::render::st(code).to_string()));
                    if cfg.plain && !wrote && known {
                        for (par_i, pi2) in c {
                            let pp2 = cfg.rows[*par_i].path.clone();
                            let ln2 = cfg.rows[*par_i].len.max(0) as usize;
                            if let Some(pv) = st.pval.get_mut(&pp2) {
                                if *pi2 < ln2 {
                                    pv[ln2 - 1 - *pi2] = char(code);
                                }
                                let joined: String = pv.iter().collect();
                                st.plw.entry(pp2.clone()).or_default().insert(0, joined);
                            }
                            st.p0write.insert(pp2);
                        }
                    }
                }
            } else {
                st.got
                    .insert((disp_time(0), row.path.clone(), crate::render::st(emitv).to_string()));
            }
        }
    }
}

fn t0_time(arena: &[Ev], e1idx: &[usize]) -> u64 {
    arena[e1idx[0]].time()
}

/// t>0 fmt1 last-wins per (time, archive) + establishment/seed-form gates.
fn handle_gt_fmt1(
    cfg: &Cfg,
    d: &Decoded,
    st: &mut St,
    a: u32,
    e1idx: &[usize],
    rs: &[usize],
    seed_archs: &HashSet<u32>,
) {
    let arena = &d.arena;
    let e = &arena[*e1idx.last().unwrap()];
    let t = e.time();
    let v = seed_code(e, cfg.legacy_bytes);
    if !t_end_ok(cfg, t, e.delta()) {
        return;
    }
    let estab = !cfg.writer100 && !seed_archs.contains(&a) && !st.estab_done.contains(&a);
    let seedw100 = cfg.writer100 && is_seed_ev(e);
    let estab100 = cfg.writer100
        && !seed_archs.contains(&a)
        && !st.estab_done.contains(&a)
        && (seedw100 || e.op() == 0x2c);
    if estab || estab100 {
        st.estab_done.insert(a);
    }
    let silent = estab || seedw100 || estab100;
    for &ri in rs {
        let row = &cfg.rows[ri];
        if row.kind == 10 {
            let ln = row.len.max(0) as usize;
            let m: u64 = (1u64 << ln.min(4)) - 1;
            let mut cur = st.pv10.get(&a).cloned().unwrap_or_default();
            cur.clear_low(m);
            cur.or_low((v as u64) & m);
            let mut un = st.pu10.get(&a).cloned().unwrap_or_default();
            un.clear_low(m);
            st.pv10.insert(a, cur.clone());
            st.pu10.insert(a, un.clone());
            if !silent {
                st.got
                    .insert((disp_time(t), row.path.clone(), render10w(row, &cur, &un)));
            }
        } else if row.len == 1 {
            if !silent {
                st.got
                    .insert((disp_time(t), row.path.clone(), crate::render::st(v).to_string()));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Render-configuration builders (`render_main` phases).
// ---------------------------------------------------------------------------

/// Immutable render configuration: fixture rows + synthesized element/word
/// children, archive maps, layout parents, word model, writer gates.
fn build_cfg(
    h: &Header,
    input: &Inputs,
    writer100: bool,
    mti_new: bool,
    pair_ok: bool,
    legacy_bytes: bool,
) -> Cfg {
    // ---- rows + kids + archive map (insertion order = map order) ----
    let mut rows: Vec<Row> = input.rows.clone();
    let n0 = rows.len();
    let (kids, parents) = child_children(&rows);
    for k in kids {
        rows.push(k);
    }
    let mut amap: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        amap.entry(r.arch).or_default().push(i);
    }
    let parent_of_path: HashMap<&str, usize> = parents
        .iter()
        .map(|&pi| (rows[pi].path.as_str(), pi))
        .collect();
    let mut child_of: HashMap<u32, Vec<(usize, usize)>> = HashMap::new();
    for ki in n0..rows.len() {
        let r = &rows[ki];
        let Some(rb) = r.path.rfind(']') else { continue };
        let Some(lb) = r.path.rfind('[') else { continue };
        let ppath = &r.path[..lb];
        let idx: usize = match r.path[lb + 1..rb].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let Some(&pi) = parent_of_path.get(ppath) else {
            continue;
        };
        child_of.entry(r.arch).or_default().push((pi, idx));
    }
    let mut kids_by_parent: HashMap<String, Vec<(usize, u32)>> = HashMap::new();
    for (a, pl) in &child_of {
        for &(pi, idx) in pl {
            kids_by_parent
                .entry(rows[pi].path.clone())
                .or_default()
                .push((idx, *a));
        }
    }
    let mut parent_by_top: HashMap<u32, Vec<usize>> = HashMap::new();
    for &pi in &parents {
        parent_by_top
            .entry(rows[pi].arch)
            .or_default()
            .push(pi);
    }
    // ---- CONTEXT type-tree layouts + byte-lane family ----
    let mut mem_parents: HashMap<String, MemParent> = HashMap::new();
    let mut mem_arch: HashMap<u32, (String, usize, usize, usize)> = HashMap::new();
    let mut packed_parents: HashMap<String, PackedParent> = HashMap::new();
    let mut packed_arch: HashMap<u32, String> = HashMap::new();
    if !input.types.types.is_empty() {
        build_layout(
            &rows,
            &input.types,
            &mut mem_parents,
            &mut mem_arch,
            &mut packed_parents,
            &mut packed_arch,
        );
    }
    let (bl_parents, bl_arch) = build_bl(&rows, legacy_bytes, writer100, h.version);
    // ---- Verilog word model: multi-word kind-10 slots + synthesized
    // 32-bit word children (crash-cut maps end at element [0]) ----
    let mut word_of: HashMap<u32, (usize, usize)> = HashMap::new();
    for ri in 0..n0 {
        let r = &rows[ri];
        if r.kind == 10 && r.len > 32 {
            for j in 0..((r.len as usize + 31) / 32) {
                word_of.insert(r.arch + j as u32, (ri, j));
            }
        }
    }
    let mut kind1_parents: HashMap<String, usize> = HashMap::new();
    for (ri, r) in rows.iter().enumerate().take(n0) {
        if r.kind == 1 && r.sub > 0 {
            kind1_parents.insert(r.path.clone(), ri);
        }
    }
    // `have` is built once and updated incrementally (it was rebuilt per row).
    let mut have: HashSet<String> = rows.iter().map(|q| q.path.clone()).collect();
    for ri in 0..n0 {
        let r = &rows[ri];
        if r.kind != 1
            || r.sub == 0
            || mem_parents.contains_key(&r.path)
            || packed_parents.contains_key(&r.path)
            || bl_parents.contains_key(&r.path)
        {
            continue;
        }
        let (sub, slots, base) = (r.sub as usize, r.len as usize, r.arch);
        if slots != sub {
            continue;
        }
        let (sym, sgn) = (r.sym, r.sgn);
        let path = r.path.clone();
        let wps: Vec<usize> = (0..sub).map(|i| wpos(r, i as i64) as usize).collect();
        for i in 0..sub {
            let cpath = format!("{}[{}]", path, i);
            if have.contains(&cpath) {
                continue;
            }
            let pos = wps[i];
            let wr = Row {
                path: cpath.clone(),
                sym,
                arch: base + pos as u32,
                sub: 0,
                kind: 10,
                lft: 31,
                rgh: 0,
                len: 32,
                sgn,
                labels: None,
            };
            let newi = rows.len();
            rows.push(wr);
            have.insert(cpath);
            amap.entry(base + pos as u32).or_default().push(newi);
            word_of.entry(base + pos as u32).or_insert((ri, sub - 1 - pos));
        }
    }
    let mut array_children: HashMap<String, Vec<(usize, u32, usize)>> = HashMap::new();
    let snap = rows.len();
    for ri in 0..snap {
        let r = &rows[ri];
        if r.kind != 10 || r.len != 32 {
            continue;
        }
        let Some(li) = r.path.find('[') else { continue };
        let q0 = &r.path[..li];
        if mem_parents.contains_key(q0) {
            continue;
        }
        let Some(&pr_i) = kind1_parents.get(q0) else {
            continue;
        };
        let rb = match r.path.rfind(']') {
            Some(x) => x,
            None => continue,
        };
        let Ok(idx) = r.path[li + 1..rb].parse::<i64>() else {
            continue;
        };
        let pr = &rows[pr_i];
        if idx < pr.sub as i64 && (pr.arch as i64 + wpos(pr, idx)) == r.arch as i64 {
            array_children
                .entry(q0.to_string())
                .or_default()
                .push((idx as usize, r.arch, 32));
            let j = pr.sub as usize - 1 - wpos(pr, idx) as usize;
            word_of.entry(r.arch).or_insert((pr_i, j));
        }
    }
    let mut word_parent_rows: HashMap<u32, Vec<usize>> = HashMap::new();
    for ri in 0..rows.len() {
        let r = &rows[ri];
        if r.kind == 1 && r.sub > 0 {
            if let Some(ch) = array_children.get(&r.path) {
                if ch.len() == r.sub as usize && ch.iter().all(|(_i, _a, w)| *w == 32) {
                    word_parent_rows.insert(r.arch, vec![ri]);
                }
            }
        }
    }
    let word_archs: HashSet<u32> = array_children
        .values()
        .flatten()
        .map(|(_i, a, _w)| *a)
        .collect();
    let word_child_set: HashSet<(String, u32)> = rows
        .iter()
        .filter(|q| q.kind == 10 && word_archs.contains(&q.arch))
        .map(|q| (q.path.clone(), q.arch))
        .collect();
    // ---- synthesize layout-parent element rows (after word registration) --
    {
        let mut have: HashSet<String> = rows.iter().map(|q| q.path.clone()).collect();
        let mut mpairs: Vec<(String, MemParent)> = mem_parents
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        mpairs.sort_by_key(|(k, _)| k.clone());
        for (path, mp) in mpairs {
            let (sym, sgn) = (rows[mp.row].sym, rows[mp.row].sgn);
            for (_pos, (eidx, netl, _toks)) in mp.elems.iter().enumerate() {
                let cpath = format!("{}[{}]", path, eidx);
                if have.contains(&cpath) {
                    continue;
                }
                let eb: i64 = netl.iter().map(|(bits, _a)| *bits as i64).sum();
                let arch = netl[0].1[0];
                let er = Row {
                    path: cpath.clone(),
                    sym,
                    arch,
                    sub: 0,
                    kind: 10,
                    lft: eb - 1,
                    rgh: 0,
                    len: eb,
                    sgn,
                    labels: None,
                };
                let newi = rows.len();
                rows.push(er);
                amap.entry(arch).or_default().push(newi);
                have.insert(cpath);
            }
        }
    }
    let an2rows: HashMap<u32, Vec<usize>> = amap
        .iter()
        .filter(|(_a, rs)| rs.iter().any(|&ri| input.want.contains(&rows[ri].path)))
        .map(|(a, rs)| (*a, rs.clone()))
        .collect();
    let real_archs: HashSet<u32> = rows
        .iter()
        .filter(|r| r.kind == 15)
        .map(|r| r.arch)
        .collect();
    let plain = h.compression_version == Some(0);
    let seedish_print = !writer100 && h.version >= 170;
    let na_main: u64 = (h.num_signals as u64 + 1).max(input.nobjs as u64 + 1);
    let cfg = Cfg {
        rows,
        parents,
        amap,
        an2rows,
        child_of,
        parent_by_top,
        kids_by_parent,
        word_of,
        array_children,
        word_parent_rows,
        kind1_parents,
        word_child_set,
        mem_parents,
        mem_arch,
        packed_parents,
        packed_arch,
        bl_parents,
        bl_arch,
        real_archs,
        enum_by_arch: input
            .enums
            .iter()
            .map(|(a, l)| (*a, l.clone()))
            .collect(),
        want: input.want.clone(),
        na_main,
        writer100,
        mti_new,
        pair_ok,
        seedish_print,
        plain,
        legacy_bytes,
        end_t: h.end_time,
        end_d: h.end_delta as u64,
        version: h.version,
    };
    cfg
}

/// kind-11 element-child index (parent path -> (elem idx, row)): built
/// once; replaces the per-row nested scans in the plain-rewrite mirror and
/// the kind-1 parent post loop.  The parent boundary is the LAST `'['`
/// (matches the old `starts_with(parent + "[")` semantics for bracketed
/// parent paths, e.g. `/top/a[0][3]` belongs to `/top/a[0]`).
fn build_kind11_index(cfg: &Cfg) -> HashMap<&str, Vec<(usize, usize)>> {
    let mut kind11_children: HashMap<&str, Vec<(usize, usize)>> = HashMap::new();
    for (qi, q) in cfg.rows.iter().enumerate() {
        if q.kind != 11 || q.sub == 0 {
            continue;
        }
        let Some(li) = q.path.rfind('[') else { continue };
        let Some(rb) = q.path.rfind(']') else { continue };
        let Ok(idx) = q.path[li + 1..rb].parse::<usize>() else {
            continue;
        };
        kind11_children
            .entry(&q.path[..li])
            .or_default()
            .push((idx, qi));
    }
    kind11_children
}

/// Net-write segment classification (owner = >= 2 segment kids).
fn build_segs(cfg: &Cfg, d: &Decoded) -> Segs {
    let mut segs = Segs {
        nval: d.seg_nval.clone(),
        pcnt: HashMap::new(),
        owner: HashMap::new(),
    };
    for (s, alist) in &d.seg_arch {
        let mut cnt: HashMap<String, usize> = HashMap::new();
        for &a2 in alist {
            for (pi, _i) in cfg.child_of.get(&a2).cloned().unwrap_or_default() {
                *cnt.entry(cfg.rows[pi].path.clone()).or_insert(0) += 1;
            }
        }
        if !cnt.is_empty() {
            segs.pcnt.insert(*s, cnt);
        }
    }
    for (s, cnt) in &segs.pcnt {
        // max() keeps the FIRST maximal: fold with strict >.
        let mut best: Option<(&String, usize)> = None;
        for (pth, k) in cnt {
            if best.is_none_or(|(_p, bk)| *k > bk) {
                best = Some((pth, *k));
            }
        }
        if let Some((pth, k)) = best {
            if k >= 2 {
                segs.owner.insert(*s, pth.clone());
            }
        }
    }
    segs
}

/// Fresh render state: empty value planes, parent char buffers at `'0'`.
fn init_st(cfg: &Cfg) -> St {
    St {
        got: BTreeSet::new(),
        pv10: HashMap::new(),
        pu10: HashMap::new(),
        wunset: HashSet::new(),
        wclean: HashSet::new(),
        par_fires: HashSet::new(),
        wprint: HashSet::new(),
        has_seed: HashMap::new(),
        seed_conv: HashMap::new(),
        nseed: HashMap::new(),
        wrote_any: HashSet::new(),
        appliedc: HashMap::new(),
        pseed: HashMap::new(),
        pval: cfg
            .parents
            .iter()
            .map(|&pi| {
                (
                    cfg.rows[pi].path.clone(),
                    vec!['0'; cfg.rows[pi].len.max(0) as usize],
                )
            })
            .collect(),
        plw: HashMap::new(),
        p0write: HashSet::new(),
        vec_dirty: HashMap::new(),
        mem_dirty: HashMap::new(),
        mem_etime: HashMap::new(),
        pk_dirty: HashMap::new(),
        blv: HashMap::new(),
        bl_dirty: HashMap::new(),
        bl_etime: HashMap::new(),
        estab_done: HashSet::new(),
    }
}

/// Seed prepass: t=0 fmt1 seeds/writes feed the composition (parent seed
/// chars from the last seed of each t=0 key, child chars composed in).
fn seed_prepass(cfg: &Cfg, d: &Decoded, st: &mut St) {
    let mut seed_arch: HashMap<u32, Vec<usize>> = HashMap::new();
    for &pi in &cfg.parents {
        let p = &cfg.rows[pi];
        seed_arch.entry(p.arch).or_default().push(pi);
        let k = p.arch as i64 - p.len;
        if k >= 0 {
            seed_arch.entry(k as u32).or_default().push(pi);
        }
    }
    for &key in &d.order {
        let (t, a) = key;
        if t != 0 {
            continue;
        }
        let Some(e1s) = d.f1seq.get(&key).cloned() else {
            continue;
        };
        let mut last_seed: Option<u8> = None;
        for &i in &e1s {
            let e = &d.arena[i];
            if seed1(e, cfg.legacy_bytes) {
                let c = code_of(e, cfg.legacy_bytes);
                st.has_seed.insert(a, c);
                st.seed_conv.insert(a, seed_code(e, cfg.legacy_bytes));
                *st.nseed.entry(a).or_insert(0) += 1;
                last_seed = Some(c);
            } else {
                st.wrote_any.insert(a);
            }
        }
        if let Some(ls) = last_seed {
            if let Some(pl) = seed_arch.get(&a) {
                for &pi in pl {
                    st.pseed
                        .insert(cfg.rows[pi].path.clone(), char0(ls));
                }
            }
        }
    }
    for &pi in &cfg.parents {
        let (path, ln) = (
            cfg.rows[pi].path.clone(),
            cfg.rows[pi].len.max(0) as usize,
        );
        let kids = cfg.kids_by_parent.get(&path).cloned();
        if let Some(kids) = kids {
            for (idx, ach) in kids {
                let ch = seed_char(&st, ach, &path);
                if let Some(pv) = st.pval.get_mut(&path) {
                    if idx < ln {
                        pv[ln - 1 - idx] = ch;
                    }
                }
            }
        }
    }
}

/// Plain-rewrite ascending-run mirror (see layout-builder notes): rewrite
/// each run's last t=0 seed event so element planes mirror the archive.
fn plain_mirror(cfg: &Cfg, d: &mut Decoded, kind11_children: &HashMap<&str, Vec<(usize, usize)>>) {
    if !cfg.plain {
        return;
    }
    let mut arr_elem: Vec<(u32, usize)> = Vec::new();
    for r in &cfg.rows {
        if r.kind == 1 && r.sub == 0 {
            if let Some(ch) = kind11_children.get(r.path.as_str()) {
                for &(_idx, qi) in ch {
                    let q = &cfg.rows[qi];
                    arr_elem.push(((q.arch as i64 - q.len + 1) as u32, q.len.max(0) as usize));
                }
            }
        }
    }
    for (a0, ln) in arr_elem {
        let mut mv: Vec<u8> = Vec::new();
        let mut ok = true;
        for k in 0..ln {
            let key = (0u64, a0 + k as u32);
            let aw: Vec<usize> = d
                .f1seq
                .get(&key)
                .map(|v| {
                    v.iter()
                        .copied()
                        .filter(|&i| {
                            !(is_seed_ev(&d.arena[i]) && d.arena[i].delta() == 0)
                        })
                        .collect()
                })
                .unwrap_or_default();
            let Some(&li) = aw.last() else {
                ok = false;
                break;
            };
            mv.push(seed_code(&d.arena[li], cfg.legacy_bytes));
        }
        if !ok {
            continue;
        }
        for k in 0..ln {
            let key = (0u64, a0 + k as u32);
            let aw: Vec<usize> = d
                .f1seq
                .get(&key)
                .map(|v| {
                    v.iter()
                        .copied()
                        .filter(|&i| {
                            !(is_seed_ev(&d.arena[i]) && d.arena[i].delta() == 0)
                        })
                        .collect()
                })
                .unwrap_or_default();
            if let Some(&li) = aw.last() {
                d.arena[li].v.raw = vec![mv[ln - 1 - k] << 4];
            }
        }
    }
}

/// Parent lines (`plw` flush: t=0 prints iff a child write happened) and
/// kind-1 array parent rows (element renders space-joined).
fn post_lines(
    cfg: &Cfg,
    kind11_children: &HashMap<&str, Vec<(usize, usize)>>,
    st: &mut St,
) {
    for &pi in &cfg.parents {
        let path = cfg.rows[pi].path.clone();
        if !st.p0write.contains(&path) {
            if let Some(m) = st.plw.get_mut(&path) {
                m.remove(&0);
            }
        }
    }
    for &pi in &cfg.parents {
        let path = cfg.rows[pi].path.clone();
        if !cfg.want.contains(&path) {
            continue;
        }
        let dec = cfg.rows[pi].sgn == 1 && cfg.rows[pi].len > 1;
        if let Some(m) = st.plw.get(&path) {
            let m: BTreeMap<u64, String> = m.clone();
            for (t, s) in m {
                if t > cfg.end_t {
                    continue;
                }
                st.got.insert((
                    disp_time(t),
                    path.clone(),
                    if dec { dec_bits(&s) } else { s },
                ));
            }
        }
    }
    // ---- kind-1 array parent rows (element renders space-joined) ----
    for ri in 0..cfg.rows.len() {
        let r = &cfg.rows[ri];
        if r.kind != 1 || r.sub != 0 || !cfg.want.contains(&r.path) {
            continue;
        }
        let mut elems: HashMap<usize, usize> = HashMap::new();
        if let Some(ch) = kind11_children.get(r.path.as_str()) {
            for &(i, qi) in ch {
                elems.insert(i, qi);
            }
        }
        let times: BTreeSet<u64> = elems
            .values()
            .flat_map(|&qi| {
                st.plw
                    .get(&cfg.rows[qi].path)
                    .map(|m| m.keys().copied().collect::<Vec<u64>>())
                    .unwrap_or_default()
            })
            .collect();
        let mut idxs: Vec<usize> = elems.keys().copied().collect();
        idxs.sort_unstable();
        for t in times {
            if t > cfg.end_t {
                continue;
            }
            let mut parts: Vec<String> = Vec::new();
            for &i in idxs.iter().rev() {
                let q = &cfg.rows[elems[&i]];
                let s = st
                    .plw
                    .get(&q.path)
                    .and_then(|m| m.get(&t).cloned())
                    .unwrap_or_else(|| st.pval.get(&q.path).map(|v| v.iter().collect()).unwrap_or_default());
                parts.push(if q.sgn == 1 && q.len > 1 {
                    dec_bits(&s)
                } else {
                    s
                });
            }
            st.got.insert((disp_time(t), r.path.clone(), parts.join(" ")));
        }
    }
}

// ---------------------------------------------------------------------------
// `handle_key` write-models (the six branches of the main-loop body).
// ---------------------------------------------------------------------------

/// Shared fmt2/3/4 payload state of a `(time, archive)` key: the
/// concatenated stored value, the unknown plane, the last write's delta,
/// and the seed-phase / pair flags (built once by [`ev_flags`]).
struct Flags {
    s: BigU,
    u: BigU,
    last_delta: u64,
    seedish: bool,
    allff: bool,
    d0only: bool,
    pairv: bool,
    has_unk: bool,
}

/// Payload collection for the fmt2/3/4 write-models; `None` when the key
/// has no stored events (all four vector write-models are gated on these).
fn ev_flags(cfg: &Cfg, d: &Decoded, evo: Option<&Vec<usize>>, t: u64) -> Option<Flags> {
    let evidx = evo?;
    if evidx.is_empty() {
        return None;
    }
    let mut stored: Vec<u8> = Vec::new();
    let mut unkcat: Vec<u8> = Vec::new();
    let mut full: Vec<u8> = Vec::new();
    for &i in evidx {
        let e = &d.arena[i];
        if e.fmt() == 4 {
            stored.extend_from_slice(slice4(e.raw()));
            if let Some(u) = e.raw().get(4..8) {
                unkcat.extend_from_slice(u);
            }
        } else {
            stored.extend_from_slice(e.raw());
        }
        full.extend_from_slice(e.raw());
    }
    let s = BigU::from_be(&stored);
    let u = BigU::from_be(&unkcat);
    let seedish = t == 0
        && evidx.len() == 1
        && d.arena[evidx[0]].fmt() == 4
        && d.arena[evidx[0]].delta() == 0
        && is_seed_op(d.arena[evidx[0]].op());
    let allff = full.iter().all(|b| *b == 0xFF);
    let d0only = evidx.iter().all(|&i| d.arena[i].delta() == 0);
    let li = *evidx.last().unwrap();
    let pairv = !cfg.plain
        && cfg.pair_ok
        && evidx.len() >= 2
        && d.arena[evidx[0]].delta() == 0
        && seedplane(&d.arena[evidx[0]]) != seedplane(&d.arena[li])
        && seedplane(&d.arena[li]).iter().all(|b| *b != 0xFF);
    let last_delta = d.arena[li].delta();
    Some(Flags {
        s,
        u,
        last_delta,
        seedish,
        allff,
        d0only,
        pairv,
        has_unk: !unkcat.is_empty(),
    })
}

/// fmt1 (seed-code char) writes to child rows: last non-seed code of the
/// key (t=0: segment-owner-scoped), char patch into the child plane, and
/// a `plw` line on each transition.
#[allow(clippy::too_many_arguments)]
fn fmt1_children(
    cfg: &Cfg,
    d: &Decoded,
    segs: &Segs,
    st: &mut St,
    t: u64,
    a: u32,
    e1idx: &[usize],
    c: &[(usize, usize)],
) {
    let aw: Vec<usize> = e1idx
        .iter()
        .copied()
        .filter(|&i| !seed1(&d.arena[i], cfg.legacy_bytes))
        .collect();
    if let Some(&last_i) = aw.last() {
        let v1 = seed_code(&d.arena[last_i], cfg.legacy_bytes);
        let trans0 = !(cfg.writer100 && is_seed_ev(&d.arena[last_i]));
        for &(pi, idx) in c {
            let path = cfg.rows[pi].path.clone();
            let ln = cfg.rows[pi].len.max(0) as usize;
            let mut v = v1;
            let mut trans = trans0;
            if t == 0 {
                let awp: Vec<usize> = aw
                    .iter()
                    .copied()
                    .filter(|&i| seg_ok(cfg, &d.arena[i], &path, segs))
                    .collect();
                let Some(&api) = awp.last() else {
                    continue;
                };
                v = seed_code(&d.arena[api], cfg.legacy_bytes);
                st.appliedc.insert((path.clone(), a), v);
                trans = !(cfg.writer100 && is_seed_ev(&d.arena[api]));
            }
            if let Some(pv) = st.pval.get_mut(&path) {
                if idx < ln {
                    pv[ln - 1 - idx] = char(v);
                }
                if trans {
                    let joined: String = pv.iter().collect();
                    st.plw.entry(path.clone()).or_default().insert(t, joined);
                }
            }
            if t == 0 {
                st.p0write.insert(path);
            }
        }
    }
}

/// kind-19 SV enum row: fmt2/4 payload = 4-byte BE index -> label line.
fn enum19_line(
    cfg: &Cfg,
    d: &Decoded,
    st: &mut St,
    t: u64,
    evidx: &[usize],
    rs: &[usize],
    labels: &[String],
) {
    let mut writes: Vec<usize> = evidx
        .iter()
        .copied()
        .filter(|&i| {
            !(t == 0
                && d.arena[i].delta() == 0
                && is_seed_op(d.arena[i].op()))
        })
        .collect();
    if !writes.is_empty() {
        let last_w = *writes.last().unwrap();
        let pair19 = !cfg.plain
            && cfg.pair_ok
            && evidx.len() >= 2
            && evidx.iter().all(|&i| d.arena[i].delta() == 0)
            && seedplane(&d.arena[evidx[0]]) != seedplane(&d.arena[last_w]);
        if t == 0
            && !writes.iter().any(|&i| d.arena[i].delta() > 0)
            && !pair19
        {
            writes.clear();
        }
    }
    if let Some(&li) = writes.last() {
        let e = &d.arena[li];
        let rawidx: &[u8] = if e.fmt() == 4 {
            slice4(e.raw())
        } else {
            e.raw()
        };
        let idx = be_int(rawidx);
        let label = labels
            .get(idx as usize)
            .cloned()
            .unwrap_or_else(|| idx.to_string());
        if t_end_ok(cfg, t, e.delta()) {
            for &ri in rs {
                if cfg.rows[ri].kind == 19 {
                    st.got.insert((
                        disp_time(t),
                        cfg.rows[ri].path.clone(),
                        label.clone(),
                    ));
                }
            }
        }
    }
}

/// Verilog word-model write for a slot archive (`cfg.word_of`): fmt2/3/4
/// 32-bit slot updates into the word planes.  Returns `true` when the key
/// was consumed (the archive belongs to a word parent).
fn fmt24_word(
    cfg: &Cfg,
    d: &Decoded,
    st: &mut St,
    t: u64,
    a: u32,
    evidx: &[usize],
    fl: &Flags,
) -> bool {
    let Some(&(r0i, j0)) = cfg.word_of.get(&a) else {
        return false;
    };
    let (rkind, rlen, base) = (
        cfg.rows[r0i].kind,
        cfg.rows[r0i].len.max(0) as usize,
        cfg.rows[r0i].arch,
    );
    let ln = if rkind == 1 { rlen * 32 } else { rlen };
    let w = (ln + 31) / 32;
    if fl.seedish && fl.allff {
        // unset seed: store 0 (siblings keep their words), silent
        if rkind == 1 {
            st.wunset.insert((base, j0));
            return true;
        }
        st.pv10.insert(base, BigU::default());
        st.pu10.insert(base, BigU::default());
        st.wunset.insert((base, j0));
        return true;
    }
    let mut cur = st.pv10.get(&base).cloned().unwrap_or_default();
    let mut un = st.pu10.get(&base).cloned().unwrap_or_default();
    for &i in evidx {
        let e = &d.arena[i];
        let eb = e.raw();
        let slots: Vec<(usize, &[u8], Option<&[u8]>)> = if e.fmt() == 4 {
            vec![(j0, slice4(eb), eb.get(4..8))]
        } else if e.fmt() == 3 && eb.len() == 8 {
            vec![(j0 + 1, &eb[0..4], None), (j0, &eb[4..8], None)]
        } else {
            vec![(j0, slice4(eb), None)]
        };
        for (j, vb, ub) in slots {
            if j >= w {
                continue;
            }
            if vb.iter().any(|b| *b != 0xFF) {
                st.wclean.insert((base, j));
            }
            let wb = 32usize.min(ln - 32 * j);
            let m64 = if wb >= 64 { u64::MAX } else { (1u64 << wb) - 1 };
            let mask = BigU::from_u64(m64);
            let chunk = be_int(vb) & m64;
            if ub.is_none() && (cfg.legacy_bytes || !cfg.writer100) {
                // fmt2/3: value only; stored unk plane persists
            } else {
                let unk = ub.map(be_int).unwrap_or(0) & m64;
                un = un
                    .and_not_shift(&mask, 32 * j)
                    .or_shift(&BigU::from_u64(unk), 32 * j);
            }
            cur = cur
                .and_not_shift(&mask, 32 * j)
                .or_shift(&BigU::from_u64(chunk), 32 * j);
        }
    }
    st.pv10.insert(base, cur);
    st.pu10.insert(base, un.clone());
    if fl.seedish {
        if cfg.seedish_print && un.is_zero() {
            st.vec_dirty.insert(base, (t, fl.last_delta));
            if rkind == 1 {
                st.par_fires.insert((t, base));
                st.wprint.insert((t, a));
                st.wclean.insert((base, j0));
            }
        }
        return true;
    }
    if cfg.writer100 && fl.d0only && !fl.pairv {
        return true; // seed phase: stored, no t=0 line
    }
    st.vec_dirty.insert(base, (t, fl.last_delta));
    if rkind == 1 {
        st.par_fires.insert((t, base));
        st.wprint.insert((t, a));
    }
    return true;
}

/// kind-10 rows (`len <= 32`) fed by fmt2/3/4 chunk writes: persistent
/// value plane + display line per wanted row.
fn fmt24_rows(
    cfg: &Cfg,
    st: &mut St,
    t: u64,
    a: u32,
    rs: &[usize],
    fl: &Flags,
) {
    for &ri in rs {
        let row = &cfg.rows[ri];
        if row.kind != 10 || row.len > 32 {
            continue;
        }
        let ln = row.len.max(0) as usize;
        let m = mask_bits(ln);
        let cur = fl.s.and(&m);
        let un = if fl.has_unk || cfg.writer100 {
            fl.u.clone()
        } else {
            st.pu10.get(&a).cloned().unwrap_or_default()
        }
        .and(&m);
        st.pv10.insert(a, cur.clone());
        st.pu10.insert(a, un.clone());
        let wc0 = wc(cfg, row);
        if fl.seedish {
            if fl.allff {
                st.pv10.insert(a, BigU::default());
                st.pu10.insert(a, BigU::default());
                if let Some(x) = wc0 {
                    st.wunset.insert(x);
                }
            } else if cfg.seedish_print && un.is_zero() {
                st.got.insert((
                    disp_time(t),
                    row.path.clone(),
                    render10w(row, &cur, &un),
                ));
                if let Some(x) = wc0 {
                    st.par_fires.insert((t, x.0));
                    st.wprint.insert((t, a));
                    st.wclean.insert(x);
                }
            }
            continue;
        }
        if cfg.writer100 && fl.d0only && !fl.pairv {
            continue; // seed phase: stored, no t=0 line
        }
        if !t_end_ok(cfg, t, fl.last_delta) {
            continue;
        }
        st.got.insert((
            disp_time(t),
            row.path.clone(),
            render10w(row, &cur, &un),
        ));
        if let Some(x) = wc0 {
            st.par_fires.insert((t, x.0));
            st.wprint.insert((t, a));
            st.wclean.insert(x);
        }
    }
}

/// Vector write to 1-bit child archs (bit = LSB of the stored value,
/// last-wins; t=0 seed / seed-phase writes stay silent).
#[allow(clippy::too_many_arguments)]
fn vector_child_bits(
    cfg: &Cfg,
    d: &Decoded,
    segs: &Segs,
    st: &mut St,
    t: u64,
    evidx: &[usize],
    c: &[(usize, usize)],
    fl: &Flags,
) {
    if c.is_empty() {
        return;
    }
    for &(pi, idx) in c {
        let path = cfg.rows[pi].path.clone();
        let ln2 = cfg.rows[pi].len.max(0) as usize;
        let bit = if fl.seedish && fl.allff {
            '0'
        } else {
            if fl.s.bit(0) {
                '1'
            } else {
                '0'
            }
        };
        if t == 0 {
            if fl.seedish {
                if let Some(pv) = st.pval.get_mut(&path) {
                    if idx < ln2 {
                        pv[ln2 - 1 - idx] = bit;
                    }
                }
                continue; // seed: store, silent
            }
            if cfg.writer100 && fl.d0only && !fl.pairv {
                if let Some(pv) = st.pval.get_mut(&path) {
                    if idx < ln2 {
                        pv[ln2 - 1 - idx] = bit;
                    }
                }
                continue; // seed phase: store, silent
            }
            if !seg_ok(cfg, &d.arena[*evidx.last().unwrap()], &path, segs) {
                continue; // seed phase: not this net's write
            }
            st.p0write.insert(path.clone());
        }
        if let Some(pv) = st.pval.get_mut(&path) {
            if idx < ln2 {
                pv[ln2 - 1 - idx] = bit;
            }
            let joined: String = pv.iter().collect();
            st.plw.entry(path.clone()).or_default().insert(t, joined);
        }
    }
}

/// kind-11 parent vector write: fmt2/3/4 bits MSB-first into the parent
/// char planes (t=0 seed stores all-ff as zeros, silent).
fn vector_parent_bits(
    cfg: &Cfg,
    d: &Decoded,
    st: &mut St,
    t: u64,
    evidx: &[usize],
    ps: &[usize],
    fl: &Flags,
) {
    if ps.is_empty() {
        return;
    }
    let mut bits: Vec<char> = Vec::new();
    for &i in evidx {
        let e = &d.arena[i];
        let rb: &[u8] = if e.fmt() == 4 {
            slice4(e.raw())
        } else {
            e.raw()
        };
        for by in rb {
            for k in 0..8 {
                bits.push(if (by >> (7 - k)) & 1 == 1 {
                    '1'
                } else {
                    '0'
                });
            }
        }
    }
    for &pi in ps {
        let path = cfg.rows[pi].path.clone();
        let ln = cfg.rows[pi].len.max(0) as usize;
        if let Some(pv) = st.pval.get_mut(&path) {
            if fl.seedish {
                // t=0 seed: store (all-ff -> 0*len), NO t=0 line
                let k = ln.min(pv.len());
                let rep: Vec<char> = if fl.allff {
                    vec!['0'; ln]
                } else {
                    bits.iter().take(ln).copied().collect()
                };
                pv.splice(..k, rep);
                continue;
            }
            // slice-assign quirk: stop = min(bits, listlen)
            let k = bits.len().min(pv.len());
            pv.splice(..k, bits.iter().take(ln).copied());
        }
        if t == 0 && cfg.writer100 && fl.d0only && !fl.pairv {
            continue; // seed phase: store composition, silent
        }
        if t == 0 {
            st.p0write.insert(path.clone());
        }
        if let Some(pv) = st.pval.get(&path) {
            let joined: String = pv.iter().collect();
            st.plw.entry(path.clone()).or_default().insert(t, joined);
        }
    }
}
