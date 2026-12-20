//! Layout model: archive-map rows, CONTEXT type tree, packed/array
//! layout helpers, word-model builders.

use super::fmt::enum_labels;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Archive-map row (official `-arch` probe form). `lft/rgh/len` mirror the
/// probe's `left:right:length` column; `sgn` = WLF_TYPE_VLOG_SIGNED flag.
#[derive(Debug, Clone)]
pub struct Row {
    pub path: String,
    pub sym: u32,
    pub arch: u32,
    pub sub: u32,
    pub kind: u8,
    pub lft: i64,
    pub rgh: i64,
    pub len: i64,
    pub sgn: i32,
    /// kind-3 TYPE_ENUM label table (probe col 7), for the legacy renderer.
    pub labels: Option<Vec<String>>,
}

/// Parse map-fixture rows (`path sym arch sub kind lft:rgh:len sgn [table]`),
/// applying the sweep filters: `arch > 0` and the `symType & 0x200`
/// wlfSelVariable silence (VHDL variables never render).
pub fn load_map_fixture(text: &str) -> Vec<Row> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if line.is_empty() || f.len() < 7 {
            continue;
        }
        let lr: Vec<i64> = f[5].split(':').filter_map(|x| x.parse().ok()).collect();
        if lr.len() < 3 {
            continue;
        }
        let sym = u32::from_str_radix(f[1], 16).unwrap_or(0);
        let arch: u32 = f[2].parse().unwrap_or(0);
        if arch == 0 || sym & 0x200 != 0 {
            continue;
        }
        let table = f.get(7).filter(|t| **t != "-").map(|t| t.to_string());
        rows.push(Row {
            path: f[0].to_string(),
            sym,
            arch,
            sub: f[3].parse().unwrap_or(0),
            kind: f[4].parse().unwrap_or(0),
            lft: lr[0],
            rgh: lr[1],
            len: lr[2],
            sgn: f[6].parse().unwrap_or(-1),
            labels: table.as_deref().and_then(enum_labels),
        });
    }
    rows
}

/// SV-enum label fixture (`arch \t label;label;...`, CONTEXT token 0x1f).
pub fn load_enum_fixture(text: &str) -> BTreeMap<u32, Vec<String>> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        let mut it = line.split('\t');
        if let (Some(a), Some(labs)) = (it.next(), it.next()) {
            if let Ok(a) = a.parse() {
                m.insert(a, labs.split(';').map(String::from).collect());
            }
        }
    }
    m
}

/// One declared CONTEXT type node relevant to the layout models.
#[derive(Debug, Clone)]
pub enum TyNode {
    /// Packed record: fields in declaration order (name, element type).
    Record(Vec<(String, u32)>),
    /// TYPE_ARRAY: range + element type; `dir == 255` marks a PACKED axis.
    Array {
        left: i64,
        right: i64,
        dir: i64,
        element: u32,
    },
    /// Packed leaf vector (TYPE_NET / sized int): range + tail.
    Leaf {
        left: i64,
        right: i64,
        tail: u32,
    },
    Other,
}

/// Declared type tree + name -> type map (CONTEXT golden fixture).
#[derive(Debug, Clone, Default)]
pub struct TypeTree {
    pub types: BTreeMap<u32, TyNode>,
    /// First decl per name: items-list-style name -> type number.
    pub byname: BTreeMap<String, u32>,
}

/// Parse the types fixture (`tid F a~b;c~d` / `tid A l r dir elem` /
/// `tid L l r tail` / `tid O` rows, plus `N name tid` name-map rows).
pub fn load_types_fixture(text: &str) -> TypeTree {
    let mut t = TypeTree::default();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.first().copied() {
            Some("N") if f.len() >= 3 => {
                if let Ok(tid) = f[2].parse() {
                    t.byname.entry(f[1].to_string()).or_insert(tid);
                }
            }
            Some(tid) if f.len() >= 2 => {
                let Ok(tid) = tid.parse::<u32>() else { continue };
                let node = match f[1] {
                    "F" => {
                        let fields = f
                            .get(2)
                            .map(|s| {
                                s.split(';')
                                    .filter_map(|kv| {
                                        let (n, ft) = kv.split_once('~')?;
                                        Some((n.to_string(), ft.parse().ok()?))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        TyNode::Record(fields)
                    }
                    "A" if f.len() >= 6 => TyNode::Array {
                        left: f[2].parse().unwrap_or(0),
                        right: f[3].parse().unwrap_or(0),
                        dir: f[4].parse().unwrap_or(-1),
                        element: f[5].parse().unwrap_or(u32::MAX),
                    },
                    "L" if f.len() >= 5 => TyNode::Leaf {
                        left: f[2].parse().unwrap_or(0),
                        right: f[3].parse().unwrap_or(0),
                        tail: f[4].parse().unwrap_or(0),
                    },
                    _ => TyNode::Other,
                };
                t.types.insert(tid, node);
            }
            _ => {}
        }
    }
    t
}

// ---------------------------------------------------------------------------
// Layout helpers (packed tokens / groups, element layout) — port of
// `packed_tokens` / `packed_groups` / `type_layout`.
// ---------------------------------------------------------------------------

/// `(total_bits, [(token_bits, bit_offset_from_LSB)])` for a PACKED type.
fn packed_tokens(tree: &TypeTree, tid: u32) -> Option<(usize, Vec<(usize, usize)>)> {
    match tree.types.get(&tid)? {
        TyNode::Record(fields) => {
            let mut subs = Vec::new();
            for (_n, ft) in fields {
                subs.push(packed_tokens(tree, *ft)?);
            }
            let total: usize = subs.iter().map(|s| s.0).sum();
            let mut toks = Vec::new();
            let mut off = total;
            for (w, st_) in subs {
                off -= w;
                toks.extend(st_.into_iter().map(|(b, o)| (b, off + o)));
            }
            Some((total, toks))
        }
        TyNode::Array {
            left,
            right,
            element,
            ..
        } => {
            let (w, st_) = packed_tokens(tree, *element)?;
            let n = (left - right).abs() as usize + 1;
            let mut toks = Vec::new();
            for p in 0..n {
                toks.extend(
                    st_.iter()
                        .map(|&(b, o)| (b, (n - 1 - p) * w + o)),
                );
            }
            Some((w * n, toks))
        }
        TyNode::Leaf { left, right, .. } => {
            let w = (left - right).abs() as usize + 1;
            Some((w, vec![(w, 0)]))
        }
        TyNode::Other => None,
    }
}

/// Brace-group spans for a PACKED multi-axis vector (None = flat display).
fn packed_groups(tree: &TypeTree, tid: u32) -> Option<Vec<(usize, usize)>> {
    let TyNode::Array {
        left,
        right,
        dir,
        element,
    } = tree.types.get(&tid)?
    else {
        return None;
    };
    if *dir != 255 {
        return None;
    }
    let TyNode::Array {
        left: _el,
        right: _er,
        dir: ed,
        ..
    } = tree.types.get(element)?
    else {
        return None;
    };
    if *ed != 255 {
        return None; // one axis: flat
    }
    let (_w, st_) = packed_tokens(tree, *element)?;
    let per = st_.len();
    let n = (left - right).abs() as usize + 1;
    Some((0..n).map(|g| (g * per, (g + 1) * per)).collect())
}

/// `(net_widths, tokens)` of ONE element of a declared type: every
/// unpacked-array level splits the element into separate nets; a record is
/// ONE packed net. None = unknown tree (fall back to the word model).
fn type_layout(
    tree: &TypeTree,
    tid: u32,
) -> Option<(Vec<usize>, Vec<(usize, usize, usize)>)> {
    match tree.types.get(&tid)? {
        TyNode::Record(fields) => {
            let mut subs = Vec::new();
            for (_n, ft) in fields {
                let s = type_layout(tree, *ft)?;
                if s.0.len() != 1 {
                    return None; // array field in a record: n/a
                }
                subs.push(s);
            }
            let total: usize = subs.iter().map(|s| s.0[0]).sum();
            let mut toks = Vec::new();
            let mut off = total;
            for (nets, st_) in subs {
                off -= nets[0];
                toks.extend(st_.into_iter().map(|(b, _n, so)| (b, 0, off + so)));
            }
            Some((vec![total], toks))
        }
        TyNode::Array {
            left,
            right,
            dir,
            element,
        } => {
            if *dir == 255 {
                return None; // PACKED level: handled by packed_tokens
            }
            let (sn, st_) = type_layout(tree, *element)?;
            let n = (left - right).abs() as usize + 1;
            let nets = sn.repeat(n);
            let mut toks = Vec::new();
            for i in 0..n {
                let base = sn.len() * i;
                toks.extend(st_.iter().map(|&(b, net, off)| (b, base + net, off)));
            }
            Some((nets, toks))
        }
        TyNode::Leaf { left, right, .. } => {
            let bits = (left - right).abs() as usize + 1;
            Some((vec![bits], vec![(bits, 0, 0)]))
        }
        TyNode::Other => None,
    }
}
/// Child-row expansion of kind-11 parents (`child_children`): explicit
/// `path[i]` probe rows win, fallback child[i] = (top - length + 1) + i.
pub fn child_children(rows: &[Row]) -> (Vec<Row>, Vec<usize>) {
    let mut parents: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_i, r)| r.sub > 0 && r.kind == 11)
        .map(|(i, _r)| i)
        .collect();
    parents.sort_by_key(|&i| rows[i].arch);
    let by_path: HashMap<&str, &Row> = rows.iter().map(|r| (r.path.as_str(), r)).collect();
    let mut kids = Vec::new();
    for &pi in &parents {
        let r = &rows[pi];
        let base = r.arch as i64 - r.len;
        for i in 0..r.len {
            let cpath = format!("{}[{}]", r.path, i);
            let arch = by_path
                .get(cpath.as_str())
                .filter(|cr| cr.arch > 0)
                .map(|cr| cr.arch)
                .unwrap_or((base + i + 1) as u32);
            kids.push(Row {
                path: cpath,
                sym: r.sym,
                arch,
                sub: r.sub,
                kind: 11,
                lft: 0,
                rgh: 0,
                len: 1,
                sgn: 0,
                labels: None,
            });
        }
    }
    (kids, parents)
}
// ---------------------------------------------------------------------------
// Layout model records: word / unpacked-array / packed / byte-lane parents.
// ---------------------------------------------------------------------------

/// CONTEXT-layout unpacked array parent: one LEAF per slot archive.
#[derive(Clone)]
#[allow(dead_code)] // `slots`: kept for layout audit
pub(crate) struct MemParent {
    pub(crate) row: usize,
    pub(crate) n: usize,
    pub(crate) slots: usize,
    pub(crate) elems: Vec<(i64, Vec<(usize, Vec<u32>)>, Vec<(usize, usize, usize)>)>,
}

/// PACKED vector parent: one value spanning `slots` slot archives.
#[derive(Clone)]
#[allow(dead_code)] // `bits`: kept for layout audit
pub(crate) struct PackedParent {
    pub(crate) row: usize,
    pub(crate) bits: usize,
    pub(crate) slots: usize,
    pub(crate) tokens: Vec<(usize, usize)>,
    pub(crate) groups: Option<Vec<(usize, usize)>>,
}

/// VHDL byte-lane array parent (full-byte family): STRIDE = 2*lanes.
#[derive(Clone, Copy)]
pub(crate) struct BlParent {
    pub(crate) row: usize,
    pub(crate) n: usize,
    pub(crate) w: usize,
    pub(crate) lanes: usize,
    pub(crate) stride: usize,
    pub(crate) lft: i64,
    pub(crate) rgh: i64,
}
pub(crate) fn wpos(r: &Row, i: i64) -> i64 {
    if r.lft <= r.rgh {
        i - r.lft
    } else {
        r.lft - i
    }
}
fn collide(bp: &HashMap<u32, HashSet<String>>, path: &str, from: u32, to: u32) -> bool {
    (from..to).any(|a| bp.get(&a).is_some_and(|s| !s.contains(path)))
}
pub(crate) fn build_bl(
    rows: &[Row],
    legacy_bytes: bool,
    writer100: bool,
    version: u16,
) -> (HashMap<String, BlParent>, HashMap<u32, (String, usize, usize)>) {
    let mut bl_parents: HashMap<String, BlParent> = HashMap::new();
    let mut bl_arch: HashMap<u32, (String, usize, usize)> = HashMap::new();
    if !(legacy_bytes && !writer100 && version >= 0x6e) {
        return (bl_parents, bl_arch);
    }
    let mut bp_paths: HashMap<u32, HashSet<String>> = HashMap::new();
    for r in rows {
        bp_paths.entry(r.arch).or_default().insert(r.path.clone());
    }
    let mut by_path: HashMap<&str, usize> = HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        by_path.entry(r.path.as_str()).or_insert(i); // first wins (next())
    }
    for ri in 0..rows.len() {
        let r = &rows[ri];
        if r.kind != 1 || r.sub <= 1 {
            continue;
        }
        let (base, n, lft) = (r.arch, r.sub as usize, r.lft);
        let cpath = format!("{}[{}]", r.path, lft);
        let Some(&qi) = by_path.get(cpath.as_str()) else {
            continue;
        };
        let q = &rows[qi];
        if q.kind != 10 || q.arch != base || !matches!(q.len, 8 | 16 | 32) {
            continue;
        }
        let lanes = (q.len / 8) as usize;
        let stride = 2 * lanes;
        if collide(&bp_paths, &r.path, base + 1, base.saturating_add((stride * n) as u32)) {
            continue;
        }
        bl_parents.insert(
            r.path.clone(),
            BlParent {
                row: ri,
                n,
                w: q.len as usize,
                lanes,
                stride,
                lft,
                rgh: r.rgh,
            },
        );
        for pos in 0..n {
            for k in 0..stride {
                bl_arch.insert(
                    base + (stride * pos + k) as u32,
                    (r.path.clone(), pos, k),
                );
            }
        }
    }
    (bl_parents, bl_arch)
}

/// CONTEXT type-tree layout models: unpacked-array parents (mem_*) and
/// fully-PACKED vectors (packed_*).  Accepted only on collision-free spans.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_layout(
    rows: &[Row],
    types: &TypeTree,
    mem_parents: &mut HashMap<String, MemParent>,
    mem_arch: &mut HashMap<u32, (String, usize, usize, usize)>,
    packed_parents: &mut HashMap<String, PackedParent>,
    packed_arch: &mut HashMap<u32, String>,
) {
    let mut base_paths: HashMap<u32, HashSet<String>> = HashMap::new();
    for r in rows {
        base_paths.entry(r.arch).or_default().insert(r.path.clone());
    }
    for ri in 0..rows.len() {
        let r = &rows[ri];
        if r.kind != 1 {
            continue;
        }
        let n = if r.sub > 0 { r.sub as usize } else { r.len as usize };
        if n <= 1 {
            continue;
        }
        let short = r.path.rsplit('/').next().unwrap_or(&r.path);
        let Some(&tid) = types.byname.get(short) else {
            continue;
        };
        let (dir, element) = match types.types.get(&tid) {
            Some(TyNode::Array { dir, element, .. }) => (*dir, *element),
            _ => continue,
        };
        // fully-PACKED parent: one value spanning ceil(bits/32) slots
        if dir == 255 && r.sub == 0 {
            if let Some((bits, toks)) = packed_tokens(types, tid) {
                let slots = (bits + 31) / 32;
                if bits > 1
                    && !collide(&base_paths, &r.path, r.arch + 1, r.arch + slots as u32)
                {
                    let groups = packed_groups(types, tid);
                    packed_parents.insert(
                        r.path.clone(),
                        PackedParent {
                            row: ri,
                            bits,
                            slots,
                            tokens: toks,
                            groups,
                        },
                    );
                    for k in 0..slots {
                        packed_arch.insert(r.arch + k as u32, r.path.clone());
                    }
                }
            }
            continue;
        }
        let Some((nets, toks)) = type_layout(types, element) else {
            continue;
        };
        let slots: usize = nets.iter().map(|b| (b + 31) / 32).sum();
        if slots == 1
            && nets.len() == 1
            && nets[0] == 32
            && !matches!(types.types.get(&element), Some(TyNode::Record(_)))
        {
            // 32-bit single-slot element = legacy Verilog memory word-slot
            // class: stays on the word model.
            continue;
        }
        let total = slots * n;
        if collide(
            &base_paths,
            &r.path,
            r.arch + 1,
            r.arch.saturating_add(total as u32),
        ) {
            // colliding span = PACKED vector sharing one archive
            if let Some((bits, toks)) = packed_tokens(types, tid) {
                if bits > 1 && bits <= 32 && r.sub == 0 {
                    packed_parents.insert(
                        r.path.clone(),
                        PackedParent {
                            row: ri,
                            bits,
                            slots: 1,
                            tokens: toks,
                            groups: None,
                        },
                    );
                    packed_arch.insert(r.arch, r.path.clone());
                }
            }
            continue;
        }
        let mut elems: Vec<(i64, Vec<(usize, Vec<u32>)>, Vec<(usize, usize, usize)>)> =
            Vec::new();
        for pos in 0..n {
            let eidx = if r.lft <= r.rgh {
                r.lft + pos as i64
            } else {
                r.lft - pos as i64
            };
            let mut netl: Vec<(usize, Vec<u32>)> = Vec::new();
            let mut off = 0usize;
            for (ni, &bits) in nets.iter().enumerate() {
                let nw = (bits + 31) / 32;
                let archs: Vec<u32> = (0..nw)
                    .map(|k| (r.arch as usize + pos * slots + off + k) as u32)
                    .collect();
                off += nw;
                for (w, &a2) in archs.iter().enumerate() {
                    mem_arch.insert(a2, (r.path.clone(), pos, ni, w));
                }
                netl.push((bits, archs));
            }
            elems.push((eidx, netl, toks.clone()));
        }
        mem_parents.insert(
            r.path.clone(),
            MemParent {
                row: ri,
                n,
                slots,
                elems,
            },
        );
    }
}
