//! `wlf-events <file.wlf> [--canon N]` — print the DATA stream walk
//! summary (chain payload, per-segment stats, end state, audit notes).
//! Companion of `wlf-info`/`wlf-signals`.
//!
//! `--canon N` additionally prints the canonical row of the first N
//! events (the `Event::canon` contract, the fixture's event-row format).

use std::process::exit;

use wlf::WlfFile;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(path) = args.get(1).cloned() else {
        eprintln!("usage: wlf-events <file.wlf> [--canon N]");
        exit(2);
    };
    let canon_n = match args.get(2).map(String::as_str) {
        None => 0,
        Some("--canon") => args
            .get(3)
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0),
        Some(other) => {
            eprintln!("unknown flag {other}");
            exit(2);
        }
    };
    let f = match WlfFile::open(&path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{path}: {e}");
            exit(1);
        }
    };
    let ds = match f.data_stream() {
        Ok(ds) => ds,
        Err(e) => {
            eprintln!("data_stream: {e}");
            exit(1);
        }
    };
    let (stats, state, notes) = match f.event_stats() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("event_stats: {e}");
            exit(1);
        }
    };
    println!("stream  start={:#x} {} payload={}B segments={} notes={}",
        ds.start,
        ds.mode,
        ds.payload.len(),
        ds.segments.len(),
        ds.notes.len(),
    );
    println!("events  {} vals={} skip={} msgs={} fan={} clrflag={} unknown={} eop={} exit={} trace={} truncated={}",
        stats.n_events,
        stats.n_vals,
        stats.n_skip,
        stats.n_msgs,
        stats.n_fan,
        stats.n_clrflag,
        stats.n_unknown,
        stats.n_eop,
        stats.n_exit,
        stats.n_trace,
        stats.n_truncated,
    );
    println!("end     time={} delta={} chain={}", state.time, state.delta, state.running);
    for n in &notes {
        println!("note    {n}");
    }
    if canon_n > 0 {
        let evs = f.events().unwrap_or_else(|e| {
            eprintln!("events: {e}");
            exit(1);
        });
        for (i, ev) in evs.iter().enumerate().take(canon_n) {
            println!("{}", ev.canon(i));
        }
    }
}
