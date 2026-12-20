//! `wlf-info` — print a wlf file's metadata (official `info`-style).
//!
//! Usage: `cargo run --example wlf-info -- path/to/vsim.wlf`

use std::process::ExitCode;

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: wlf-info <file.wlf>");
        return ExitCode::from(2);
    };
    match run(&path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{path}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(path: &str) -> wlf::Result<()> {
    let f = wlf::WlfFile::open(path)?;
    let m = f.metadata();
    let h = f.header();
    println!("# WLF file:    {path}");
    if let Some(ct) = &m.creation_time_utc {
        println!("# Created:     {ct}");
    }
    println!("# Written by:  {}", m.mti_version.as_deref().unwrap_or("?"));
    println!("# Platform:    {}", m.platform.unwrap_or("?"));
    println!("# Compressed:  {}", if m.compressed { "yes" } else { "no" });
    println!("# Signals:     {}", m.num_signals);
    println!("# Resolution:  {}", m.resolution);
    println!("# Start Time:  {}+{}", m.start_time.0, m.start_time.1);
    println!("# End Time:    {}+{}", m.end_time.0, m.end_time.1);
    println!("# WLF Format:  {}", m.format_version);
    println!("# Writer:      {}", m.writer_version.unwrap_or(0));
    println!("# Magic:       {} (0x{:04x})", m.magic_name, h.magic);
    if let Some(p) = &h.compress_params {
        println!("# CompParams:  {p:?}");
    }
    Ok(())
}
