//! `wlf-signals <file.wlf>` — print the signal list (paths, tokens,
//! channels, archives). Companion of `wlf-info`.

use std::process::exit;

use wlf::WlfFile;

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: wlf-signals <file.wlf>");
        exit(2);
    };
    let f = match WlfFile::open(&path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{path}: {e}");
            exit(1);
        }
    };
    match f.signals() {
        Ok(decls) => {
            for d in &decls {
                let archs: Vec<String> = d.archs.iter().map(|a| a.arch().to_string()).collect();
                println!(
                    "{} {} {:?} type={} chan={} mode={:?} archs=[{}]",
                    d.path,
                    format!("tok={:#04x}", d.token),
                    d.name,
                    d.decl_type,
                    d.chan,
                    d.mode,
                    archs.join(",")
                );
            }
            eprintln!("count {}", decls.len());
        }
        Err(e) => {
            eprintln!("signals: {e}");
            exit(1);
        }
    }
}
