# wlf — Rust reader for QuestaSim/ModelSim `.wlf` waveform files

Experimental reader for the QuestaSim / ModelSim waveform container with zero dependencies.

This project is AI generated.

## API

```rust
let f = wlf::WlfFile::open("file.wlf")?;
let m = f.metadata();                           // versions, time range, resolution...
let sigs = f.signals()?;                        // declared signals + paths
let ds = f.data_stream()?;                      // payload + notes + segments (ds.mode: plain|compressed|legacy)
let evs = f.events()?;                          // full event Vec (small files)
let (stats, state, notes) = f.event_stats()?;   // parse & drop (100 MB+ streams)
```


## Examples

Generic CLIs, usable on many `.wlf` files:

```sh
cargo run --example wlf-info    -- path/to/wave.wlf   # metadata, official `info`-style
cargo run --example wlf-signals -- path/to/wave.wlf   # signal list (paths, channels)
cargo run --example wlf-events  -- path/to/wave.wlf   # DATA stream walk summary
```
