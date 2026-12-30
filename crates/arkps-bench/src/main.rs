//! P1 in-process benchmark harness.
//!
//! Every subcommand prints one JSON object per line on stdout so the PowerShell
//! wrapper can assemble `reports/P1/P1-BENCHMARK.csv` without parsing prose.
//! The harness never re-derives the key per append: it keeps one writer session,
//! which is the production shape for bulk adds.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use arkps_core::{
    compact, create_archive, extract_one_to_vec, AddOptions, Archive, CompactOptions, CreateOptions,
};

const PASS: &[u8] = b"p1-bench-password";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: arkps-bench <append|open|add10mib|extract|compact> ...");
        std::process::exit(1);
    }
    let r = match args[0].as_str() {
        "append" => cmd_append(&args[1..]),
        "open" => cmd_open(&args[1..]),
        "add10mib" => cmd_add10mib(&args[1..]),
        "extract" => cmd_extract(&args[1..]),
        "compact" => cmd_compact(&args[1..]),
        other => Err(format!("unknown bench command: {other}")),
    };
    if let Err(e) = r {
        eprintln!("bench error: {e}");
        std::process::exit(2);
    }
}

fn cmd_append(a: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(a.first().ok_or("append <dir> <count>")?);
    let count: usize = a.get(1).ok_or("append <dir> <count>")?.parse().map_err(|e| format!("{e}"))?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let archive_path = dir.join("bench.arkps");
    let _ = fs::remove_file(&archive_path);

    // Seed file so the archive exists before the measured loop.
    let seed = dir.join("seed.bin");
    fs::write(&seed, b"seed").map_err(|e| e.to_string())?;
    let opts = CreateOptions::default();
    let mut archive = create_archive(&archive_path, PASS, &opts, &[seed.clone()])
        .map_err(|e| format!("{e:?}"))?;

    let mut samples: Vec<String> = Vec::new();
    let started = Instant::now();
    let mut index_bytes_total = 0u64;
    for i in 1..=count {
        let p = dir.join(format!("f{i:06}.bin"));
        fs::write(&p, format!("payload-{i:06}-{}", "x".repeat(48))).map_err(|e| e.to_string())?;
        let rep = archive
            .add_paths(&[p.clone()], &AddOptions::new(3), None, None)
            .map_err(|e| format!("{e:?}"))?;
        index_bytes_total += rep.index_bytes;
        let _ = fs::remove_file(&p);
        if i == 100 || i == 1_000 || i == count {
            // Sample a cold open: drop the writer, time a reader open, reopen.
            drop(archive);
            let (open_ms, idx_read, walked, cp) = open_sample(&archive_path)?;
            samples.push(format!(
                "{{\"at\":{i},\"open_ms\":{open_ms:.3},\"index_bytes_read\":{idx_read},\"commits_walked\":{walked},\"checkpoint_used\":{cp}}}"
            ));
            archive = Archive::open_for_write(&archive_path, PASS).map_err(|e| format!("{e:?}"))?;
        }
    }
    let total_ms = started.elapsed().as_secs_f64() * 1000.0;
    let bytes = fs::metadata(&archive_path).map_err(|e| e.to_string())?.len();
    println!(
        "{{\"op\":\"append\",\"count\":{count},\"total_ms\":{total_ms:.1},\"per_add_ms\":{:.3},\"archive_bytes\":{bytes},\"index_bytes_total\":{index_bytes_total},\"samples\":[{}]}}",
        total_ms / count as f64,
        samples.join(",")
    );
    Ok(())
}

fn open_sample(path: &Path) -> Result<(f64, u64, usize, bool), String> {
    let t = Instant::now();
    let mut a = Archive::open(path, PASS).map_err(|e| format!("{e:?}"))?;
    let _ = a.inspect().map_err(|e| format!("{e:?}"))?;
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    Ok((
        ms,
        a.stats.index_bytes_read,
        a.stats.commits_walked,
        a.stats.checkpoint_used,
    ))
}

fn cmd_open(a: &[String]) -> Result<(), String> {
    let path = PathBuf::from(a.first().ok_or("open <archive> [reps]")?);
    let reps: usize = a.get(1).map(|s| s.parse().unwrap_or(5)).unwrap_or(5);
    let mut times = Vec::new();
    let mut idx = 0u64;
    let mut walked = 0usize;
    let mut cp = false;
    let mut entries = 0usize;
    for _ in 0..reps {
        let (ms, i, w, c) = open_sample(&path)?;
        times.push(ms);
        idx = i;
        walked = w;
        cp = c;
        let mut ar = Archive::open(&path, PASS).map_err(|e| format!("{e:?}"))?;
        entries = ar.inspect().map_err(|e| format!("{e:?}"))?.entries;
    }
    times.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let med = if times.is_empty() { 0.0 } else { times[times.len() / 2] };
    let bytes = fs::metadata(&path).map_err(|e| e.to_string())?.len();
    println!(
        "{{\"op\":\"open\",\"reps\":{reps},\"min_ms\":{:.3},\"median_ms\":{med:.3},\"max_ms\":{:.3},\"index_bytes_read\":{idx},\"commits_walked\":{walked},\"checkpoint_used\":{cp},\"entries\":{entries},\"archive_bytes\":{bytes}}}",
        times.first().copied().unwrap_or(0.0),
        times.last().copied().unwrap_or(0.0)
    );
    Ok(())
}

fn cmd_add10mib(a: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(a.first().ok_or("add10mib <dir>")?);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let archive_path = dir.join("ten.arkps");
    let _ = fs::remove_file(&archive_path);
    // Deterministic pseudo-random 10 MiB payload.
    let mut payload = vec![0u8; 10 * 1024 * 1024];
    let mut s: u64 = 0x9E3779B97F4A7C15;
    for b in payload.iter_mut() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *b = (s >> 24) as u8;
    }
    let f1 = dir.join("ten-a.bin");
    fs::write(&f1, &payload).map_err(|e| e.to_string())?;
    let mut archive =
        create_archive(&archive_path, PASS, &CreateOptions::default(), &[f1]).map_err(|e| format!("{e:?}"))?;
    let base_bytes = fs::metadata(&archive_path).map_err(|e| e.to_string())?.len();
    let f2 = dir.join("ten-b.bin");
    fs::write(&f2, &payload).map_err(|e| e.to_string())?;
    let t = Instant::now();
    let rep = archive
        .add_paths(&[f2], &AddOptions::new(3), None, None)
        .map_err(|e| format!("{e:?}"))?;
    let add_ms = t.elapsed().as_secs_f64() * 1000.0;
    let growth = rep.archive_bytes.saturating_sub(base_bytes);
    println!(
        "{{\"op\":\"add10mib\",\"base_bytes\":{base_bytes},\"after_bytes\":{},\"growth_bytes\":{growth},\"data_bytes\":{},\"index_bytes\":{},\"add_ms\":{add_ms:.1}}}",
        rep.archive_bytes, rep.data_bytes, rep.index_bytes
    );
    Ok(())
}

fn cmd_extract(a: &[String]) -> Result<(), String> {
    let path = PathBuf::from(a.first().ok_or("extract <archive> <inner> [reps]")?);
    let inner = a.get(1).ok_or("extract <archive> <inner> [reps]")?.clone();
    let reps: usize = a.get(2).map(|s| s.parse().unwrap_or(5)).unwrap_or(5);
    let mut times = Vec::new();
    let mut len = 0usize;
    for _ in 0..reps {
        let mut ar = Archive::open(&path, PASS).map_err(|e| format!("{e:?}"))?;
        let t = Instant::now();
        let data = extract_one_to_vec(&mut ar, &inner).map_err(|e| format!("{e:?}"))?;
        times.push(t.elapsed().as_secs_f64() * 1000.0);
        len = data.len();
    }
    times.sort_by(|x, y| x.partial_cmp(y).unwrap());
    println!(
        "{{\"op\":\"extract\",\"reps\":{reps},\"bytes\":{len},\"min_ms\":{:.3},\"median_ms\":{:.3},\"max_ms\":{:.3}}}",
        times.first().copied().unwrap_or(0.0),
        times[times.len() / 2],
        times.last().copied().unwrap_or(0.0)
    );
    Ok(())
}

fn cmd_compact(a: &[String]) -> Result<(), String> {
    let path = PathBuf::from(a.first().ok_or("compact <archive>")?);
    let before = fs::metadata(&path).map_err(|e| e.to_string())?.len();
    let t = Instant::now();
    let rep = compact(
        &path,
        PASS,
        &CompactOptions {
            compression_level: 3,
            dry_run: false,
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{{\"op\":\"compact\",\"before_bytes\":{before},\"after_bytes\":{},\"entries\":{},\"blocks\":{},\"reencrypted_bytes\":{},\"ms\":{ms:.1}}}",
        rep.new_bytes, rep.entries, rep.blocks, rep.bytes_reencrypted
    );
    Ok(())
}
