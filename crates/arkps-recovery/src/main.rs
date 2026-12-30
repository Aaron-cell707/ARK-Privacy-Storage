//! `arkps-recovery` — standalone offline recovery entry point.
//!
//! Deliberately minimal and independent of the main CLI's argument surface:
//!   arkps-recovery <archive> [--scan-mib N] [--truncate --yes]
//!
//! It uses the same audited core, reports the newest authenticated commit,
//! optionally truncates uncommitted trailing bytes, and verifies every live
//! block. Exit codes match `arkps`.

use std::io::Read;
use std::path::PathBuf;

use arkps_core::{recover, CoreError, Result};
use zeroize::Zeroizing;

fn password(args: &[String]) -> Result<Zeroizing<Vec<u8>>> {
    if let Ok(v) = std::env::var("ARKPS_PASS") {
        return Ok(Zeroizing::new(v.into_bytes()));
    }
    if let Some(i) = args.iter().position(|a| a == "--password-file") {
        let p = args
            .get(i + 1)
            .ok_or_else(|| CoreError::usage("missing value for --password-file"))?;
        let mut b = std::fs::read(p).map_err(|e| CoreError::io(format!("read password file: {e}")))?;
        while matches!(b.last(), Some(b'\n') | Some(b'\r')) {
            b.pop();
        }
        return Ok(Zeroizing::new(b));
    }
    if args.iter().any(|a| a == "--password-stdin") {
        let mut b = Vec::new();
        std::io::stdin()
            .read_to_end(&mut b)
            .map_err(|e| CoreError::io(format!("read stdin: {e}")))?;
        while matches!(b.last(), Some(b'\n') | Some(b'\r')) {
            b.pop();
        }
        return Ok(Zeroizing::new(b));
    }
    Err(CoreError::usage(
        "no password channel: ARKPS_PASS, --password-file or --password-stdin",
    ))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match run(&args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ERROR[{}] {}", e.kind.as_str(), e.message);
            e.kind.exit_code()
        }
    };
    std::process::exit(code);
}

fn run(args: &[String]) -> Result<()> {
    if args.is_empty() || args[0] == "--help" {
        println!(
            "arkps-recovery <archive> [--scan-mib N] [--truncate --yes]\n\
             password: ARKPS_PASS / --password-file PATH / --password-stdin"
        );
        return Ok(());
    }
    let archive = PathBuf::from(&args[0]);
    let scan = args
        .iter()
        .position(|a| a == "--scan-mib")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(64);
    let truncate = args.iter().any(|a| a == "--truncate");
    if truncate && !args.iter().any(|a| a == "--yes") {
        return Err(CoreError::usage("--truncate requires --yes"));
    }
    let pw = password(args)?;
    let r = recover(&archive, &pw, scan, truncate)?;
    if let Some(rec) = &r.recovery {
        eprintln!("RECOVERY: {}", rec.note);
    }
    println!(
        "recover ok: commit={} recovered={} tail_bytes={} truncated_bytes={} entries={} verified_blocks={} archive_bytes={}",
        r.commit_id,
        r.recovery.is_some(),
        r.recovery.as_ref().map(|x| x.uncommitted_tail_bytes).unwrap_or(0),
        r.truncated_bytes,
        r.entries,
        r.verified_blocks,
        r.archive_bytes
    );
    Ok(())
}
