//! `arkps` — official command-line entry point.
//!
//! Password channels: `ARKPS_PASS` (environment), `--password-file PATH`, or
//! `--password-stdin`. A password is never accepted as an argv value and is
//! never printed, logged or included in JSON output.

use std::io::Read;
use std::path::PathBuf;

use arkps_core::{
    recover, AddOptions, Archive, CompactOptions, CoreError, CreateOptions,
    ErrorKind, ExtractOptions, Result,
};
use zeroize::Zeroizing;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const VALUE_OPTS: &[&str] = &[
    "-o",
    "--output",
    "--include",
    "--path",
    "--block-size",
    "--shuffle-window",
    "--checkpoint-interval",
    "--compression-level",
    "--password-file",
    "--new-password-file",
    "--scan-mib",
    "--conflict",
    "--sort",
    "--prefix",
    "--limit",
    "--commit",
    "--policy",
    "--kdf-m-cost-kib",
    "--kdf-t-cost",
    "--kdf-p-cost",
];

#[derive(Default)]
struct Parsed {
    pos: Vec<String>,
    flags: Vec<String>,
    opts: Vec<(String, String)>,
}

impl Parsed {
    fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
    fn opt(&self, name: &str) -> Option<&str> {
        self.opts
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    fn all(&self, name: &str) -> Vec<&str> {
        self.opts
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    fn num<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>> {
        match self.opt(name) {
            None => Ok(None),
            Some(v) => v
                .parse()
                .map(Some)
                .map_err(|_| CoreError::usage(format!("invalid value for {name}: {v}"))),
        }
    }
}

fn parse_args(args: &[String]) -> Result<Parsed> {
    let mut p = Parsed::default();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(rest) = a.strip_prefix("--") {
            if rest == "password" {
                return Err(CoreError::usage(
                    "refusing --password: use ARKPS_PASS, --password-file or --password-stdin",
                ));
            }
            if let Some((k, v)) = rest.split_once('=') {
                p.opts.push((format!("--{k}"), v.to_string()));
            } else if VALUE_OPTS.contains(&format!("--{rest}").as_str()) {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| CoreError::usage(format!("missing value for --{rest}")))?;
                p.opts.push((format!("--{rest}"), v.clone()));
                i += 1;
            } else {
                p.flags.push(format!("--{rest}"));
            }
        } else if a == "-o" {
            let v = args
                .get(i + 1)
                .ok_or_else(|| CoreError::usage("missing value for -o"))?;
            p.opts.push(("-o".into(), v.clone()));
            i += 1;
        } else if a.starts_with('-') {
            return Err(CoreError::usage(format!("unknown option {a}")));
        } else {
            p.pos.push(a.clone());
        }
        i += 1;
    }
    Ok(p)
}

fn password(p: &Parsed) -> Result<Zeroizing<Vec<u8>>> {
    if let Ok(v) = std::env::var("ARKPS_PASS") {
        return Ok(Zeroizing::new(v.into_bytes()));
    }
    if let Some(path) = p.opt("--password-file") {
        let bytes = std::fs::read(path)
            .map_err(|e| CoreError::io(format!("read password file: {e}")))?;
        return Ok(Zeroizing::new(strip_eol(bytes)));
    }
    if p.has("--password-stdin") {
        return read_stdin_password();
    }
    if p.has("--password-prompt") {
        let s = rpassword::prompt_password("Archive password: ")
            .map_err(|e| CoreError::io(format!("read password: {e}")))?;
        return Ok(Zeroizing::new(s.into_bytes()));
    }
    Err(CoreError::usage(
        "no password channel: set ARKPS_PASS, or use --password-file / --password-stdin / --password-prompt",
    ))
}

fn new_password(p: &Parsed) -> Result<Zeroizing<Vec<u8>>> {
    if let Ok(v) = std::env::var("ARKPS_NEW_PASS") {
        return Ok(Zeroizing::new(v.into_bytes()));
    }
    if let Some(path) = p.opt("--new-password-file") {
        let bytes = std::fs::read(path)
            .map_err(|e| CoreError::io(format!("read new password file: {e}")))?;
        return Ok(Zeroizing::new(strip_eol(bytes)));
    }
    if p.has("--new-password-stdin") {
        return read_stdin_password();
    }
    if p.has("--new-password-prompt") {
        let a = rpassword::prompt_password("New password: ")
            .map_err(|e| CoreError::io(format!("read new password: {e}")))?;
        let b = rpassword::prompt_password("Repeat new password: ")
            .map_err(|e| CoreError::io(format!("read new password: {e}")))?;
        if a != b {
            return Err(CoreError::usage("new passwords do not match"));
        }
        return Ok(Zeroizing::new(a.into_bytes()));
    }
    Err(CoreError::usage(
        "no new-password channel: set ARKPS_NEW_PASS, or use --new-password-file / --new-password-stdin / --new-password-prompt",
    ))
}

fn read_stdin_password() -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Vec::new();
    std::io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| CoreError::io(format!("read password from stdin: {e}")))?;
    Ok(Zeroizing::new(strip_eol(buf)))
}

fn strip_eol(mut b: Vec<u8>) -> Vec<u8> {
    while matches!(b.last(), Some(b'\n') | Some(b'\r')) {
        b.pop();
    }
    b
}

fn jstr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match run(&args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ERROR[{}] {}", e.kind.as_str(), e.message);
            if e.kind == ErrorKind::Auth && e.ambiguous_password {
                eprintln!("NOTE: authentication failed; this can be a wrong password or a modified archive");
            }
            e.kind.exit_code()
        }
    };
    std::process::exit(code);
}

fn run(args: &[String]) -> Result<()> {
    let p = parse_args(args)?;
    let cmd = p
        .pos
        .first()
        .cloned()
        .ok_or_else(|| CoreError::usage(usage_text()))?;
    let rest: Vec<String> = p.pos[1..].to_vec();
    match cmd.as_str() {
        "version" | "--version" => {
            println!(
                "arkps {VERSION} format_version={} suite={}",
                arkps_format::FORMAT_VERSION,
                arkps_format::SUITE_XCHACHA_ARGON2_ZSTD
            );
            Ok(())
        }
        "help" | "--help" => {
            println!("{}", usage_text());
            Ok(())
        }
        "create" => cmd_create(&p, &rest),
        "add" => cmd_add(&p, &rest),
        "list" | "ls" => cmd_list(&p, &rest),
        "search" => cmd_search(&p, &rest),
        "stats" => cmd_stats(&p, &rest),
        "extract" | "x" => cmd_extract(&p, &rest),
        "verify" | "check" => cmd_verify(&p, &rest),
        "inspect" | "info" => cmd_inspect(&p, &rest),
        "compact" => cmd_compact(&p, &rest),
        "delete" | "rm" => cmd_delete(&p, &rest),
        "rename" | "mv" => cmd_rename(&p, &rest),
        "move" => cmd_move(&p, &rest),
        "copy" | "cp" => cmd_copy(&p, &rest),
        "replace" => cmd_replace(&p, &rest),
        "mkdir" => cmd_mkdir(&p, &rest),
        "history" => cmd_history(&p, &rest),
        "restore" => cmd_restore(&p, &rest),
        "recover" => cmd_recover(&p, &rest),
        "change-password" => cmd_change_password(&p, &rest),
        "rotate-dek" => cmd_rotate_dek(&p, &rest),
        "migrate" => cmd_migrate(&p, &rest),
        "shuffle-report" => cmd_shuffle_report(&p, &rest),
        other => Err(CoreError::usage(format!("unknown command {other}\n{}", usage_text()))),
    }
}

fn usage_text() -> String {
    format!(
        "arkps {VERSION} (ARK-PS 2.x candidate, format 4)\n\
         usage: arkps <command> [options]\n\
         \n\
         create <archive> <path...> [--block-size N] [--shuffle-window N] [--checkpoint-interval N]\n\
         add <archive> <path...> [--conflict reject|skip|replace] [--force-checkpoint]\n\
         list <archive> [--prefix P] [--sort path|size|blocks] [--desc]\n\
         search <archive> <query> [--prefix P] [--limit N]\n\
         stats <archive>\n\
         extract <archive> -o <dir> [--include PATTERN] [--path ENTRY]...\n\
         verify <archive> [--full] [--chain]\n\
         inspect <archive>\n\
         compact <archive> [--policy current] [--yes] [--dry-run]\n\
         delete <archive> <path...> --yes\n\
         rename <archive> <from> <to>\n\
         move <archive> <from> <to>\n\
         copy <archive> <from> <to> [<from> <to>...]\n\
         replace <archive> <entry> <local-file> [<entry> <local-file>...]\n\
         mkdir <archive> <path...>\n\
         history <archive> [--limit N]\n\
         restore <archive> --commit N <path...> --yes\n\
         recover <archive> [--scan-mib N] [--truncate --yes]\n\
         change-password <archive> --new-password-prompt\n\
         rotate-dek <archive> --new-password-prompt\n\
         migrate <archive> -o <v3-output> [--replace]\n\
         version\n\
         \n\
         global: --json --progress --quiet --password-file PATH --password-stdin --password-prompt\n\
         password may also come from ARKPS_PASS; argv passwords are refused"
    )
}

fn need_path(rest: &[String], n: usize, usage: &str) -> Result<PathBuf> {
    rest.get(n)
        .map(PathBuf::from)
        .ok_or_else(|| CoreError::usage(usage))
}

fn create_options(p: &Parsed) -> Result<CreateOptions> {
    let mut o = CreateOptions::default();
    if let Some(v) = p.num("--block-size")? {
        o.block_size = v;
    }
    if let Some(v) = p.num("--shuffle-window")? {
        o.shuffle_window = v;
    }
    if let Some(v) = p.num("--checkpoint-interval")? {
        o.checkpoint_interval = v;
    }
    if let Some(v) = p.num("--compression-level")? {
        o.compression_level = v;
    }
    Ok(o)
}

fn cmd_create(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: create <archive> <path...>")?;
    if rest.len() < 2 {
        return Err(CoreError::usage("usage: create <archive> <path...>"));
    }
    let inputs: Vec<PathBuf> = rest[1..].iter().map(PathBuf::from).collect();
    let pw = password(p)?;
    let opts = create_options(p)?;
    let a = {
        let mut sink = |pr: arkps_core::Progress| {
            eprintln!(
                "PROGRESS phase={} files={}/{} bytes={}/{} current={} blocks={}/{}",
                pr.phase,
                pr.files_done,
                pr.files_total,
                pr.bytes_done,
                pr.bytes_total,
                if pr.current_file.is_empty() { "-" } else { &pr.current_file },
                pr.blocks_done,
                pr.blocks_total
            );
        };
        let progress: Option<&mut dyn FnMut(arkps_core::Progress)> =
            if p.has("--progress") { Some(&mut sink) } else { None };
        arkps_core::create_archive_with_progress(&archive, &pw, &opts, &inputs, progress)?
    };
    let file_bytes = a.file_len()?;
    let entries = a.entries.len();
    let commit = a.newest.body.commit_id;
    // The archive itself is never written into itself. Say so instead of
    // silently dropping an input.
    for e in &a.self_excluded {
        eprintln!("notice: 已排除正在写入的归档文件本身：{e}");
    }
    if p.has("--json") {
        println!(
            "{{\"archive\":{},\"commit\":{},\"entries\":{},\"archive_bytes\":{},\"block_size\":{},\"shuffle_window\":{},\"checkpoint_interval\":{},\"excluded\":{}}}",
            jstr(&archive.to_string_lossy()),
            commit,
            entries,
            file_bytes,
            a.header.block_size,
            a.header.shuffle_window,
            a.header.checkpoint_interval,
            a.self_excluded.len()
        );
    } else if !p.has("--quiet") {
        println!(
            "created {} commit={} entries={} archive_bytes={} block_size={} shuffle_window={} checkpoint_interval={}",
            archive.display(),
            commit,
            entries,
            file_bytes,
            a.header.block_size,
            a.header.shuffle_window,
            a.header.checkpoint_interval
        );
    }
    Ok(())
}

fn add_options(p: &Parsed) -> Result<AddOptions> {
    let level = p.num("--compression-level")?.unwrap_or(3);
    let conflict = match p.opt("--conflict").unwrap_or("reject") {
        "reject" => arkps_core::ConflictPolicy::Reject,
        "skip" => arkps_core::ConflictPolicy::Skip,
        "replace" => arkps_core::ConflictPolicy::Replace,
        other => {
            return Err(CoreError::usage(format!(
                "invalid --conflict {other}: expected reject|skip|replace"
            )))
        }
    };
    Ok(AddOptions {
        compression_level: level,
        force_checkpoint: p.has("--force-checkpoint"),
        progress: p.has("--progress"),
        conflict,
        cancel: None,
    })
}

fn cmd_add(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: add <archive> <path...>")?;
    if rest.len() < 2 {
        return Err(CoreError::usage("usage: add <archive> <path...>"));
    }
    let inputs: Vec<PathBuf> = rest[1..].iter().map(PathBuf::from).collect();
    let pw = password(p)?;
    let opts = add_options(p)?;
    let mut a = Archive::open_for_write(&archive, &pw)?;
    let mut sink = |pr: arkps_core::Progress| {
        eprintln!(
            "PROGRESS phase={} files={}/{} bytes={}/{}",
            pr.phase, pr.files_done, pr.files_total, pr.bytes_done, pr.bytes_total
        );
    };
    let progress: Option<&mut dyn FnMut(arkps_core::Progress)> = if opts.progress {
        Some(&mut sink)
    } else {
        None
    };
    let r = a.add_paths(&inputs, &opts, progress, None)?;
    print_add(p, "appended", &r)?;
    Ok(())
}

fn print_add(p: &Parsed, verb: &str, r: &arkps_core::AddReport) -> Result<()> {
    if !p.has("--quiet") {
        for e in &r.excluded {
            eprintln!("notice: 已排除正在写入的归档文件本身：{e}");
        }
    }
    if p.has("--json") {
        println!(
            "{{\"result\":\"{}\",\"commit\":{},\"entries\":{},\"blocks\":{},\"data_bytes\":{},\"index_bytes\":{},\"commit_bytes\":{},\"trailer_bytes\":{},\"total_bytes\":{},\"archive_bytes\":{},\"checkpoint\":{},\"recovery_truncated\":{},\"duration_ms\":{},\"excluded\":{}}}",
            verb,
            r.commit_id,
            r.entries,
            r.blocks,
            r.data_bytes,
            r.index_bytes,
            r.commit_bytes,
            r.trailer_bytes,
            r.total_bytes,
            r.archive_bytes,
            r.checkpoint,
            r.recovery_truncated,
            r.duration_ms,
            r.excluded.len()
        );
    } else if !p.has("--quiet") {
        println!(
            "{} commit={} entries={} blocks={} data_bytes={} index_bytes={} commit_bytes={} trailer_bytes={} total_bytes={} archive_bytes={} checkpoint={} recovery_truncated={} duration_ms={}",
            verb,
            r.commit_id,
            r.entries,
            r.blocks,
            r.data_bytes,
            r.index_bytes,
            r.commit_bytes,
            r.trailer_bytes,
            r.total_bytes,
            r.archive_bytes,
            r.checkpoint,
            r.recovery_truncated,
            r.duration_ms
        );
    }
    Ok(())
}

fn cmd_list(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: list <archive>")?;
    let pw = password(p)?;
    let mut a = Archive::open(&archive, &pw)?;
    if let Some(r) = &a.recovery {
        eprintln!("RECOVERY: {}", r.note);
    }
    let sort = match p.opt("--sort").unwrap_or("path") {
        "path" => arkps_core::EntrySort::Path,
        "size" => arkps_core::EntrySort::Size,
        "blocks" => arkps_core::EntrySort::Blocks,
        other => return Err(CoreError::usage(format!("invalid --sort {other}"))),
    };
    let items = a.entry_infos(p.opt("--prefix"), sort, p.has("--desc"));
    if p.has("--json") {
        let items: Vec<String> = items
            .iter()
            .map(|e| {
                format!(
                    "{{\"path\":{},\"kind\":\"{}\",\"size\":{},\"blocks\":{}}}",
                    jstr(&e.path),
                    if e.is_dir { "dir" } else { "file" },
                    e.size,
                    e.blocks
                )
            })
            .collect();
        println!(
            "{{\"commits\":{},\"entries\":{},\"live_bytes\":{},\"items\":[{}]}}",
            a.chain.len(),
            a.entries.len(),
            a.live_bytes(),
            items.join(",")
        );
    } else {
        println!("commits={} entries={}", a.chain.len(), a.entries.len());
        for e in &items {
            let kind = if e.is_dir { "d" } else { "f" };
            println!("{kind}\t{}\t{}\t{}", e.size, e.blocks, e.path);
        }
    }
    Ok(())
}

fn cmd_extract(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: extract <archive> -o <dir>")?;
    let output = p
        .opt("-o")
        .or_else(|| p.opt("--output"))
        .ok_or_else(|| CoreError::usage("extract requires -o <dir>"))?;
    let opts = ExtractOptions {
        output: PathBuf::from(output),
        include: p.opt("--include").map(|s| s.to_string()),
        paths: p.all("--path").iter().map(|s| s.to_string()).collect(),
        progress: p.has("--progress"),
        cancel: None,
    };
    let pw = password(p)?;
    let mut a = Archive::open(&archive, &pw)?;
    if let Some(r) = &a.recovery {
        eprintln!("RECOVERY: {}", r.note);
    }
    let mut sink = |pr: arkps_core::Progress| {
        eprintln!(
            "PROGRESS phase={} files={}/{} bytes={}/{}",
            pr.phase, pr.files_done, pr.files_total, pr.bytes_done, pr.bytes_total
        );
    };
    let progress: Option<&mut dyn FnMut(arkps_core::Progress)> =
        if opts.progress { Some(&mut sink) } else { None };
    let r = a.extract(&opts, progress)?;
    if p.has("--json") {
        println!(
            "{{\"files\":{},\"dirs\":{},\"bytes\":{}}}",
            r.files, r.dirs, r.bytes
        );
    } else {
        println!("extracted files={} dirs={} bytes={}", r.files, r.dirs, r.bytes);
    }
    Ok(())
}

fn cmd_verify(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: verify <archive> [--full] [--chain]")?;
    let pw = password(p)?;
    let full = p.has("--full");
    let chain = p.has("--chain");
    let mut a = Archive::open(&archive, &pw)?;
    if let Some(r) = &a.recovery {
        eprintln!("RECOVERY: {}", r.note);
    }
    let v = a.verify(full)?;
    let walked = if chain {
        Some(arkps_core::verify_full_chain_file(a.into_file(), &pw)?)
    } else {
        None
    };
    if p.has("--json") {
        println!(
            "{{\"ok\":true,\"full\":{},\"commits\":{},\"entries\":{},\"blocks_checked\":{},\"bytes_checked\":{},\"chain_walked\":{}}}",
            v.full,
            v.commits_checked,
            v.entries,
            v.blocks_checked,
            v.bytes_checked,
            walked.map(|n| n.to_string()).unwrap_or_else(|| "null".into())
        );
    } else {
        println!(
            "verify ok: commits={} entries={} blocks_checked={} bytes_checked={} full={} chain_walked={}",
            v.commits_checked,
            v.entries,
            v.blocks_checked,
            v.bytes_checked,
            v.full,
            walked.map(|n| n.to_string()).unwrap_or_else(|| "-".into())
        );
    }
    Ok(())
}

fn cmd_inspect(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: inspect <archive>")?;
    let pw = password(p)?;
    let mut a = Archive::open(&archive, &pw)?;
    let i = a.inspect()?;
    if p.has("--json") {
        println!(
            "{{\"archive_id\":{},\"format_version\":{},\"suite\":{},\"block_size\":{},\"shuffle_window\":{},\"checkpoint_interval\":{},\"kdf\":{{\"m_cost_kib\":{},\"t_cost\":{},\"p_cost\":{}}},\"file_bytes\":{},\"entries\":{},\"live_bytes\":{},\"commits_in_memory\":{},\"newest_commit\":{},\"newest_offset\":{},\"checkpoint_used\":{},\"recovery\":{}}}",
            jstr(&i.archive_id),
            i.format_version,
            i.suite,
            i.block_size,
            i.shuffle_window,
            i.checkpoint_interval,
            i.kdf_m_cost_kib,
            i.kdf_t_cost,
            i.kdf_p_cost,
            i.file_bytes,
            i.entries,
            i.live_bytes,
            i.commits_in_memory,
            i.newest_commit_id,
            i.newest_offset,
            i.checkpoint_used,
            i.recovery.is_some()
        );
    } else {
        println!("archive_id={}", i.archive_id);
        println!(
            "version={} suite={} block_size={} shuffle_window={} checkpoint_interval={}",
            i.format_version, i.suite, i.block_size, i.shuffle_window, i.checkpoint_interval
        );
        println!(
            "kdf=m{}:t{}:p{}",
            i.kdf_m_cost_kib, i.kdf_t_cost, i.kdf_p_cost
        );
        println!("file_bytes={}", i.file_bytes);
        println!("entries={} live_bytes={}", i.entries, i.live_bytes);
        println!(
            "newest_commit={} offset={} commits_in_memory={} checkpoint_used={} recovery={}",
            i.newest_commit_id,
            i.newest_offset,
            i.commits_in_memory,
            i.checkpoint_used,
            i.recovery.is_some()
        );
    }
    Ok(())
}

fn cmd_compact(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: compact <archive> [--dry-run]")?;
    let pw = password(p)?;
    let opts = CompactOptions {
        compression_level: p.num("--compression-level")?.unwrap_or(3),
        dry_run: p.has("--dry-run"),
    };
    let r = arkps_core::compact(&archive, &pw, &opts)?;
    if p.has("--json") {
        println!(
            "{{\"old_bytes\":{},\"new_bytes\":{},\"entries\":{},\"blocks\":{},\"bytes_reencrypted\":{},\"duration_ms\":{},\"replaced\":{},\"dry_run\":{}}}",
            r.old_bytes,
            r.new_bytes,
            r.entries,
            r.blocks,
            r.bytes_reencrypted,
            r.duration_ms,
            r.replaced,
            r.dry_run
        );
    } else {
        println!(
            "compacted old_bytes={} new_bytes={} entries={} blocks={} bytes_reencrypted={} duration_ms={} replaced={} dry_run={}",
            r.old_bytes,
            r.new_bytes,
            r.entries,
            r.blocks,
            r.bytes_reencrypted,
            r.duration_ms,
            r.replaced,
            r.dry_run
        );
    }
    Ok(())
}

fn cmd_delete(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: delete <archive> <path...> --yes")?;
    if rest.len() < 2 {
        return Err(CoreError::usage("usage: delete <archive> <path...> --yes"));
    }
    if !p.has("--yes") {
        return Err(CoreError::usage(
            "refusing to modify the archive without --yes",
        ));
    }
    let pw = password(p)?;
    let mut a = Archive::open_for_write(&archive, &pw)?;
    let r = a.delete_paths(&rest[1..])?;
    print_add(p, "deleted", &r)
}

fn cmd_rename(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: rename <archive> <from> <to>")?;
    if rest.len() < 3 {
        return Err(CoreError::usage("usage: rename <archive> <from> <to>"));
    }
    let pw = password(p)?;
    let mut a = Archive::open_for_write(&archive, &pw)?;
    let r = a.rename_path(&rest[1], &rest[2])?;
    print_add(p, "renamed", &r)
}

fn cmd_move(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: move <archive> <from> <to>")?;
    if rest.len() < 3 {
        return Err(CoreError::usage("usage: move <archive> <from> <to>"));
    }
    let pw = password(p)?;
    let mut a = Archive::open_for_write(&archive, &pw)?;
    let mut to = rest[2].clone();
    if let Some(e) = a.entries.get(&to) {
        if e.kind == arkps_format::KIND_DIR {
            let base = rest[1].rsplit('/').next().unwrap_or(&rest[1]);
            to = format!("{}/{}", to.trim_end_matches('/'), base);
        }
    }
    let r = a.rename_path(&rest[1], &to)?;
    print_add(p, "moved", &r)
}

fn cmd_copy(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: copy <archive> <from> <to> [<from> <to>...]")?;
    if rest.len() < 3 || rest.len() % 2 == 0 {
        return Err(CoreError::usage(
            "usage: copy <archive> <from> <to> [<from> <to>...]",
        ));
    }
    let pairs: Vec<(String, String)> = rest[1..]
        .chunks(2)
        .map(|c| (c[0].clone(), c[1].clone()))
        .collect();
    let pw = password(p)?;
    let mut a = Archive::open_for_write(&archive, &pw)?;
    let r = a.copy_paths(&pairs)?;
    print_add(p, "copied", &r)
}

fn cmd_replace(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: replace <archive> <entry> <local-file>...")?;
    if rest.len() < 3 || rest.len() % 2 == 0 {
        return Err(CoreError::usage(
            "usage: replace <archive> <entry> <local-file> [<entry> <local-file>...]",
        ));
    }
    for i in (2..rest.len()).step_by(2) {
        if !PathBuf::from(&rest[i]).is_file() {
            return Err(CoreError::usage(format!(
                "replacement source is not a file: {}",
                rest[i]
            )));
        }
    }
    let pairs: Vec<(String, PathBuf)> = rest[1..]
        .chunks(2)
        .map(|c| (c[0].clone(), PathBuf::from(&c[1])))
        .collect();
    let pw = password(p)?;
    let mut a = Archive::open_for_write(&archive, &pw)?;
    let opts = add_options(p)?;
    let r = a.replace_paths(&pairs, &opts, None)?;
    print_add(p, "replaced", &r)
}

fn cmd_mkdir(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: mkdir <archive> <path...>")?;
    if rest.len() < 2 {
        return Err(CoreError::usage("usage: mkdir <archive> <path...>"));
    }
    let pw = password(p)?;
    let mut a = Archive::open_for_write(&archive, &pw)?;
    let mut last = None;
    for path in &rest[1..] {
        last = Some(a.mkdir_path(path)?);
    }
    let r = last.unwrap_or_default();
    print_add(p, "mkdir", &r)
}

fn cmd_search(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: search <archive> <query>")?;
    if rest.len() < 2 {
        return Err(CoreError::usage("usage: search <archive> <query>"));
    }
    let query = rest[1..].join(" ");
    let pw = password(p)?;
    let mut a = Archive::open(&archive, &pw)?;
    let limit: usize = p.num("--limit")?.unwrap_or(0);
    let mut items = a.search_entries(&query, limit);
    if let Some(prefix) = p.opt("--prefix") {
        items.retain(|e| e.path == prefix || e.path.starts_with(&format!("{prefix}/")));
    }
    if p.has("--json") {
        let arr: Vec<String> = items
            .iter()
            .map(|e| {
                format!(
                    "{{\"path\":{},\"kind\":\"{}\",\"size\":{},\"blocks\":{}}}",
                    jstr(&e.path),
                    if e.is_dir { "dir" } else { "file" },
                    e.size,
                    e.blocks
                )
            })
            .collect();
        println!("{{\"query\":{},\"count\":{},\"items\":[{}]}}", jstr(&query), items.len(), arr.join(","));
    } else {
        println!("matches={}", items.len());
        for e in &items {
            println!("{}\t{}\t{}", if e.is_dir { "d" } else { "f" }, e.size, e.path);
        }
    }
    Ok(())
}

fn cmd_stats(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: stats <archive>")?;
    let pw = password(p)?;
    let a = Archive::open(&archive, &pw)?;
    let s = a.statistics();
    if p.has("--json") {
        println!(
            "{{\"entries\":{},\"files\":{},\"directories\":{},\"live_bytes\":{},\"archive_bytes\":{},\"data_blocks\":{},\"newest_commit\":{},\"commits_in_memory\":{}}}",
            s.entries, s.files, s.directories, s.live_bytes, s.archive_bytes, s.data_blocks, s.newest_commit, s.commits_in_memory
        );
    } else {
        println!(
            "entries={} files={} dirs={} live_bytes={} archive_bytes={} data_blocks={} newest_commit={}",
            s.entries, s.files, s.directories, s.live_bytes, s.archive_bytes, s.data_blocks, s.newest_commit
        );
    }
    Ok(())
}

fn cmd_history(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: history <archive> [--limit N]")?;
    let pw = password(p)?;
    let mut a = Archive::open(&archive, &pw)?;
    let limit: usize = p.num("--limit")?.unwrap_or(0);
    let h = a.history(limit)?;
    if p.has("--json") {
        let arr: Vec<String> = h
            .iter()
            .map(|c| {
                format!(
                    "{{\"commit\":{},\"offset\":{},\"index\":\"{}\",\"entries\":{},\"index_bytes\":{}}}",
                    c.commit_id,
                    c.offset,
                    match c.index_kind {
                        arkps_format::IndexKind::Full => "full",
                        arkps_format::IndexKind::Delta => "delta",
                    },
                    c.entries,
                    c.index_bytes
                )
            })
            .collect();
        println!("{{\"count\":{},\"commits\":[{}]}}", h.len(), arr.join(","));
    } else {
        println!("commits={}", h.len());
        for c in &h {
            println!(
                "{}\t{}\t{}\t{}\t{}",
                c.commit_id,
                c.offset,
                match c.index_kind {
                    arkps_format::IndexKind::Full => "full",
                    arkps_format::IndexKind::Delta => "delta",
                },
                c.entries,
                c.index_bytes
            );
        }
    }
    Ok(())
}

fn cmd_restore(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: restore <archive> --commit N <path...> --yes")?;
    if rest.len() < 2 {
        return Err(CoreError::usage(
            "usage: restore <archive> --commit N <path...> --yes",
        ));
    }
    if !p.has("--yes") {
        return Err(CoreError::usage("restore modifies the archive; pass --yes"));
    }
    let commit: u64 = p
        .num("--commit")?
        .ok_or_else(|| CoreError::usage("restore requires --commit N"))?;
    let pw = password(p)?;
    let mut a = Archive::open_for_write(&archive, &pw)?;
    let r = a.restore_paths(&rest[1..], commit)?;
    print_add(p, "restored", &r)
}

fn cmd_change_password(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: change-password <archive>")?;
    let old = password(p)?;
    let new = new_password(p)?;
    let opts = arkps_core::ChangePasswordOptions {
        kdf_m_cost_kib: p.num("--kdf-m-cost-kib")?.unwrap_or(65_536),
        kdf_t_cost: p.num("--kdf-t-cost")?.unwrap_or(3),
        kdf_p_cost: p.num("--kdf-p-cost")?.unwrap_or(1),
        revoke_old_slots: true,
    };
    let mut a = Archive::open_for_write(&archive, &old)?;
    let r = arkps_core::change_password(&mut a, &old, &new, &opts)?;
    if p.has("--json") {
        println!(
            "{{\"result\":\"password-changed\",\"old_slot\":{},\"new_slot\":{},\"revoked_slots\":[{}],\"generation\":{},\"dek_rotated\":{},\"old_password_scope\":{}}}",
            r.old_slot,
            r.new_slot,
            r.revoked_slots.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","),
            r.slot_generation,
            r.dek_rotated,
            jstr(&r.old_password_scope)
        );
    } else {
        println!(
            "password changed: old_slot={} new_slot={} revoked={:?} generation={} dek_rotated={}",
            r.old_slot, r.new_slot, r.revoked_slots, r.slot_generation, r.dek_rotated
        );
        println!("NOTE: {}", r.old_password_scope);
    }
    Ok(())
}

fn cmd_rotate_dek(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: rotate-dek <archive>")?;
    let old = password(p)?;
    let new = new_password(p)?;
    let opts = arkps_core::RotateDekOptions {
        compression_level: p.num("--compression-level")?.unwrap_or(3),
        kdf_m_cost_kib: p.num("--kdf-m-cost-kib")?.unwrap_or(65_536),
        kdf_t_cost: p.num("--kdf-t-cost")?.unwrap_or(3),
        kdf_p_cost: p.num("--kdf-p-cost")?.unwrap_or(1),
    };
    let r = arkps_core::rotate_dek(&archive, &old, &new, &opts)?;
    if p.has("--json") {
        println!(
            "{{\"result\":\"dek-rotated\",\"old_bytes\":{},\"new_bytes\":{},\"entries\":{},\"blocks\":{},\"bytes_reencrypted\":{},\"duration_ms\":{},\"old_password_still_opens_old_copies\":{}}}",
            r.old_bytes,
            r.new_bytes,
            r.entries,
            r.blocks,
            r.bytes_reencrypted,
            r.duration_ms,
            r.old_password_still_opens_old_copies
        );
    } else {
        println!(
            "DEK rotated: old_bytes={} new_bytes={} entries={} blocks={} bytes_reencrypted={} duration_ms={}",
            r.old_bytes, r.new_bytes, r.entries, r.blocks, r.bytes_reencrypted, r.duration_ms
        );
        println!(
            "NOTE: existing copies of the old archive are not recalled; if the new password differs, old copies still need the old password."
        );
    }
    Ok(())
}

fn cmd_migrate(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: migrate <archive> -o <v3-output>")?;
    let output = p
        .opt("-o")
        .or_else(|| p.opt("--output"))
        .ok_or_else(|| CoreError::usage("migrate requires -o <v3-output>"))?;
    let pw = password(p)?;
    let opts = arkps_core::MigrateOptions {
        compression_level: p.num("--compression-level")?.unwrap_or(3),
        kdf_m_cost_kib: 65_536,
        kdf_t_cost: 3,
        kdf_p_cost: 1,
        replace_original: p.has("--replace"),
    };
    let r = arkps_core::migrate(&archive, &pw, std::path::Path::new(output), &opts)?;
    if p.has("--json") {
        println!(
            "{{\"result\":\"migrated\",\"output\":{},\"entries\":{},\"blocks\":{},\"bytes\":{},\"files_sha256_verified\":{},\"replaced\":{},\"backup\":{},\"duration_ms\":{}}}",
            jstr(&r.output.to_string_lossy()),
            r.entries,
            r.blocks,
            r.bytes,
            r.files_sha256_verified,
            r.replaced,
            r.backup.as_ref().map(|b| jstr(&b.to_string_lossy())).unwrap_or_else(|| "null".into()),
            r.duration_ms
        );
    } else {
        println!(
            "migrated output={} entries={} blocks={} bytes={} files_sha256_verified={} replaced={} duration_ms={}",
            r.output.display(),
            r.entries,
            r.blocks,
            r.bytes,
            r.files_sha256_verified,
            r.replaced,
            r.duration_ms
        );
        if let Some(b) = &r.backup {
            println!("backup={}", b.display());
        }
    }
    Ok(())
}

fn cmd_recover(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: recover <archive> [--scan-mib N]")?;
    let pw = password(p)?;
    let scan: u64 = p.num("--scan-mib")?.unwrap_or(64);
    let truncate = p.has("--truncate");
    if truncate && !p.has("--yes") {
        return Err(CoreError::usage("--truncate requires --yes"));
    }
    let r = recover(&archive, &pw, scan, truncate)?;
    if p.has("--json") {
        println!(
            "{{\"commit\":{},\"recovered\":{},\"tail_bytes\":{},\"truncated_bytes\":{},\"archive_bytes\":{},\"entries\":{},\"verified_blocks\":{},\"note\":{}}}",
            r.commit_id,
            r.recovery.is_some(),
            r.recovery.as_ref().map(|x| x.uncommitted_tail_bytes).unwrap_or(0),
            r.truncated_bytes,
            r.archive_bytes,
            r.entries,
            r.verified_blocks,
            jstr(r.recovery.as_ref().map(|x| x.note.as_str()).unwrap_or(""))
        );
    } else {
        if let Some(rec) = &r.recovery {
            eprintln!("RECOVERY: {}", rec.note);
        }
        println!(
            "recover ok: commit={} recovered={} tail_bytes={} truncated_bytes={} entries={} verified_blocks={}",
            r.commit_id,
            r.recovery.is_some(),
            r.recovery.as_ref().map(|x| x.uncommitted_tail_bytes).unwrap_or(0),
            r.truncated_bytes,
            r.entries,
            r.verified_blocks
        );
    }
    Ok(())
}

fn cmd_shuffle_report(p: &Parsed, rest: &[String]) -> Result<()> {
    let archive = need_path(rest, 0, "usage: shuffle-report <archive>")?;
    let pw = password(p)?;
    let mut a = Archive::open(&archive, &pw)?;
    let (path, entry) = a
        .entries
        .iter()
        .find(|(_, e)| e.kind == arkps_format::KIND_FILE && e.blocks.len() > 2)
        .map(|(p, e)| (p.clone(), e.clone()))
        .ok_or_else(|| CoreError::structure("no multi-block file"))?;
    println!("file={path} blocks={}", entry.blocks.len());
    let mut inversions = 0usize;
    for (i, b) in entry.blocks.iter().enumerate() {
        println!("{i}\t{}\t{}", arkps_format::hex16(&b.id), b.offset);
        if i > 0 && b.offset < entry.blocks[i - 1].offset {
            inversions += 1;
        }
    }
    println!("out_of_order_pairs={inversions}");
    Ok(())
}
