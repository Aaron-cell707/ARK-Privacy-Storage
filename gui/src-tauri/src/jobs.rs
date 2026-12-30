// Background job commands. Included from main.rs so every command shares the
// same private state types and event shape.

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteJobSpec {
    session_id: String,
    paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtractJobSpec {
    session_id: String,
    output: String,
    paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReplaceJobSpec {
    session_id: String,
    archive_path: String,
    local_path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RenameJobSpec {
    session_id: String,
    from: String,
    to: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CopyJobSpec {
    session_id: String,
    pairs: Vec<(String, String)>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MkdirJobSpec {
    session_id: String,
    path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestoreJobSpec {
    session_id: String,
    commit: u64,
    paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyJobSpec {
    session_id: String,
    full: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompactJobSpec {
    session_id: String,
    dry_run: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePasswordJobSpec {
    session_id: String,
    new_password: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateDekJobSpec {
    session_id: String,
    new_password: String,
}

fn spawn_session_job(
    app: AppHandle,
    inner: Arc<Inner>,
    slot: Arc<SessionSlot>,
    f: impl FnOnce(&mut ArchiveSession, &ProgressSink, &CancellationToken) -> UiResult<Value>
        + Send
        + 'static,
) -> String {
    let id = job_id(&inner);
    let token = CancellationToken::new();
    register_job(&inner, &id, token.clone());
    let jid = id.clone();
    // Created before the thread so "RUNNING" is visible immediately.
    let sink = ProgressSink::new(app.clone(), jid.clone(), token.clone());
    sink.begin();
    std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let value = {
                let mut guard = slot.inner.try_lock().map_err(|_| busy())?;
                let session = guard
                    .as_mut()
                    .ok_or_else(|| UiError::new("LOCKED", "归档已锁定。"))?;
                f(session, &sink, &token)?
            };
            let view = slot.view()?;
            Ok::<Value, UiError>(json!({ "result": value, "session": view }))
        }));
        finish_common(&inner, &sink, &jid, &app, result);
    });
    id
}

#[tauri::command]
fn start_delete_job(app: AppHandle, state: State<'_, AppState>, spec: DeleteJobSpec) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    if spec.paths.is_empty() {
        return Err(UiError::new("USAGE", "未选择要删除的项目。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, _sink, token| {
        let r = s.delete(&spec.paths, token)?;
        Ok(json!({
            "kind": "delete",
            "files": r.files,
            "bytes": r.bytes,
            "commit": r.commit,
        }))
    }))
}

#[tauri::command]
fn start_extract_job(app: AppHandle, state: State<'_, AppState>, spec: ExtractJobSpec) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if spec.output.is_empty() {
        return Err(UiError::new("USAGE", "请选择提取目标文件夹。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, sink, token| {
        let out = PathBuf::from(&spec.output);
        let mut cb = |p: &OperationProgress| sink.emit(p);
        let r = s.extract(&out, &spec.paths, token, Some(&mut cb))?;
        Ok(json!({
            "kind": "extract",
            "files": r.files,
            "dirs": r.dirs,
            "bytes": r.bytes,
            "selected": r.selected,
            "output": spec.output,
        }))
    }))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtractHistoryJobSpec {
    session_id: String,
    output: String,
    paths: Vec<String>,
    commit: u64,
}

#[tauri::command]
fn start_extract_history_job(
    app: AppHandle,
    state: State<'_, AppState>,
    spec: ExtractHistoryJobSpec,
) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if spec.output.is_empty() {
        return Err(UiError::new("USAGE", "请选择提取目标文件夹。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, sink, token| {
        let out = PathBuf::from(&spec.output);
        let mut cb = |p: &OperationProgress| sink.emit(p);
        let r = s.extract_at(&out, &spec.paths, spec.commit, token, Some(&mut cb))?;
        Ok(json!({
            "kind": "extractHistory",
            "files": r.files,
            "dirs": r.dirs,
            "bytes": r.bytes,
            "selected": r.selected,
            "output": spec.output,
            "commit": spec.commit,
        }))
    }))
}

#[tauri::command]
fn start_replace_job(app: AppHandle, state: State<'_, AppState>, spec: ReplaceJobSpec) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    let local = PathBuf::from(&spec.local_path);
    if !local.is_file() {
        return Err(UiError::new("NOTFOUND", "用于替换的本地文件不存在。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, sink, token| {
        let pairs = vec![(spec.archive_path.clone(), local.clone())];
        let mut cb = |p: &OperationProgress| sink.emit(p);
        let r = s.replace_with_progress(&pairs, token, Some(&mut cb))?;
        Ok(json!({
            "kind": "replace",
            "files": r.files,
            "bytes": r.bytes,
            "commit": r.commit,
        }))
    }))
}

#[tauri::command]
fn start_rename_job(app: AppHandle, state: State<'_, AppState>, spec: RenameJobSpec) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    if spec.to.trim_matches('/').is_empty() || spec.to == spec.from {
        return Err(UiError::new("USAGE", "新名称不能为空且必须与原名称不同。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, _sink, _token| {
        let r = s.rename(&spec.from, &spec.to)?;
        Ok(json!({
            "kind": "rename",
            "files": r.files,
            "bytes": r.bytes,
            "commit": r.commit,
        }))
    }))
}

#[tauri::command]
fn start_move_job(app: AppHandle, state: State<'_, AppState>, spec: RenameJobSpec) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, _sink, _token| {
        // Move inside one archive is a rename. If the target exists and is a
        // directory, the item keeps its base name (same rule as the CLI).
        let mut to = spec.to.trim_end_matches('/').to_string();
        let entries = s.list(None, EntrySort::Path, false)?;
        if entries
            .iter()
            .any(|e| e.path == to && e.kind == arkps_core::EntryKind::Directory)
        {
            let base = spec.from.trim_end_matches('/').rsplit('/').next().unwrap_or(&spec.from);
            to = format!("{to}/{base}");
        }
        if to == spec.from {
            return Err(UiError::new("USAGE", "源路径与目标路径相同。"));
        }
        let r = s.rename(&spec.from, &to)?;
        Ok(json!({
            "kind": "move",
            "files": r.files,
            "bytes": r.bytes,
            "commit": r.commit,
            "to": to,
        }))
    }))
}

#[tauri::command]
fn start_copy_job(app: AppHandle, state: State<'_, AppState>, spec: CopyJobSpec) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    if spec.pairs.is_empty() {
        return Err(UiError::new("USAGE", "没有可复制的项目。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, _sink, _token| {
        let r = s.copy(&spec.pairs)?;
        Ok(json!({
            "kind": "copy",
            "files": r.files,
            "bytes": r.bytes,
            "commit": r.commit,
        }))
    }))
}

#[tauri::command]
fn start_mkdir_job(app: AppHandle, state: State<'_, AppState>, spec: MkdirJobSpec) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    let path = spec.path.trim_matches('/').to_string();
    if path.is_empty() {
        return Err(UiError::new("USAGE", "文件夹名称不能为空。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, _sink, _token| {
        let r = s.mkdir(&path)?;
        Ok(json!({
            "kind": "mkdir",
            "path": path,
            "commit": r.commit,
        }))
    }))
}

#[tauri::command]
fn start_restore_job(app: AppHandle, state: State<'_, AppState>, spec: RestoreJobSpec) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    if spec.paths.is_empty() {
        return Err(UiError::new("USAGE", "未选择要恢复的项目。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, _sink, token| {
        let r = s.restore(&spec.paths, spec.commit, token)?;
        Ok(json!({
            "kind": "restore",
            "commitFrom": spec.commit,
            "files": r.files,
            "bytes": r.bytes,
            "commit": r.commit,
        }))
    }))
}

#[tauri::command]
fn start_verify_job(app: AppHandle, state: State<'_, AppState>, spec: VerifyJobSpec) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, sink, _token| {
        let mut cb = |p: &OperationProgress| sink.emit(p);
        let r = s.verify_with_progress(spec.full, Some(&mut cb))?;
        Ok(json!({
            "kind": "verify",
            "commitsChecked": r.commits_checked,
            "entries": r.entries,
            "blocksChecked": r.blocks_checked,
            "bytesChecked": r.bytes_checked,
            "full": r.full,
        }))
    }))
}

#[tauri::command]
fn start_compact_job(app: AppHandle, state: State<'_, AppState>, spec: CompactJobSpec) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, sink, _token| {
        let opts = CompactOptions {
            compression_level: 3,
            dry_run: spec.dry_run,
        };
        let mut cb = |p: &OperationProgress| sink.emit(p);
        let r = s.compact_with_progress(&opts, Some(&mut cb))?;
        Ok(json!({
            "kind": "compact",
            "oldBytes": r.old_bytes,
            "newBytes": r.new_bytes,
            "entries": r.entries,
            "blocks": r.blocks,
            "bytesReencrypted": r.bytes_reencrypted,
            "durationMs": r.duration_ms,
            "replaced": r.replaced,
            "dryRun": r.dry_run,
        }))
    }))
}

#[tauri::command]
fn start_change_password_job(
    app: AppHandle,
    state: State<'_, AppState>,
    spec: ChangePasswordJobSpec,
) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    if spec.new_password.len() < 8 {
        return Err(UiError::new("USAGE", "新密码至少需要 8 个字节。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, sink, _token| {
        let mut opts = ChangePasswordOptions::default();
        opts.revoke_old_slots = true;
        // Argon2id has no internal progress: report the phase, keep the clock
        // moving, never invent a percentage.
        sink.emit(&OperationProgress {
            phase: "kdf".into(),
            ..Default::default()
        });
        let r = s.change_password(spec.new_password.as_bytes(), &opts)?;
        Ok(json!({
            "kind": "changePassword",
            "oldSlot": r.old_slot,
            "newSlot": r.new_slot,
            "revokedSlots": r.revoked_slots,
            "slotGeneration": r.slot_generation,
            "dekRotated": r.dek_rotated,
            "oldPasswordScope": r.old_password_scope,
        }))
    }))
}

#[tauri::command]
fn start_rotate_dek_job(
    app: AppHandle,
    state: State<'_, AppState>,
    spec: RotateDekJobSpec,
) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    if spec.new_password.len() < 8 {
        return Err(UiError::new("USAGE", "新密码至少需要 8 个字节。"));
    }
    Ok(spawn_session_job(
        app,
        state.inner.clone(),
        slot,
        move |s, sink, token| {
            let opts = RotateDekOptions::default();
            let mut cb = |p: &OperationProgress| sink.emit(p);
            let r = s.rotate_dek(
                spec.new_password.as_bytes(),
                &opts,
                token,
                Some(&mut cb),
            )?;
            Ok(json!({
                "kind": "rotateDek",
                "oldBytes": r.old_bytes,
                "newBytes": r.new_bytes,
                "entries": r.entries,
                "blocks": r.blocks,
                "bytesReencrypted": r.bytes_reencrypted,
                "durationMs": r.duration_ms,
                "oldCopyScope": r.old_password_still_opens_old_copies,
            }))
        },
    ))
}

// ---------------------------------------------------------------------------
// Create archive job
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateJobSpec {
    output: String,
    password: String,
    inputs: Vec<String>,
    level: String,
    block_size: u32,
    shuffle_window: u32,
}

#[tauri::command]
fn start_create_job(
    app: AppHandle,
    state: State<'_, AppState>,
    spec: CreateJobSpec,
) -> UiResult<String> {
    if spec.password.is_empty() {
        return Err(UiError::new("USAGE", "密码不能为空。"));
    }
    if spec.inputs.is_empty() {
        return Err(UiError::new("USAGE", "请至少选择一个文件或文件夹。"));
    }
    let path = PathBuf::from(&spec.output);
    let ext_ok = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("arkps"));
    if !ext_ok {
        return Err(UiError::new("USAGE", "归档扩展名必须为 .arkps"));
    }
    if path.exists() {
        return Err(UiError::new("CONFLICT", "输出文件已存在，请选择其他名称。"));
    }
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            return Err(UiError::new("NOTFOUND", "输出目录不存在。"));
        }
    }

    let inner = state.inner.clone();
    let id = job_id(&inner);
    let token = CancellationToken::new();
    register_job(&inner, &id, token.clone());
    let jid = id.clone();
    let sink = ProgressSink::new(app.clone(), jid.clone(), token.clone()).with_kind("create");
    sink.begin();
    std::thread::spawn(move || {
        // Bridge the async cancellation token into the cooperative flag the core
        // writer polls, so 取消 actually aborts a running create job.
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let stop_watch = Arc::new(AtomicBool::new(false));
        {
            let (t, f, stop) = (token.clone(), cancel_flag.clone(), stop_watch.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if t.is_cancelled() {
                        f.store(true, Ordering::SeqCst);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            });
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if token.is_cancelled() {
                return Err(UiError::new("CANCELLED", "启动前已取消，未创建任何文件。"));
            }
            let inputs: Vec<PathBuf> = spec.inputs.iter().map(PathBuf::from).collect();
            let mut opts = CreateOptions::default();
            opts.compression_level = match spec.level.as_str() {
                "store" => 0,
                "fast" => 1,
                "high" => 9,
                _ => 3,
            };
            opts.block_size = spec.block_size.clamp(64 * 1024, 16 * 1024 * 1024);
            opts.shuffle_window = spec.shuffle_window.clamp(1, 64);
            opts.cancel = Some(cancel_flag.clone());
            let session = {
                let mut cb = |p: &OperationProgress| sink.emit(p);
                ArchiveHandle::new(&path).create_with_progress(
                    spec.password.as_bytes(),
                    &opts,
                    &inputs,
                    Some(&mut cb),
                )?
            };
            let excluded = session.self_excluded();
            let slot = new_session_slot(&inner, path.clone(), session, true, None);
            let view = slot.view()?;
            inner
                .sessions
                .lock()
                .map_err(|_| UiError::new("INTERNAL", "会话表不可用"))?
                .insert(slot.id.clone(), slot);
            Ok::<Value, UiError>(json!({ "kind": "create", "session": view, "excluded": excluded }))
        }));
        finish_common(&inner, &sink, &jid, &app, result);
        stop_watch.store(true, Ordering::Relaxed);
        remember_recent(&app, &spec.output);
    });
    Ok(id)
}

// ---------------------------------------------------------------------------
// Migration (v2/v3 -> v4). The GUI opens old formats read-only and offers an
// explicit, verified migration into a new file; the original is untouched.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MigrateJobSpec {
    session_id: String,
    output: String,
}

#[tauri::command]
fn start_migrate_job(
    app: AppHandle,
    state: State<'_, AppState>,
    spec: MigrateJobSpec,
) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    let path = PathBuf::from(&spec.output);
    if path.exists() {
        return Err(UiError::new("CONFLICT", "迁移输出文件已存在。"));
    }
    Ok(spawn_session_job(app, state.inner.clone(), slot, move |s, _sink, _token| {
        let opts = arkps_core::MigrateOptions {
            replace_original: false,
            ..Default::default()
        };
        let r = s.migrate(&path, &opts)?;
        Ok(json!({
            "kind": "migrate",
            "output": r.output.to_string_lossy(),
            "entries": r.entries,
            "blocks": r.blocks,
            "bytes": r.bytes,
            "filesSha256Verified": r.files_sha256_verified,
            "replaced": r.replaced,
        }))
    }))
}

// ---------------------------------------------------------------------------
// Idle lock (frontend timer invokes this after N minutes of no interaction).
// ---------------------------------------------------------------------------

#[tauri::command]
fn idle_lock_all(state: State<'_, AppState>) -> UiResult<Vec<String>> {
    let sessions: Vec<Arc<SessionSlot>> = state
        .inner
        .sessions
        .lock()
        .map_err(|_| UiError::new("INTERNAL", "会话表不可用"))?
        .values()
        .cloned()
        .collect();
    let mut locked = Vec::new();
    for slot in sessions {
        if let Ok(mut guard) = slot.inner.try_lock() {
            if guard.is_some() {
                *guard = None;
                locked.push(slot.id.clone());
            }
        }
    }
    Ok(locked)
}
