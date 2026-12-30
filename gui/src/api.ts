import { invoke } from "@tauri-apps/api/core";

export type EntryKind = "file" | "directory";

export interface EntryView {
  path: string;
  name: string;
  kind: EntryKind;
  size: number;
  blocks: number;
}

export interface SessionView {
  id: string;
  path: string;
  name: string;
  writable: boolean;
  locked: boolean;
  readOnlyReason: string | null;
  formatVersion: number;
  archiveId: string;
  fileBytes: number;
  liveBytes: number;
  entries: number;
  newestCommit: number;
  activeKeySlots: number;
  keySlotCapacity: number;
  activeSlot: number;
  keyStatePending: boolean;
  keyTableIndex: number | null;
  recovery: { commitId: number; tailBytes: number; via: string; note: string } | null;
}

export interface UiError {
  code: string;
  message: string;
  ambiguousPassword: boolean;
  /** true = 归档已提交且可打开；false = 没有可用的归档；undefined = 状态未知，需要用户核查 */
  archiveCreated?: boolean | null;
  /** 失败后保留在磁盘上的半成品路径（如有） */
  leftoverPath?: string | null;
  /** 建议用户下一步怎么做 */
  guidance?: string | null;
}

export interface PhaseSpan {
  phase: string;
  ms: number;
}

export interface JobEvent {
  jobId: string;
  kind: string;
  status:
    | "QUEUED"
    | "RUNNING"
    | "CANCEL_REQUESTED"
    | "COMMITTING"
    | "COMPLETED"
    | "CANCELLED"
    | "FAILED"
    | "RECOVERY_REQUIRED";
  phase: string;
  filesDone: number;
  filesTotal: number;
  bytesDone: number;
  bytesTotal: number | null;
  /** Instantaneous throughput (EMA), bytes/s. */
  speedBytesPerSec: number;
  /** bytesDone / time spent in the byte-reporting phase. */
  averageBytesPerSec: number;
  elapsedMs: number;
  phaseElapsedMs: number;
  etaSeconds: number | null;
  /** "data" = the ETA covers the data-processing phase only. */
  etaScope: string | null;
  /** "preliminary" | "stable" */
  etaConfidence: string | null;
  currentFile: string | null;
  currentFileBytes: number;
  currentFileSize: number;
  blocksDone: number;
  blocksTotal: number;
  writtenBytes: number;
  /** Wall-clock ms per phase that actually ran, in occurrence order. */
  phaseMs: PhaseSpan[];
  /** Command acceptance -> worker RUNNING; the only real queue window. */
  queueMs: number;
  message: string;
  errorCode: string | null;
  result: Record<string, unknown> | null;
  archiveCreated?: boolean | null;
  leftoverPath?: string | null;
  guidance?: string | null;
}

export interface HistoryItem {
  id: number;
  offset: number;
  frameLen: number;
  entries: number;
  indexBytes: number;
}

export interface Statistics {
  entries: number;
  files: number;
  directories: number;
  liveBytes: number;
  archiveBytes: number;
  dataBlocks: number;
  newestCommit: number;
  commits: number;
}

export interface Preferences {
  rememberRecent: boolean;
  idleLockMinutes: number;
  recent: string[];
}

export interface AppInfo {
  name: string;
  version: string;
  channel: string;
  format: number;
}

export interface KdfCostInfo {
  formatVersion: number;
  activeSlots: number;
  totalMiB: number;
  totalPasses: number;
  maxSlotMiB: number;
  maxSlotPasses: number;
  estimatedPeakBytes: number;
  expensive: boolean;
  headerAuthenticated: boolean;
}

function asError(e: unknown): UiError {
  if (typeof e === "object" && e !== null && "code" in e && "message" in e) {
    const v = e as Record<string, unknown>;
    return {
      code: String(v.code),
      message: String(v.message),
      ambiguousPassword: Boolean(v.ambiguousPassword),
      archiveCreated:
        typeof v.archiveCreated === "boolean" ? v.archiveCreated : null,
      leftoverPath:
        typeof v.leftoverPath === "string" ? v.leftoverPath : null,
      guidance: typeof v.guidance === "string" ? v.guidance : null,
    };
  }
  return { code: "INTERNAL", message: String(e), ambiguousPassword: false };
}

export async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw asError(e);
  }
}

export const api = {
  openArchive: (path: string, password: string) =>
    call<SessionView>("open_archive", { path, password }),
  unlockSession: (sessionId: string, password: string) =>
    call<SessionView>("unlock_session", { sessionId, password }),
  lockSession: (sessionId: string) =>
    call<SessionView>("lock_session", { sessionId }),
  closeSession: (sessionId: string) => call<void>("close_session", { sessionId }),
  sessionView: (sessionId: string) => call<SessionView>("session_view", { sessionId }),
  listEntries: (
    sessionId: string,
    prefix: string | null,
    sort: string,
    descending: boolean,
  ) =>
    call<EntryView[]>("list_entries", {
      sessionId,
      prefix,
      sort,
      descending,
    }),
  searchEntries: (sessionId: string, query: string, limit = 500) =>
    call<EntryView[]>("search_entries", { sessionId, query, limit }),
  statistics: (sessionId: string) =>
    call<Statistics>("archive_statistics", { sessionId }),
  history: (sessionId: string, limit = 200) =>
    call<HistoryItem[]>("archive_history", { sessionId, limit }),
  historyEntries: (sessionId: string, commit: number) =>
    call<EntryView[]>("history_entries", { sessionId, commit }),
  pickArchive: () => call<string | null>("pick_archive_file"),
  pickSaveArchive: (defaultName: string) =>
    call<string | null>("pick_save_archive", { defaultName }),
  pickInputFiles: () => call<string[]>("pick_input_files"),
  pickInputFolder: () => call<string | null>("pick_input_folder"),
  pickExtractFolder: () => call<string | null>("pick_extract_folder"),
  pickReplaceFile: () => call<string | null>("pick_replace_file"),
  checkDiskSpace: (path: string) => call<number>("check_disk_space", { path }),
  inspectKdfCost: (path: string) => call<KdfCostInfo>("inspect_kdf_cost", { path }),
  startCreate: (spec: {
    output: string;
    password: string;
    inputs: string[];
    level: string;
    blockSize: number;
    shuffleWindow: number;
  }) => call<string>("start_create_job", { spec }),
  startAdd: (spec: { sessionId: string; inputs: string[]; conflict: string }) =>
    call<string>("start_add_job", { spec }),
  startDelete: (sessionId: string, paths: string[]) =>
    call<string>("start_delete_job", { spec: { sessionId, paths } }),
  startExtract: (sessionId: string, output: string, paths: string[]) =>
    call<string>("start_extract_job", { spec: { sessionId, output, paths } }),
  startExtractHistory: (
    sessionId: string,
    output: string,
    paths: string[],
    commit: number,
  ) =>
    call<string>("start_extract_history_job", {
      spec: { sessionId, output, paths, commit },
    }),
  startReplace: (sessionId: string, archivePath: string, localPath: string) =>
    call<string>("start_replace_job", {
      spec: { sessionId, archivePath, localPath },
    }),
  startRename: (sessionId: string, from: string, to: string) =>
    call<string>("start_rename_job", { spec: { sessionId, from, to } }),
  startMove: (sessionId: string, from: string, to: string) =>
    call<string>("start_move_job", { spec: { sessionId, from, to } }),
  startCopy: (sessionId: string, pairs: [string, string][]) =>
    call<string>("start_copy_job", { spec: { sessionId, pairs } }),
  startMkdir: (sessionId: string, path: string) =>
    call<string>("start_mkdir_job", { spec: { sessionId, path } }),
  startRestore: (sessionId: string, commit: number, paths: string[]) =>
    call<string>("start_restore_job", { spec: { sessionId, commit, paths } }),
  startVerify: (sessionId: string, full: boolean) =>
    call<string>("start_verify_job", { spec: { sessionId, full } }),
  startCompact: (sessionId: string, dryRun: boolean) =>
    call<string>("start_compact_job", { spec: { sessionId, dryRun } }),
  startChangePassword: (sessionId: string, newPassword: string) =>
    call<string>("start_change_password_job", {
      spec: { sessionId, newPassword },
    }),
  startRotateDek: (sessionId: string, newPassword: string) =>
    call<string>("start_rotate_dek_job", {
      spec: { sessionId, newPassword },
    }),
  startMigrate: (sessionId: string, output: string) =>
    call<string>("start_migrate_job", { spec: { sessionId, output } }),
  cancelJob: (jobId: string) => call<string>("cancel_job", { jobId }),
  idleLockAll: () => call<string[]>("idle_lock_all"),
  setWebviewMemoryTarget: (low: boolean) =>
    call<void>("set_webview_memory_target", { low }),
  startDragOut: (sessionId: string, paths: string[]) =>
    call<void>("start_drag_out", { sessionId, paths }),
  getPreferences: () => call<Preferences>("get_preferences"),
  setPreferences: (rememberRecent: boolean, idleLockMinutes: number) =>
    call<Preferences>("set_preferences", { rememberRecent, idleLockMinutes }),
  clearRecent: () => call<Preferences>("clear_recent"),
  takeStartupArchive: () => call<string | null>("take_startup_archive"),
  appVersion: () => call<AppInfo>("app_version"),
  associationStatus: () => call<boolean>("file_association_status"),
  setAssociation: (enable: boolean) =>
    call<boolean>("set_file_association", { enable }),
};
