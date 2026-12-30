import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type MouseEvent as ReactMouseEvent,
  type ReactNode,
} from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import {
  api,
  type AppInfo,
  type EntryView,
  type HistoryItem,
  type JobEvent,
  type KdfCostInfo,
  type Preferences,
  type SessionView,
  type Statistics,
  type UiError,
} from "./api";

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "—";
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

function formatSpeed(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "—";
  return `${formatBytes(n)}/s`;
}

function formatEta(sec: number | null): string {
  if (sec === null || !Number.isFinite(sec)) return "估算中";
  if (sec < 60) return `${Math.max(0, Math.round(sec))} 秒`;
  const m = Math.floor(sec / 60);
  const s = Math.round(sec % 60);
  if (m < 60) return `${m} 分 ${s} 秒`;
  const h = Math.floor(m / 60);
  return `${h} 小时 ${m % 60} 分`;
}

function formatElapsed(ms: number): string {
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s} 秒`;
  return `${Math.floor(s / 60)} 分 ${s % 60} 秒`;
}

/** Task wall time for the completion summary: never coarser than the phase spans. */
function formatTotalTime(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)} 毫秒`;
  if (ms < 10000) return `${(ms / 1000).toFixed(1)} 秒`;
  return formatElapsed(ms);
}

/** One measured phase span, e.g. "2.3 秒" / "840 毫秒". */
function formatSpan(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)} 毫秒`;
  return `${(ms / 1000).toFixed(ms >= 10000 ? 0 : 1)} 秒`;
}

/** Core phase id -> user-facing label (only phases that really ran show up). */
function phaseLabel(phase: string): string {
  // The core prefixes some phases ("write:data", "compact:rebuild"); the label
  // table is keyed on the bare phase, so strip a known prefix first.
  const bare = phase.startsWith("write:") ? phase.slice("write:".length) : phase;
  switch (bare) {
    case "start":
      return "启动";
    case "kdf":
      return "密钥派生";
    case "init":
      return "归档初始化";
    case "scan":
      return "输入扫描";
    case "data":
      return "数据处理";
    case "index":
      return "索引生成";
    case "commit":
      return "事务提交";
    case "done":
      return "收尾";
    case "verify":
      return "完整性校验";
    case "extract":
      return "提取";
    case "rebuild":
      return "重建";
    case "publish":
      return "替换发布";
    default:
      return bare;
  }
}

/** A ratio in percent; extra digits near 0% and near 100% so the pair stays consistent. */
function formatRatio(ratio: number): string {
  const pct = ratio * 100;
  if (!Number.isFinite(pct)) return "—";
  if (pct === 0) return "0%";
  if (pct === 100) return "100%";
  if (pct < 1 || (pct > 99 && pct < 101)) return `${pct.toFixed(3)}%`;
  return `${pct.toFixed(1)}%`;
}

/** Sum of the spans that reported input bytes (the throughput denominator). */
function dataPhaseMs(ev: { phaseMs?: { phase: string; ms: number }[] }): number {
  return (ev.phaseMs ?? [])
    .filter((s) => s.phase === "data" || s.phase.endsWith(":data"))
    .reduce((acc, s) => acc + s.ms, 0);
}

/** "排队 ≈0 秒 · 输入扫描 1.2 秒 · 数据处理 28.4 秒 · 事务提交 0.9 秒" */
function formatPhaseBreakdown(ev: {
  queueMs?: number;
  phaseMs?: { phase: string; ms: number }[];
}): string {
  const parts: string[] = [];
  const q = ev.queueMs ?? 0;
  parts.push(q < 10 ? "排队 ≈0 秒" : `排队 ${formatSpan(q)}`);
  for (const s of ev.phaseMs ?? []) parts.push(`${phaseLabel(s.phase)} ${formatSpan(s.ms)}`);
  return parts.join(" · ");
}

function isTypingTarget(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null;
  if (!el) return false;
  const tag = el.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
}

function baseName(p: string): string {
  const clean = p.replace(/[\\/]+$/, "");
  const i = Math.max(clean.lastIndexOf("\\"), clean.lastIndexOf("/"));
  return i >= 0 ? clean.slice(i + 1) : clean;
}

function parentDir(p: string): string {
  const clean = p.replace(/[\\/]+$/, "");
  const i = Math.max(clean.lastIndexOf("\\"), clean.lastIndexOf("/"));
  return i > 0 ? clean.slice(0, i) : clean;
}

function joinPath(dir: string, name: string): string {
  return dir ? `${dir.replace(/\/+$/, "")}/${name}` : name;
}

function humanPhase(phase: string): string {
  if (!phase) return "";
  if (phase === "start") return "已启动";
  if (phase === "kdf") return "正在派生密钥";
  if (phase === "init") return "正在初始化归档";
  if (phase === "scan") return "正在扫描文件";
  if (phase.endsWith("commit")) return "正在提交归档";
  if (phase === "index" || phase.endsWith(":index")) return "正在生成加密索引";
  if (phase === "done" || phase.endsWith(":done")) return "数据处理完成";
  if (phase === "verify") return "正在校验归档完整性";
  if (phase === "compact:rebuild") return "正在重建归档数据";
  if (phase === "compact:verify") return "正在校验重建结果";
  if (phase === "compact:publish") return "正在安全替换归档";
  if (phase.startsWith("compact")) return "正在整理归档";
  if (phase.startsWith("rotate:") || phase.endsWith(":reencrypt")) return "正在重新加密";
  if (phase.startsWith("write:")) return "正在压缩、加密并写入";
  if (phase.startsWith("extract:")) return "正在提取并校验数据";
  if (phase.startsWith("history-extract:")) return "正在提取历史版本数据";
  return phase;
}

function isTerminal(s: JobEvent["status"]): boolean {
  return ["COMPLETED", "CANCELLED", "FAILED", "RECOVERY_REQUIRED"].includes(s);
}

const STATUS_TEXT: Record<string, string> = {
  QUEUED: "排队",
  RUNNING: "进行中",
  CANCEL_REQUESTED: "正在取消",
  COMMITTING: "提交中",
  COMPLETED: "已完成",
  CANCELLED: "已取消",
  FAILED: "失败",
  RECOVERY_REQUIRED: "需要重新验证",
};

function statusClass(s: string): string {
  if (s === "COMPLETED") return "done";
  if (s === "CANCELLED") return "cancelled";
  if (s === "FAILED" || s === "RECOVERY_REQUIRED") return "failed";
  if (s === "COMMITTING" || s === "CANCEL_REQUESTED") return "committing";
  return "running";
}

// ---------------------------------------------------------------------------
// Icons (inline SVG only; no external assets)
// ---------------------------------------------------------------------------

const PATHS: Record<string, ReactNode> = {
  plus: <path d="M12 5v14M5 12h14" />,
  open: (
    <>
      <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />
      <path d="M3 11h18" />
    </>
  ),
  add: (
    <>
      <path d="M4 6a2 2 0 0 1 2-2h4l2 2h6a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z" />
      <path d="M12 10v6M9 13h6" />
    </>
  ),
  extract: (
    <>
      <path d="M12 3v11" />
      <path d="M8 10l4 4 4-4" />
      <path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
    </>
  ),
  trash: (
    <>
      <path d="M4 7h16" />
      <path d="M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2" />
      <path d="M6 7l1 13h10l1-13" />
      <path d="M10 11v5M14 11v5" />
    </>
  ),
  check: (
    <>
      <path d="M20 6L9 17l-5-5" />
    </>
  ),
  archive: (
    <>
      <rect x="3" y="4" width="18" height="5" rx="1" />
      <path d="M5 9v9a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9" />
      <path d="M10 13h4" />
    </>
  ),
  key: (
    <>
      <circle cx="8" cy="8" r="4" />
      <path d="M11 11l9 9M17 17l2-2M15 15l2-2" />
    </>
  ),
  lock: (
    <>
      <rect x="4" y="10" width="16" height="10" rx="2" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3" />
    </>
  ),
  unlock: (
    <>
      <rect x="4" y="10" width="16" height="10" rx="2" />
      <path d="M8 10V7a4 4 0 0 1 7.5-2" />
    </>
  ),
  refresh: (
    <>
      <path d="M20 11a8 8 0 1 0-2.3 5.7" />
      <path d="M20 4v7h-7" />
    </>
  ),
  search: (
    <>
      <circle cx="11" cy="11" r="7" />
      <path d="M20 20l-4-4" />
    </>
  ),
  chevronRight: <path d="M9 5l7 7-7 7" />,
  chevronDown: <path d="M6 9l6 6 6-6" />,
  folder: (
    <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />
  ),
  file: (
    <>
      <path d="M6 3h8l4 4v14H6z" />
      <path d="M14 3v5h4" />
    </>
  ),
  close: <path d="M6 6l12 12M18 6L6 18" />,
  settings: (
    <>
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6V21h-4v-.1a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9A1.7 1.7 0 0 0 3 14H3v-4h.1a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-1.6V3h4v.1a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.6 1h.1v4H21a1.7 1.7 0 0 0-1.6 1z" />
    </>
  ),
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v6M12 7h.01" />
    </>
  ),
  shield: (
    <>
      <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />
      <path d="M9 12l2 2 4-4" />
    </>
  ),
  up: <path d="M12 19V5M6 11l6-6 6 6" />,
  home: (
    <>
      <path d="M3 11l9-8 9 8" />
      <path d="M5 10v10h14V10" />
    </>
  ),
  eye: (
    <>
      <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" />
      <circle cx="12" cy="12" r="3" />
    </>
  ),
  eyeOff: (
    <>
      <path d="M2 12s3.5-7 10-7c2 0 3.7.6 5.2 1.5M22 12s-3.5 7-10 7c-2 0-3.7-.6-5.2-1.5" />
      <path d="M3 3l18 18" />
    </>
  ),
  edit: (
    <>
      <path d="M4 20h4l11-11-4-4L4 16z" />
      <path d="M14 5l4 4" />
    </>
  ),
  copy: (
    <>
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path d="M5 15V5a2 2 0 0 1 2-2h8" />
    </>
  ),
  move: (
    <>
      <path d="M12 3v18M3 12h18" />
      <path d="M8 7l4-4 4 4M8 17l4 4 4-4M7 8L3 12l4 4M17 8l4 4-4 4" />
    </>
  ),
  properties: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 8h.01M11 12h1v5h1" />
    </>
  ),
  history: (
    <>
      <path d="M3 12a9 9 0 1 0 3-6.7" />
      <path d="M3 4v5h5" />
      <path d="M12 7v5l3 2" />
    </>
  ),
  compact: (
    <>
      <path d="M4 7h16M4 12h16M4 17h16" />
      <path d="M9 4L7 7l2 3M15 20l2-3-2-3" />
    </>
  ),
  alert: (
    <>
      <path d="M12 3l10 18H2z" />
      <path d="M12 9v5M12 17h.01" />
    </>
  ),
  spinner: <path d="M21 12a9 9 0 1 1-6-8.5" />,
  off: (
    <>
      <path d="M3 3l18 18" />
      <path d="M8.5 8.5A5 5 0 0 0 12 17a5 5 0 0 0 3.5-1.5" />
      <path d="M5 12.5a7 7 0 0 1 2-3M19 12.5a7 7 0 0 0-7-5" />
    </>
  ),
  sortAsc: <path d="M8 9l4-4 4 4M12 5v14" />,
  sortDesc: <path d="M8 15l4 4 4-4M12 19V5" />,
  folderPlus: (
    <>
      <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />
      <path d="M12 11v5M9.5 13.5h5" />
    </>
  ),
};

function Icon({ name, size = 16 }: { name: string; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={{ flex: "none" }}
    >
      {PATHS[name] ?? PATHS.file}
    </svg>
  );
}

// ---------------------------------------------------------------------------
// Shared UI pieces
// ---------------------------------------------------------------------------

function Dialog({
  title,
  subtitle,
  icon = "archive",
  danger = false,
  wide = false,
  narrow = false,
  onClose,
  children,
  footer,
}: {
  title: string;
  subtitle?: string;
  icon?: string;
  danger?: boolean;
  wide?: boolean;
  narrow?: boolean;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}) {
  return (
    <div
      className="overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`dialog${wide ? " wide" : ""}${narrow ? " narrow" : ""}`}
        role="dialog"
        aria-modal="true"
      >
        <div className="dialog-head">
          <div className={`dialog-icon${danger ? " danger" : ""}`}>
            <Icon name={icon} size={20} />
          </div>
          <div style={{ minWidth: 0 }}>
            <h2 className="dialog-title">{title}</h2>
            {subtitle ? <p className="dialog-sub">{subtitle}</p> : null}
          </div>
          <button className="dialog-close" onClick={onClose} title="关闭">
            <Icon name="close" size={18} />
          </button>
        </div>
        <div className="dialog-body">{children}</div>
        {footer ? <div className="dialog-foot">{footer}</div> : null}
      </div>
    </div>
  );
}

function PasswordField({
  value,
  onChange,
  placeholder,
  autoFocus,
  label,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  autoFocus?: boolean;
  label?: string;
}) {
  const [show, setShow] = useState(false);
  return (
    <div className="field">
      {label ? <label>{label}</label> : null}
      <div className="pw-wrap">
        <input
          className="input"
          type={show ? "text" : "password"}
          value={value}
          autoFocus={autoFocus}
          autoComplete="off"
          spellCheck={false}
          placeholder={placeholder}
          onChange={(e) => onChange(e.target.value)}
        />
        <button
          type="button"
          className="pw-toggle"
          title={show ? "隐藏密码" : "显示密码"}
          onClick={() => setShow((s) => !s)}
        >
          <Icon name={show ? "eyeOff" : "eye"} size={16} />
        </button>
      </div>
    </div>
  );
}

function ErrorLine({ error }: { error: string | null }) {
  if (!error) return null;
  return (
    <div className="danger-box" role="alert">
      {error}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Dialogs
// ---------------------------------------------------------------------------

function KdfCostWarning({
  info,
  ack,
  setAck,
}: {
  info: KdfCostInfo | null;
  ack: boolean;
  setAck: (v: boolean) => void;
}) {
  if (!info?.expensive) return null;
  return (
    <div className="warn-box">
      <b>该归档请求的密钥派生成本异常高。</b>
      <br />
      头部声明：{info.activeSlots} 个活动密钥槽，合计约 {info.totalMiB.toFixed(0)} MiB
      内存、{info.totalPasses} 次 Argon2 迭代；单槽峰值约 {formatBytes(info.estimatedPeakBytes)}。
      <br />
      这可能是自定义高强度参数，也可能是恶意归档造成的本地资源耗尽。进程内同一时间只允许一个
      Argon2 任务，并设有 60 秒工作预算；仍可能让解锁等待较久。
      <br />
      该成本来自未认证的头部，真正的上限会在提交密码后再次校验。
      <label className="field" style={{ marginTop: 8 }}>
        <input
          type="checkbox"
          checked={ack}
          onChange={(e) => setAck(e.target.checked)}
        />
        我理解该风险，仍要尝试解锁
      </label>
    </div>
  );
}

function OpenPasswordDialog({
  path,
  onClose,
  onOpened,
}: {
  path: string;
  onClose: () => void;
  onOpened: (s: SessionView) => void;
}) {
  const [pw, setPw] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [kdf, setKdf] = useState<KdfCostInfo | null>(null);
  const [kdfAck, setKdfAck] = useState(false);

  useEffect(() => {
    let alive = true;
    api
      .inspectKdfCost(path)
      .then((info) => alive && setKdf(info))
      .catch(() => alive && setKdf(null));
    return () => {
      alive = false;
    };
  }, [path]);

  async function submit() {
    if (!pw) {
      setError("请输入密码。");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const view = await api.openArchive(path, pw);
      setPw("");
      onOpened(view);
    } catch (e) {
      const err = e as UiError;
      if (err.code === "AUTH") {
        setError(
          "密码错误，或密钥槽已损坏。" +
            (err.ambiguousPassword
              ? "核心无法区分这两种情况，因此不会断言归档被篡改。"
              : ""),
        );
      } else if (err.code === "BUSY") {
        setError("该归档正被其他程序独占打开（BUSY）。这不是归档损坏，请关闭占用程序后重试。");
      } else {
        setError(`${err.code}：${err.message}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      title="打开加密归档"
      subtitle={path}
      icon="unlock"
      narrow
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button
            className="btn primary"
            disabled={busy || (kdf?.expensive === true && !kdfAck)}
            onClick={submit}
          >
            {busy ? "正在解锁…" : "解锁"}
          </button>
        </>
      }
    >
      <PasswordField
        label="归档密码"
        value={pw}
        onChange={setPw}
        autoFocus
        placeholder="输入创建归档时设置的密码"
      />
      <div className="info-box">
        密码只用于本次解锁请求，不会写入 LocalStorage、SessionStorage、配置文件或日志。
      </div>
      <KdfCostWarning info={kdf} ack={kdfAck} setAck={setKdfAck} />
      <ErrorLine error={error} />
    </Dialog>
  );
}

function UnlockDialog({
  session,
  onClose,
  onUnlocked,
}: {
  session: SessionView;
  onClose: () => void;
  onUnlocked: (s: SessionView) => void;
}) {
  const [pw, setPw] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [kdf, setKdf] = useState<KdfCostInfo | null>(null);
  const [kdfAck, setKdfAck] = useState(false);

  useEffect(() => {
    let alive = true;
    api
      .inspectKdfCost(session.path)
      .then((info) => alive && setKdf(info))
      .catch(() => alive && setKdf(null));
    return () => {
      alive = false;
    };
  }, [session.path]);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const view = await api.unlockSession(session.id, pw);
      setPw("");
      onUnlocked(view);
    } catch (e) {
      const err = e as UiError;
      setError(
        err.code === "AUTH"
          ? "密码错误，或密钥槽已损坏。"
          : err.code === "BUSY"
            ? "归档正在执行其他任务（BUSY），请稍后再试。"
            : `${err.code}：${err.message}`,
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      title="解锁归档"
      subtitle={session.name}
      icon="lock"
      narrow
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button
            className="btn primary"
            disabled={busy || !pw || (kdf?.expensive === true && !kdfAck)}
            onClick={submit}
          >
            {busy ? "正在解锁…" : "解锁"}
          </button>
        </>
      }
    >
      <PasswordField label="密码" value={pw} onChange={setPw} autoFocus />
      <KdfCostWarning info={kdf} ack={kdfAck} setAck={setKdfAck} />
      <ErrorLine error={error} />
    </Dialog>
  );
}

function CreateDialog({
  defaultDir,
  onClose,
  onStarted,
}: {
  defaultDir: string;
  onClose: () => void;
  onStarted: (jobId: string, outputPath: string) => void;
}) {
  const [inputs, setInputs] = useState<string[]>([]);
  const [output, setOutput] = useState("");
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [level, setLevel] = useState("balanced");
  const [block, setBlock] = useState(1048576);
  const [shuffle, setShuffle] = useState(8);
  const [advanced, setAdvanced] = useState(false);
  const [free, setFree] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!output) {
      setFree(null);
      return;
    }
    const dir = parentDir(output) || defaultDir;
    api
      .checkDiskSpace(dir)
      .then(setFree)
      .catch(() => setFree(null));
  }, [output, defaultDir]);

  async function addFiles() {
    try {
      const list = await api.pickInputFiles();
      if (list.length) setInputs((v) => [...new Set([...v, ...list])]);
    } catch (e) {
      setError((e as UiError).message);
    }
  }

  async function addFolder() {
    try {
      const p = await api.pickInputFolder();
      if (p) setInputs((v) => [...new Set([...v, p])]);
    } catch (e) {
      setError((e as UiError).message);
    }
  }

  async function chooseOutput() {
    try {
      const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
      const p = await api.pickSaveArchive(`arkps-${stamp}.arkps`);
      if (p) setOutput(p);
    } catch (e) {
      setError((e as UiError).message);
    }
  }

  async function start() {
    setError(null);
    if (!inputs.length) return setError("请至少选择一个文件或文件夹。");
    if (!output) return setError("请选择归档输出路径。");
    if (pw.length < 8) return setError("密码至少需要 8 个字节。");
    if (pw !== confirm) return setError("两次输入的密码不一致。");
    setBusy(true);
    try {
      const id = await api.startCreate({
        output,
        password: pw,
        inputs,
        level,
        blockSize: block,
        shuffleWindow: shuffle,
      });
      setPw("");
      setConfirm("");
      onStarted(id, output);
    } catch (e) {
      const err = e as UiError;
      setError(`${err.code}：${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      title="新建加密归档"
      subtitle="认证加密强制开启；没有关闭加密的选项。"
      icon="archive"
      wide
      onClose={onClose}
      footer={
        <>
          <span className="muted" style={{ fontSize: 11.5 }}>
            输出：.arkps · 格式 v4
          </span>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button className="btn primary" disabled={busy} onClick={start}>
            {busy ? "正在创建…" : "开始创建"}
          </button>
        </>
      }
    >
      <div className="field">
        <label>要加入归档的文件与文件夹</label>
        <div className="source-list">
          {inputs.length === 0 ? (
            <div className="source-empty">尚未选择任何文件或文件夹</div>
          ) : (
            inputs.map((p) => (
              <div className="source-row" key={p}>
                <Icon name="file" size={14} />
                <span className="p" title={p}>
                  {p}
                </span>
                <button
                  className="rm"
                  title="移除"
                  onClick={() => setInputs((v) => v.filter((x) => x !== p))}
                >
                  <Icon name="close" size={14} />
                </button>
              </div>
            ))
          )}
        </div>
        <div className="source-actions">
          <button className="btn" onClick={addFiles}>
            添加文件…
          </button>
          <button className="btn" onClick={addFolder}>
            添加文件夹…
          </button>
          <button
            className="btn ghost"
            disabled={!inputs.length}
            onClick={() => setInputs([])}
          >
            清空
          </button>
        </div>
        <div className="hint">
          支持单个文件、多个文件、整个文件夹、中文路径与空目录。文件夹会保留相对路径。
        </div>
      </div>

      <div className="field">
        <label>归档输出路径</label>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="input"
            value={output}
            placeholder="选择保存位置，例如 D:\备份\资料.arkps"
            onChange={(e) => setOutput(e.target.value)}
          />
          <button className="btn" style={{ flex: "none" }} onClick={chooseOutput}>
            浏览…
          </button>
        </div>
        {free !== null ? (
          <div className="hint">该磁盘可用空间：{formatBytes(free)}</div>
        ) : null}
      </div>

      <div className="row-2">
        <PasswordField label="密码（至少 8 字节）" value={pw} onChange={setPw} />
        <PasswordField label="确认密码" value={confirm} onChange={setConfirm} />
      </div>

      <div className="field">
        <label>压缩策略</label>
        <select
          className="select"
          value={level}
          onChange={(e) => setLevel(e.target.value)}
        >
          <option value="store">不压缩（仅加密，最快）</option>
          <option value="fast">快速（压缩级别 1）</option>
          <option value="balanced">均衡（压缩级别 3，默认）</option>
          <option value="high">高压缩（压缩级别 9，较慢）</option>
        </select>
        <div className="hint">
          压缩与加密始终同时进行；这里只影响压缩级别，不影响密码学强度。
        </div>
      </div>

      <div className="field">
        <button
          className="btn ghost"
          style={{ paddingLeft: 0 }}
          onClick={() => setAdvanced((v) => !v)}
        >
          <Icon name={advanced ? "chevronDown" : "chevronRight"} size={14} /> 高级选项
        </button>
        {advanced ? (
          <>
            <div className="row-2" style={{ marginTop: 8 }}>
              <div>
                <label>数据块大小</label>
                <select
                  className="select"
                  value={block}
                  onChange={(e) => setBlock(Number(e.target.value))}
                >
                  <option value={262144}>256 KiB</option>
                  <option value={1048576}>1 MiB（默认）</option>
                  <option value={4194304}>4 MiB</option>
                  <option value={16777216}>16 MiB</option>
                </select>
              </div>
              <div>
                <label>碎片乱序窗口</label>
                <select
                  className="select"
                  value={shuffle}
                  onChange={(e) => setShuffle(Number(e.target.value))}
                >
                  <option value={1}>1（关闭乱序）</option>
                  <option value={4}>4</option>
                  <option value={8}>8（默认）</option>
                  <option value={16}>16</option>
                </select>
              </div>
            </div>
            <div className="hint">
              工作线程数：当前核心库按顺序写入，未提供可配置线程数；此处不提供虚假选项。历史保留策略在“整理”中说明。
            </div>
          </>
        ) : null}
      </div>

      <div className="warn-box">
        <b>密码无法找回。</b>ARK-PS 不保存密码、不提供恢复后门。忘记密码将无法解开该归档。
      </div>
      <ErrorLine error={error} />
    </Dialog>
  );
}

function ExtractDialog({
  session,
  selected,
  historyCommit,
  onClose,
  onStarted,
}: {
  session: SessionView;
  selected: string[];
  historyCommit: number | null;
  onClose: () => void;
  onStarted: (jobId: string) => void;
}) {
  const [output, setOutput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function pick() {
    try {
      const p = await api.pickExtractFolder();
      if (p) setOutput(p);
    } catch (e) {
      setError((e as UiError).message);
    }
  }

  async function start() {
    if (!output) return setError("请选择提取目标文件夹。");
    setBusy(true);
    setError(null);
    try {
      const id =
        historyCommit !== null
          ? await api.startExtractHistory(session.id, output, selected, historyCommit)
          : await api.startExtract(session.id, output, selected);
      onStarted(id);
    } catch (e) {
      const err = e as UiError;
      setError(`${err.code}：${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      title={historyCommit !== null ? "提取历史版本" : "提取文件"}
      subtitle={
        selected.length
          ? `已选择 ${selected.length} 个项目`
          : historyCommit !== null
            ? "提取该历史版本的全部内容"
            : "提取当前归档的全部内容"
      }
      icon="extract"
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button className="btn primary" disabled={busy} onClick={start}>
            {busy ? "正在启动…" : "开始提取"}
          </button>
        </>
      }
    >
      <div className="field">
        <label>提取到</label>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="input"
            value={output}
            placeholder="选择目标文件夹"
            onChange={(e) => setOutput(e.target.value)}
          />
          <button className="btn" style={{ flex: "none" }} onClick={pick}>
            浏览…
          </button>
        </div>
      </div>
      <div className="info-box">
        提取使用核心路径安全检查，并拒绝覆盖已有文件：目标位置存在同名文件时，操作会失败而不是静默覆盖。每个数据块在写出前都会通过认证校验。
      </div>
      <ErrorLine error={error} />
    </Dialog>
  );
}

function ChangePasswordDialog({
  session,
  onClose,
  onStarted,
}: {
  session: SessionView;
  onClose: () => void;
  onStarted: (jobId: string) => void;
}) {
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function start() {
    if (pw.length < 8) return setError("新密码至少需要 8 个字节。");
    if (pw !== confirm) return setError("两次输入的新密码不一致。");
    setBusy(true);
    setError(null);
    try {
      const id = await api.startChangePassword(session.id, pw);
      setPw("");
      setConfirm("");
      onStarted(id);
    } catch (e) {
      const err = e as UiError;
      setError(`${err.code}：${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      title="修改密码"
      subtitle="只更换密钥槽，不重新加密文件数据。"
      icon="key"
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button className="btn primary" disabled={busy} onClick={start}>
            {busy ? "正在启动…" : "修改密码"}
          </button>
        </>
      }
    >
      <div className="row-2">
        <PasswordField label="新密码（至少 8 字节）" value={pw} onChange={setPw} autoFocus />
        <PasswordField label="确认新密码" value={confirm} onChange={setConfirm} />
      </div>

      <div className="warn-box">
        <b>修改密码的实际范围：</b>
        <br />• 当前这个归档文件中的旧密码会被撤销。
        <br />• 之前保存、复制或备份的历史归档副本，旧密码<b>仍然有效</b>。
        <br />• 数据加密密钥（DEK）不会轮换；已泄露的 DEK 不会因改密而失效。
        <br />• 已保存的历史密钥封装仍可能构成风险。
        <br />• 如需让旧密钥材料彻底失效，必须执行真正的 DEK 轮换并重新加密数据（当前 GUI 未提供该操作）。
      </div>
      <div className="info-box">
        修改过程使用双密钥表与认证提交锚定：新表写入并验证后才清除旧表；中途失败不会造成永久密钥丢失，重新打开仍可用其中一张表解锁。
      </div>
      <ErrorLine error={error} />
    </Dialog>
  );
}

function RotateDekDialog({
  session,
  onClose,
  onStarted,
}: {
  session: SessionView;
  onClose: () => void;
  onStarted: (jobId: string) => void;
}) {
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [ack, setAck] = useState(false);
  const [free, setFree] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const needed = Math.ceil(session.fileBytes * 1.1) + 64 * 1024 * 1024;

  useEffect(() => {
    const dir = parentDir(session.path);
    if (!dir) return;
    api
      .checkDiskSpace(dir)
      .then(setFree)
      .catch(() => setFree(null));
  }, [session.path]);

  const shortOfSpace = free !== null && free < needed;

  async function start() {
    if (!ack) return setError("请先确认你已经理解重新加密的范围与风险。");
    if (pw.length < 8) return setError("新密码至少需要 8 个字节。");
    if (pw !== confirm) return setError("两次输入的新密码不一致。");
    if (shortOfSpace) return setError("可用磁盘空间不足，无法安全重建归档。");
    setBusy(true);
    setError(null);
    try {
      const id = await api.startRotateDek(session.id, pw);
      setPw("");
      setConfirm("");
      onStarted(id);
    } catch (e) {
      const err = e as UiError;
      setError(`${err.code}：${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      title="重新加密归档（更换数据主密钥）"
      subtitle="生成新的 DEK 与 Archive ID，重新加密全部保留数据。"
      icon="key"
      onClose={onClose}
      footer={
        <>
          <span className="muted" style={{ fontSize: 11.5 }}>
            {free === null
              ? "无法读取可用空间"
              : `可用 ${formatBytes(free)} / 预计需要 ${formatBytes(needed)}`}
          </span>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button
            className="btn danger"
            disabled={busy || !ack || shortOfSpace}
            onClick={start}
          >
            {busy ? "正在启动…" : "开始重新加密"}
          </button>
        </>
      }
    >
      <div className="warn-box">
        <b>这与“修改密码”不同：</b>
        <br />• 会生成新的随机数据主密钥（DEK）与新的 Archive ID。
        <br />• 会重新加密归档中全部保留的数据块，并重建认证索引与提交状态。
        <br />• 需要额外磁盘空间，峰值约为原归档大小的 1.1 倍再加 64 MiB。
        <br />• 当前实现采用“整理式重建”：被清理的历史版本不会保留在新归档中；如需保留历史，请先另存副本。
        <br />• 已经被第三方保存的旧归档副本<b>不会自动失效</b>，旧密码与旧 DEK 对它们仍然有效。
        <br />• 若你在新归档中重复使用已经泄露的密码，则无法恢复机密性。
      </div>
      <div className="row-2">
        <PasswordField label="新的归档密码（至少 8 字节）" value={pw} onChange={setPw} autoFocus />
        <PasswordField label="确认新密码" value={confirm} onChange={setConfirm} />
      </div>
      <label className="field">
        <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
        我理解该操作会重新加密全部数据，且不会使已有旧副本失效
      </label>
      <div className="info-box">
        重建在临时文件中进行；成功并通过认证后才会替换原归档。取消或失败时不会删除原归档，临时残留需要手动清理或由后续整理回收。
      </div>
      <ErrorLine error={error} />
    </Dialog>
  );
}

function HistoryDialog({
  session,
  onClose,
  onBrowse,
}: {
  session: SessionView;
  onClose: () => void;
  onBrowse: (commit: number) => void;
}) {
  const [list, setList] = useState<HistoryItem[]>([]);
  const [active, setActive] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .history(session.id, 500)
      .then((h) => {
        setList(h);
        setActive(h.length ? h[0].id : null);
      })
      .catch((e: UiError) => setError(`${e.code}：${e.message}`))
      .finally(() => setLoading(false));
  }, [session.id]);

  const current = list.find((x) => x.id === active) ?? null;

  return (
    <Dialog
      title="历史版本"
      subtitle="每次写入都会追加一个认证提交；历史不会被静默改写。"
      icon="history"
      wide
      onClose={onClose}
      footer={
        <>
          <span className="muted" style={{ fontSize: 11.5 }}>
            共 {list.length} 个提交
          </span>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            关闭
          </button>
          <button
            className="btn primary"
            disabled={!current}
            onClick={() => current && onBrowse(current.id)}
          >
            在只读历史视图中浏览
          </button>
        </>
      }
    >
      {loading ? <div className="muted">正在读取提交链…</div> : null}
      <ErrorLine error={error} />
      <div className="history-layout">
        <div className="history-list">
          {list.map((h, i) => (
            <button
              key={h.id}
              className={`history-item${active === h.id ? " active" : ""}`}
              onClick={() => setActive(h.id)}
            >
              <div className="hi-id">
                提交 #{h.id} {i === 0 ? "（最新）" : ""}
              </div>
              <div className="hi-meta">
                偏移 {h.offset} · {h.entries} 个条目 · 索引 {formatBytes(h.indexBytes)}
              </div>
            </button>
          ))}
        </div>
        <div className="history-browse">
          <div className="history-browse-head">
            {current
              ? `提交 #${current.id} · 帧长 ${formatBytes(current.frameLen)} · 提交时条目 ${current.entries}`
              : "选择一个提交"}
          </div>
          <div className="history-entries">
            <div className="he-row" style={{ color: "var(--muted)" }}>
              选择后可在主视图浏览该提交的目录结构，并提取或恢复所选项目。
            </div>
            {current ? (
              <>
                <div className="he-row">
                  <Icon name="check" size={15} />
                  <span className="p">历史浏览为只读；恢复会追加新提交，不删除后续历史。</span>
                </div>
                <div className="he-row">
                  <Icon name="shield" size={15} />
                  <span className="p">
                    提取历史文件时仍会对每个数据块做认证校验；被整理移除的块会使操作明确失败。
                  </span>
                </div>
              </>
            ) : null}
          </div>
        </div>
      </div>
    </Dialog>
  );
}

function CompactDialog({
  session,
  onClose,
  onStarted,
}: {
  session: SessionView;
  onClose: () => void;
  onStarted: (jobId: string) => void;
}) {
  const [stats, setStats] = useState<Statistics | null>(null);
  const [free, setFree] = useState<number | null>(null);
  const [ack, setAck] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api
      .statistics(session.id)
      .then(setStats)
      .catch((e: UiError) => setError(`${e.code}：${e.message}`));
    api
      .checkDiskSpace(parentDir(session.path))
      .then(setFree)
      .catch(() => setFree(null));
  }, [session.id, session.path]);

  const reclaim = stats
    ? Math.max(0, stats.archiveBytes - stats.liveBytes)
    : 0;
  const needed = stats ? stats.liveBytes : 0;

  async function start(dry: boolean) {
    if (!dry && !ack) return setError("请先确认你了解历史版本将被清理。");
    setBusy(true);
    setError(null);
    try {
      const id = await api.startCompact(session.id, dry);
      onStarted(id);
    } catch (e) {
      const err = e as UiError;
      setError(`${err.code}：${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      title="整理归档"
      subtitle="以新文件重建、完整验证后受控替换；不会直接破坏唯一原归档。"
      icon="compact"
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button
            className="btn"
            disabled={busy || !stats}
            onClick={() => start(true)}
          >
            仅预演
          </button>
          <button
            className="btn danger"
            disabled={busy || !stats || !ack}
            onClick={() => start(false)}
          >
            {busy ? "正在启动…" : "执行整理"}
          </button>
        </>
      }
    >
      {stats ? (
        <dl className="kv">
          <dt>当前归档体积</dt>
          <dd>{formatBytes(stats.archiveBytes)}</dd>
          <dt>当前有效文件数据</dt>
          <dd>{formatBytes(stats.liveBytes)}</dd>
          <dt>历史及不可达数据</dt>
          <dd>{formatBytes(reclaim)}（估算）</dd>
          <dt>预计可回收空间</dt>
          <dd>约 {formatBytes(reclaim)}</dd>
          <dt>所需额外磁盘空间</dt>
          <dd>
            约 {formatBytes(needed)}（另加索引与临时文件开销）
          </dd>
          <dt>磁盘可用空间</dt>
          <dd>{free === null ? "无法读取" : formatBytes(free)}</dd>
          <dt>历史保留策略</dt>
          <dd>仅保留当前状态（P2/P3 核心唯一已实现策略）</dd>
        </dl>
      ) : (
        <div className="muted">正在统计…</div>
      )}

      {free !== null && needed > 0 && free < needed ? (
        <div className="danger-box">
          可用空间可能不足。整理需要先写入完整的新归档；核心会在空间不足时失败并保留原归档，但请先释放空间。
        </div>
      ) : null}

      <div className="warn-box">
        <b>整理后，被清理的历史版本无法通过这个新归档继续恢复。</b>
        <br />
        本操作不承诺 SSD、文件系统快照、回收站或外部备份中的历史数据已被物理擦除。
        <br />
        执行期间归档必须保持单写者；其他程序打开时核心会返回 BUSY。
      </div>
      <label style={{ display: "flex", gap: 8, alignItems: "flex-start", fontSize: 12.5 }}>
        <input
          type="checkbox"
          checked={ack}
          onChange={(e) => setAck(e.target.checked)}
          style={{ marginTop: 2 }}
        />
        <span>
          我了解：整理会清理历史版本，且该操作需要重建整个归档；被清理的历史不能从这个新归档恢复。
        </span>
      </label>
      <ErrorLine error={error} />
    </Dialog>
  );
}

function MigrateDialog({
  session,
  onClose,
  onStarted,
}: {
  session: SessionView;
  onClose: () => void;
  onStarted: (jobId: string) => void;
}) {
  const [output, setOutput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function choose() {
    const base = baseName(session.path).replace(/\.arkps$/i, "");
    const p = await api.pickSaveArchive(`${base}-v4.arkps`);
    if (p) setOutput(p);
  }

  async function start() {
    if (!output) return setError("请选择迁移输出路径。");
    setBusy(true);
    setError(null);
    try {
      const id = await api.startMigrate(session.id, output);
      onStarted(id);
    } catch (e) {
      const err = e as UiError;
      setError(`${err.code}：${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      title="迁移为 v4 格式"
      subtitle="v2/v3 归档以只读方式打开；迁移会创建全新的 v4 文件，原文件不变。"
      icon="archive"
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button className="btn primary" disabled={busy} onClick={start}>
            {busy ? "正在启动…" : "开始迁移"}
          </button>
        </>
      }
    >
      <div className="field">
        <label>新的 v4 归档路径</label>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="input"
            value={output}
            placeholder="选择保存位置"
            onChange={(e) => setOutput(e.target.value)}
          />
          <button className="btn" style={{ flex: "none" }} onClick={choose}>
            浏览…
          </button>
        </div>
      </div>
      <div className="info-box">
        迁移会生成新的归档 ID 与新的数据加密密钥，逐块重新加密，并对全部文件内容做 SHA-256 比对后才发布输出文件。原归档不会被替换或删除。
      </div>
      <ErrorLine error={error} />
    </Dialog>
  );
}

function SettingsDialog({
  prefs,
  onClose,
  onSaved,
}: {
  prefs: Preferences;
  onClose: () => void;
  onSaved: (p: Preferences) => void;
}) {
  const [remember, setRemember] = useState(prefs.rememberRecent);
  const [idle, setIdle] = useState(prefs.idleLockMinutes);
  const [assoc, setAssoc] = useState(false);
  const [assocBusy, setAssocBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    api.associationStatus().then(setAssoc).catch(() => setAssoc(false));
  }, []);

  async function save() {
    setError(null);
    try {
      const p = await api.setPreferences(remember, idle);
      onSaved(p);
      setSaved(true);
      setTimeout(() => setSaved(false), 1800);
    } catch (e) {
      setError((e as UiError).message);
    }
  }

  async function clearRecent() {
    try {
      const p = await api.clearRecent();
      onSaved(p);
    } catch (e) {
      setError((e as UiError).message);
    }
  }

  async function toggleAssoc() {
    setAssocBusy(true);
    setError(null);
    try {
      const next = await api.setAssociation(!assoc);
      setAssoc(next);
    } catch (e) {
      setError((e as UiError).message);
    } finally {
      setAssocBusy(false);
    }
  }

  return (
    <Dialog
      title="设置"
      subtitle="全部设置仅保存在本机；没有云同步、账号或遥测。"
      icon="settings"
      onClose={onClose}
      footer={
        <>
          {saved ? <span className="muted">已保存</span> : null}
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            关闭
          </button>
          <button className="btn primary" onClick={save}>
            保存设置
          </button>
        </>
      }
    >
      <div className="settings-row">
        <div>
          <div className="st">记住最近打开的归档</div>
          <div className="sd">
            默认关闭，以避免在界面中暴露敏感归档名称与路径。开启后仅在本机配置目录保存路径列表，可随时清除。
          </div>
        </div>
        <label className="switch">
          <input
            type="checkbox"
            checked={remember}
            onChange={(e) => setRemember(e.target.checked)}
          />
          <span />
        </label>
      </div>

      <div className="settings-row">
        <div>
          <div className="st">空闲自动锁定</div>
          <div className="sd">
            超过指定时间无操作后锁定所有已解锁归档，清除目录数据与搜索结果。0 表示关闭。
          </div>
        </div>
        <select
          className="select"
          style={{ width: 140 }}
          value={idle}
          onChange={(e) => setIdle(Number(e.target.value))}
        >
          <option value={0}>关闭</option>
          <option value={5}>5 分钟</option>
          <option value={10}>10 分钟</option>
          <option value={15}>15 分钟</option>
          <option value={30}>30 分钟</option>
        </select>
      </div>

      <div className="settings-row">
        <div>
          <div className="st">.arkps 文件关联</div>
          <div className="sd">
            写入当前用户注册表，使双击 .arkps 文件用 ARK-PS 打开。可随时在此关闭；安装包卸载时也会移除。不会创建系统服务或开机自启。
          </div>
        </div>
        <button className="btn" disabled={assocBusy} onClick={toggleAssoc}>
          {assocBusy ? "处理中…" : assoc ? "关闭关联" : "启用关联"}
        </button>
      </div>

      <div className="settings-row">
        <div>
          <div className="st">最近记录</div>
          <div className="sd">清空本机保存的最近打开路径。</div>
        </div>
        <button className="btn" onClick={clearRecent}>
          清除
        </button>
      </div>

      <div className="info-box">
        本程序不包含自动更新、遥测或网络传输功能。文件关联仅指向本机可执行文件路径；移动程序后需要重新启用。
      </div>
      <ErrorLine error={error} />
    </Dialog>
  );
}

function AboutDialog({
  info,
  onClose,
}: {
  info: AppInfo | null;
  onClose: () => void;
}) {
  return (
    <Dialog
      title="关于 ARK-PS"
      subtitle="本地加密归档管理器 · 个人使用候选版（未经第三方审计）"
      icon="shield"
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn primary" onClick={onClose}>
            关闭
          </button>
        </>
      }
    >
      <dl className="kv">
        <dt>程序</dt>
        <dd>{info?.name ?? "ARK-PS"}</dd>
        <dt>版本</dt>
        <dd>
          {info?.version ?? "0.4.0-rc.2"}（{info?.channel ?? "Personal Candidate"} / 个人候选）
        </dd>
        <dt>归档格式</dt>
        <dd>v{info?.format ?? 4}</dd>
        <dt>图形框架</dt>
        <dd>Tauri 2 + React + TypeScript + Windows WebView2</dd>
        <dt>核心</dt>
        <dd>ARK-PS 核心库（v4 双密钥表、认证提交、单写者事务）</dd>
      </dl>
      <div className="warn-box">
        这是 P4 产品加固测试构建，<b>不是</b>通过生产安全认证的正式版本。不要用它保存唯一一份重要数据；请保留独立备份并先做恢复演练。
      </div>
      <div className="info-box">
        本程序完全离线运行：不访问网络、不上传日志、不加载远程页面或 CDN 资源、不包含遥测 SDK、不自动更新。已知限制见交付包中的
        P4-KNOWN-LIMITATIONS.md。
      </div>
    </Dialog>
  );
}

function ConflictDialog({
  names,
  onClose,
  onChoose,
}: {
  names: string[];
  onClose: () => void;
  onChoose: (policy: "skip" | "replace") => void;
}) {
  return (
    <Dialog
      title="目标位置存在同名项目"
      subtitle="必须明确选择处理方式；不会静默覆盖。"
      icon="alert"
      narrow
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button className="btn" onClick={() => onChoose("skip")}>
            跳过同名
          </button>
          <button className="btn danger" onClick={() => onChoose("replace")}>
            替换同名
          </button>
        </>
      }
    >
      <ul style={{ marginTop: 0, maxHeight: 150, overflow: "auto" }}>
        {names.map((n) => (
          <li key={n}>{n}</li>
        ))}
      </ul>
      <div className="warn-box">
        “跳过同名”会保留归档中的现有项目，仅添加不冲突的项目；“替换同名”会用新文件内容创建新提交。旧数据块可能保留在历史中，直到执行“整理”。
      </div>
    </Dialog>
  );
}

function ConfirmDialog({
  title,
  body,
  confirmLabel,
  danger,
  onClose,
  onConfirm,
}: {
  title: string;
  body: ReactNode;
  confirmLabel: string;
  danger?: boolean;
  onClose: () => void;
  onConfirm: () => void;
}) {
  return (
    <Dialog
      title={title}
      icon={danger ? "alert" : "info"}
      danger={danger}
      narrow
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button
            className={`btn ${danger ? "danger" : "primary"}`}
            onClick={() => {
              onConfirm();
              onClose();
            }}
          >
            {confirmLabel}
          </button>
        </>
      }
    >
      {body}
    </Dialog>
  );
}

function PromptDialog({
  title,
  label,
  initial,
  hint,
  submitLabel,
  onClose,
  onSubmit,
}: {
  title: string;
  label: string;
  initial: string;
  hint?: string;
  submitLabel: string;
  onClose: () => void;
  onSubmit: (v: string) => void;
}) {
  const [value, setValue] = useState(initial);
  return (
    <Dialog
      title={title}
      icon="edit"
      narrow
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button
            className="btn primary"
            disabled={!value.trim()}
            onClick={() => {
              onSubmit(value.trim());
              onClose();
            }}
          >
            {submitLabel}
          </button>
        </>
      }
    >
      <div className="field">
        <label>{label}</label>
        <input
          className="input"
          value={value}
          autoFocus
          onChange={(e) => setValue(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && value.trim()) {
              onSubmit(value.trim());
              onClose();
            }
          }}
        />
        {hint ? <div className="hint">{hint}</div> : null}
      </div>
    </Dialog>
  );
}

function PropertiesDialog({
  entry,
  session,
  onClose,
}: {
  entry: EntryView;
  session: SessionView;
  onClose: () => void;
}) {
  return (
    <Dialog
      title="属性"
      subtitle={entry.name}
      icon="properties"
      onClose={onClose}
      footer={
        <>
          <span className="spacer" />
          <button className="btn primary" onClick={onClose}>
            关闭
          </button>
        </>
      }
    >
      <dl className="kv">
        <dt>归档内路径</dt>
        <dd className="mono">{entry.path}</dd>
        <dt>类型</dt>
        <dd>{entry.kind === "directory" ? "文件夹" : "文件"}</dd>
        <dt>原始大小</dt>
        <dd>{entry.kind === "directory" ? "—" : formatBytes(entry.size)}</dd>
        <dt>数据块数量</dt>
        <dd>{entry.kind === "directory" ? "—" : entry.blocks}</dd>
        <dt>修改时间</dt>
        <dd>当前格式未存储修改时间（—）</dd>
        <dt>所属归档</dt>
        <dd>{session.name}</dd>
        <dt>格式版本</dt>
        <dd>v{session.formatVersion}</dd>
      </dl>
      <div className="info-box">
        文件内容仍保持加密，查看属性不会解密文件数据。
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Tree
// ---------------------------------------------------------------------------

interface DirNode {
  name: string;
  path: string;
  children: DirNode[];
}

function buildTree(entries: EntryView[]): DirNode[] {
  const map = new Map<string, DirNode>();
  const roots: DirNode[] = [];
  const ensure = (path: string): DirNode => {
    const existing = map.get(path);
    if (existing) return existing;
    const name = baseName(path);
    const node: DirNode = { name, path, children: [] };
    map.set(path, node);
    const parent = parentDir(path);
    if (parent && parent !== path && parent.includes("/")) {
      ensure(parent).children.push(node);
    } else {
      roots.push(node);
    }
    return node;
  };
  for (const e of entries) {
    if (e.kind !== "directory") continue;
    const p = e.path.replace(/\/+$/, "");
    if (!p) continue;
    ensure(p);
  }
  const sortRec = (nodes: DirNode[]) => {
    nodes.sort((a, b) => a.name.localeCompare(b.name, "zh-CN", { numeric: true }));
    for (const n of nodes) sortRec(n.children);
  };
  sortRec(roots);
  return roots;
}

function TreeView({
  nodes,
  current,
  onNavigate,
  depth = 0,
}: {
  nodes: DirNode[];
  current: string;
  onNavigate: (p: string) => void;
  depth?: number;
}) {
  const [open, setOpen] = useState<Set<string>>(new Set());
  return (
    <>
      {nodes.map((n) => {
        const isOpen = open.has(n.path);
        return (
          <div key={n.path}>
            <div style={{ display: "flex", alignItems: "center" }}>
              <button
                className="tree-toggle"
                style={{ marginLeft: 2 + depth * 13 }}
                onClick={() =>
                  setOpen((s) => {
                    const next = new Set(s);
                    if (next.has(n.path)) next.delete(n.path);
                    else next.add(n.path);
                    return next;
                  })
                }
                aria-label={isOpen ? "折叠" : "展开"}
              >
                {n.children.length ? (
                  <Icon name={isOpen ? "chevronDown" : "chevronRight"} size={12} />
                ) : (
                  <span style={{ width: 12 }} />
                )}
              </button>
              <button
                className={`tree-row${current === n.path ? " active" : ""}`}
                style={{ paddingLeft: 3 }}
                onClick={() => onNavigate(n.path)}
                title={n.path}
              >
                <Icon name="folder" size={15} />
                <span className="tree-label">{n.name}</span>
              </button>
            </div>
            {isOpen && n.children.length ? (
              <TreeView
                nodes={n.children}
                current={current}
                onNavigate={onNavigate}
                depth={depth + 1}
              />
            ) : null}
          </div>
        );
      })}
    </>
  );
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

type Modal =
  | { kind: "open"; path: string }
  | { kind: "create" }
  | { kind: "unlock" }
  | { kind: "changePassword" }
  | { kind: "rotateDek" }
  | { kind: "extract"; history: boolean }
  | { kind: "history" }
  | { kind: "compact" }
  | { kind: "migrate" }
  | { kind: "settings" }
  | { kind: "about" }
  | { kind: "conflict"; paths: string[]; names: string[] }
  | { kind: "properties"; entry: EntryView }
  | {
      kind: "confirm";
      title: string;
      body: ReactNode;
      confirmLabel: string;
      danger?: boolean;
      action: () => void;
    }
  | {
      kind: "prompt";
      title: string;
      label: string;
      initial: string;
      hint?: string;
      submitLabel: string;
      action: (v: string) => void;
    };

interface ToastItem {
  id: number;
  text: string;
  tone: "info" | "success" | "error" | "warn";
}

/** Durable summary of a failed / cancelled / interrupted operation. */
interface JobOutcomeBanner {
  title: string;
  status: "FAILED" | "CANCELLED" | "RECOVERY_REQUIRED";
  message: string;
  errorCode: string | null;
  archiveCreated: boolean | null | undefined;
  leftoverPath: string | null | undefined;
  guidance: string | null | undefined;
  at: string;
}

interface ContextState {
  x: number;
  y: number;
  entry: EntryView | null;
}

interface HistoryView {
  commit: number;
  entries: EntryView[];
}

export default function App() {
  const [session, setSession] = useState<SessionView | null>(null);
  const [allEntries, setAllEntries] = useState<EntryView[]>([]);
  const [stats, setStats] = useState<Statistics | null>(null);
  const [currentDir, setCurrentDir] = useState("");
  const [selection, setSelection] = useState<Set<string>>(new Set());
  const [sort, setSort] = useState<"name" | "size">("name");
  const [desc, setDesc] = useState(false);
  const [query, setQuery] = useState("");
  const [searchResults, setSearchResults] = useState<EntryView[]>([]);
  const [historyView, setHistoryView] = useState<HistoryView | null>(null);
  const [job, setJob] = useState<{ event: JobEvent; title: string } | null>(null);
  // Output path of the job currently shown, so the task strip can render even
  // when no archive session is open yet (e.g. 新建归档 从首页启动).
  const [jobPath, setJobPath] = useState("");
  // Persistent record of the last failed / cancelled operation. It stays on
  // screen until the user dismisses it, so a failure can never disappear into a
  // short-lived toast (the P6-01 regression: silent return to the home page).
  const [outcome, setOutcome] = useState<JobOutcomeBanner | null>(null);
  const [modal, setModal] = useState<Modal | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [prefs, setPrefs] = useState<Preferences>({
    rememberRecent: false,
    idleLockMinutes: 0,
    recent: [],
  });
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [context, setContext] = useState<ContextState | null>(null);
  const [openMenu, setOpenMenu] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewHeight, setViewHeight] = useState(480);
  const [lastIndex, setLastIndex] = useState<number | null>(null);

  const bodyRef = useRef<HTMLDivElement>(null);
  const jobTitles = useRef(new Map<string, string>());
  const handledJobs = useRef(new Set<string>());
  /// Wall-clock start of the running job, so the elapsed clock ticks even when
  /// the backend has nothing new to report (KDF, fsync, index encode).
  const jobStartedAt = useRef(0);
  const [clock, setClock] = useState(0);
  const sessionRef = useRef<SessionView | null>(null);
  const entriesRef = useRef<EntryView[]>([]);
  const dirRef = useRef("");
  const lastActivity = useRef(Date.now());
  const toastSeq = useRef(1);
  const prefetchedStartup = useRef(false);
  const clipboardRef = useRef<string[]>([]);
  /// Session that stays open until the pending create job commits.
  const pendingPrevSession = useRef<string | null>(null);

  useEffect(() => {
    sessionRef.current = session;
  }, [session]);
  useEffect(() => {
    entriesRef.current = allEntries;
  }, [allEntries]);
  useEffect(() => {
    dirRef.current = currentDir;
  }, [currentDir]);

  // Ask WebView2 to drop caches while the app sits on the empty/locked screen.
  // Restore normal memory behavior before any archive is opened.
  useEffect(() => {
    const low = !session && !modal;
    const delay = low ? 3000 : 0;
    const t = window.setTimeout(() => {
      api.setWebviewMemoryTarget(low).catch(() => undefined);
    }, delay);
    return () => window.clearTimeout(t);
  }, [session, modal]);

  const toast = useCallback((text: string, tone: ToastItem["tone"] = "info") => {
    const id = toastSeq.current++;
    setToasts((t) => [...t, { id, text, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6500);
  }, []);

  const toastError = useCallback(
    (e: unknown) => {
      const err = e as UiError;
      if (err?.code === "BUSY") {
        toast(
          "归档正忙（BUSY）：另一个操作或进程持有独占写锁。这不是归档损坏，请等待或关闭占用程序。",
          "warn",
        );
        return;
      }
      if (err?.code === "DISKFULL") {
        toast(`磁盘空间不足：${err.message}`, "error");
        return;
      }
      toast(`${err?.code ?? "错误"}：${err?.message ?? String(e)}`, "error");
    },
    [toast],
  );

  const reload = useCallback(
    async (id: string) => {
      setLoading(true);
      try {
        const view = await api.sessionView(id);
        setSession(view);
        if (view.locked) {
          setAllEntries([]);
          setStats(null);
          setSearchResults([]);
          setSelection(new Set());
          return;
        }
        const [list, st] = await Promise.all([
          api.listEntries(id, null, "path", false),
          api.statistics(id),
        ]);
        setAllEntries(list);
        setStats(st);
      } catch (e) {
        toastError(e);
      } finally {
        setLoading(false);
      }
    },
    [toastError],
  );

  const refreshPrefs = useCallback(async () => {
    try {
      setPrefs(await api.getPreferences());
    } catch {
      /* preferences are optional */
    }
  }, []);

  useEffect(() => {
    api
      .appVersion()
      .then(setInfo)
      .catch(() => setInfo(null));
    refreshPrefs();
    api
      .takeStartupArchive()
      .then((p) => {
        if (p && !prefetchedStartup.current) {
          prefetchedStartup.current = true;
          setModal({ kind: "open", path: p });
        }
      })
      .catch(() => undefined);
  }, [refreshPrefs]);

  // Job events.
  useEffect(() => {
    const un = listen<JobEvent>("job-event", (ev) => {
      const e = ev.payload;
      const title = jobTitles.current.get(e.jobId) ?? "操作";
      // Keep the local clock aligned with the backend's elapsed time; the
      // backend timestamp is authoritative, the local ticker only fills gaps.
      if (!isTerminal(e.status) && e.elapsedMs > 0) {
        jobStartedAt.current = Date.now() - e.elapsedMs;
      }
      setJob({ event: e, title });
      if (!isTerminal(e.status) || handledJobs.current.has(e.jobId)) return;
      handledJobs.current.add(e.jobId);

      if (e.status === "COMPLETED") {
        setOutcome(null);
        const payload = e.result as
          | {
              session?: SessionView;
              result?: { kind?: string };
              kind?: string;
              excluded?: string[];
            }
          | null;
        const view = payload?.session;
        const kind = payload?.result?.kind ?? payload?.kind ?? "";
        const excluded = payload?.excluded ?? [];
        if (kind === "create" && excluded.length > 0) {
          toast(
            `已排除正在写入的归档文件本身：${excluded.join("、")}`,
            "info",
          );
        }
        if (view) {
          const prev = pendingPrevSession.current;
          pendingPrevSession.current = null;
          if (prev && prev !== view.id) {
            api.closeSession(prev).catch(() => undefined);
          }
          setSession(view);
          if (view.locked) {
            setAllEntries([]);
          } else {
            setCurrentDir("");
            setHistoryView(null);
            reload(view.id);
          }
        } else if (sessionRef.current) {
          reload(sessionRef.current.id);
        }
        if (kind === "changePassword") {
          toast(
            "密码已修改。旧密码仅对当前归档文件失效；历史副本仍可用旧密码打开，DEK 未轮换。",
            "success",
          );
        } else if (kind === "rotateDek") {
          const r = payload?.result as
            | { oldBytes?: number; newBytes?: number; bytesReencrypted?: number }
            | undefined;
          toast(
            `重新加密完成：${formatBytes(r?.oldBytes ?? 0)} → ${formatBytes(
              r?.newBytes ?? 0,
            )}，重新加密 ${formatBytes(r?.bytesReencrypted ?? 0)}。旧归档副本与旧 DEK 仍可能被已持有者使用。`,
            "success",
          );
        } else if (kind === "compact") {
          const r = payload?.result as { dryRun?: boolean; oldBytes?: number; newBytes?: number } | undefined;
          if (r?.dryRun) {
            toast(
              `整理预演完成：预计 ${formatBytes(r.oldBytes ?? 0)} → ${formatBytes(r.newBytes ?? 0)}；归档未被修改。`,
              "info",
            );
          } else {
            toast("整理完成；被清理的历史版本无法从新归档恢复。", "success");
          }
        } else if (kind === "verify") {
          toast("校验完成：所有被检查的记录与数据块均通过认证。", "success");
        } else if (kind === "migrate") {
          toast("迁移完成：已生成并验证新的 v4 归档，原归档未改动。", "success");
        } else {
          toast(`${title}完成。`, "success");
        }
      } else if (e.status === "CANCELLED") {
        setOutcome({
          title,
          status: "CANCELLED",
          message:
            e.message ||
            "操作已取消；归档未提交，未写入任何内容，可以立即重新执行。",
          errorCode: e.errorCode ?? null,
          archiveCreated: e.archiveCreated,
          leftoverPath: e.leftoverPath,
          guidance: e.guidance,
          at: new Date().toLocaleTimeString("zh-CN", { hour12: false }),
        });
        toast(`${title}已取消；可以立即重新执行。`, "warn");
      } else if (e.status === "RECOVERY_REQUIRED") {
        setOutcome({
          title,
          status: "RECOVERY_REQUIRED",
          message: e.message || "写入中断，请重新打开归档确认状态。",
          errorCode: e.errorCode ?? null,
          archiveCreated: e.archiveCreated,
          leftoverPath: e.leftoverPath,
          guidance: e.guidance,
          at: new Date().toLocaleTimeString("zh-CN", { hour12: false }),
        });
        toast(e.message || "写入中断，请重新打开归档确认状态。", "error");
        if (sessionRef.current) reload(sessionRef.current.id);
      } else {
        setOutcome({
          title,
          status: "FAILED",
          message: e.message || "操作失败。",
          errorCode: e.errorCode ?? null,
          archiveCreated: e.archiveCreated,
          leftoverPath: e.leftoverPath,
          guidance: e.guidance,
          at: new Date().toLocaleTimeString("zh-CN", { hour12: false }),
        });
        toast(`${title}失败：${e.message}${e.errorCode ? `（${e.errorCode}）` : ""}`, "error");
      }
    });
    return () => {
      un.then((f) => f()).catch(() => undefined);
    };
  }, [reload, toast]);

  // Elapsed clock: independent of byte progress, so KDF/fsync phases still
  // show a moving "已用" timer instead of a frozen 0 秒.
  useEffect(() => {
    if (!job || isTerminal(job.event.status)) return;
    setClock(Date.now());
    const t = window.setInterval(() => setClock(Date.now()), 500);
    return () => window.clearInterval(t);
  }, [job?.event.jobId, job?.event.status]);

  // Search (debounced).
  useEffect(() => {
    if (!session || session.locked || historyView) {
      setSearchResults([]);
      return;
    }
    const q = query.trim();
    if (!q) {
      setSearchResults([]);
      return;
    }
    const t = setTimeout(() => {
      api
        .searchEntries(session.id, q, 1000)
        .then(setSearchResults)
        .catch((e: UiError) => toastError(e));
    }, 220);
    return () => clearTimeout(t);
  }, [query, session, historyView, toastError]);

  // Virtual list sizing.
  useEffect(() => {
    const el = bodyRef.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setViewHeight(el.clientHeight));
    ro.observe(el);
    setViewHeight(el.clientHeight);
    return () => ro.disconnect();
  }, [session?.locked, loading]);

  // Drag & drop.
  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (event.payload.type !== "drop") return;
        const paths = event.payload.paths;
        if (!paths.length) return;
        const cur = sessionRef.current;
        if (!cur) {
          const ark = paths.find((p) => p.toLowerCase().endsWith(".arkps"));
          if (ark) setModal({ kind: "open", path: ark });
          else toast("请先新建或打开一个归档，再拖入文件。", "warn");
          return;
        }
        if (cur.locked) {
          toast("归档已锁定，请先解锁再添加文件。", "warn");
          return;
        }
        if (historyView) {
          toast("历史视图为只读，请先退出历史视图。", "warn");
          return;
        }
        addPaths(paths);
      })
      .then((f) => {
        if (disposed) f();
        else unlisten = f;
      })
      .catch(() => undefined);
    return () => {
      disposed = true;
      unlisten?.();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [historyView, toast]);

  // Idle auto-lock.
  useEffect(() => {
    function bump() {
      lastActivity.current = Date.now();
    }
    window.addEventListener("pointerdown", bump);
    window.addEventListener("keydown", bump);
    window.addEventListener("wheel", bump, { passive: true });
    return () => {
      window.removeEventListener("pointerdown", bump);
      window.removeEventListener("keydown", bump);
      window.removeEventListener("wheel", bump);
    };
  }, []);

  useEffect(() => {
    if (!prefs.idleLockMinutes) return;
    const t = setInterval(async () => {
      const cur = sessionRef.current;
      if (!cur || cur.locked) return;
      if (Date.now() - lastActivity.current < prefs.idleLockMinutes * 60000) return;
      try {
        const locked = await api.idleLockAll();
        if (locked.includes(cur.id)) {
          setAllEntries([]);
          setStats(null);
          setSelection(new Set());
          setSearchResults([]);
          setQuery("");
          setHistoryView(null);
          setSession((s) => (s ? { ...s, locked: true } : s));
          toast("因空闲已自动锁定归档。", "warn");
        }
      } catch {
        /* ignore transient lock failures */
      }
    }, 15000);
    return () => clearInterval(t);
  }, [prefs.idleLockMinutes, toast]);

  function resetViewState() {
    setAllEntries([]);
    setStats(null);
    setCurrentDir("");
    setSelection(new Set());
    setQuery("");
    setSearchResults([]);
    setHistoryView(null);
    setScrollTop(0);
  }

  function onOpened(view: SessionView) {
    const prev = sessionRef.current;
    if (prev && prev.id !== view.id) {
      api.closeSession(prev.id).catch(() => undefined);
    }
    setModal(null);
    setSession(view);
    resetViewState();
    reload(view.id);
    refreshPrefs();
  }

  async function chooseArchive() {
    if (job && !isTerminal(job.event.status)) {
      toast("请等待当前任务结束后再打开另一个归档。", "warn");
      return;
    }
    try {
      const p = await api.pickArchive();
      if (p) setModal({ kind: "open", path: p });
    } catch (e) {
      toastError(e);
    }
  }

  function openRecent(path: string) {
    setModal({ kind: "open", path });
  }

  async function lockNow() {
    if (!session) return;
    try {
      const v = await api.lockSession(session.id);
      setSession(v);
      setAllEntries([]);
      setStats(null);
      setSelection(new Set());
      setSearchResults([]);
      setQuery("");
      setHistoryView(null);
      toast("归档已锁定；解锁会话、目录数据与搜索结果已清除。", "info");
    } catch (e) {
      toastError(e);
    }
  }

  async function closeNow() {
    if (!session) return;
    try {
      await api.closeSession(session.id);
      setSession(null);
      resetViewState();
      toast("归档已关闭。", "info");
    } catch (e) {
      toastError(e);
    }
  }

  function launch(title: string, starter: () => Promise<string>) {
    starter()
      .then((id) => {
        jobTitles.current.set(id, title);
        jobStartedAt.current = Date.now();
        setJob((prev) =>
          prev && prev.event.jobId === id && isTerminal(prev.event.status)
            ? prev
            : {
                title,
                event: {
            jobId: id,
            kind: "",
            status: "QUEUED",
            phase: "",
            filesDone: 0,
            filesTotal: 0,
            bytesDone: 0,
            bytesTotal: null,
            speedBytesPerSec: 0,
            averageBytesPerSec: 0,
            elapsedMs: 0,
            phaseElapsedMs: 0,
            etaSeconds: null,
            etaScope: null,
            etaConfidence: null,
            currentFile: null,
            currentFileBytes: 0,
            currentFileSize: 0,
            blocksDone: 0,
            blocksTotal: 0,
            writtenBytes: 0,
            phaseMs: [],
            queueMs: 0,
            message: "",
            errorCode: null,
            result: null,
          },
        });
        setModal(null);
      })
      .catch(toastError);
  }

  function beginAdd(paths: string[], conflict: "reject" | "skip" | "replace") {
    const cur = sessionRef.current;
    if (!cur) return;
    launch("添加文件", () => api.startAdd({ sessionId: cur.id, inputs: paths, conflict }));
  }

  function addPaths(paths: string[]) {
    const cur = sessionRef.current;
    if (!cur || cur.locked) return;
    if (!cur.writable) {
      toast("该归档以只读方式打开，无法添加。", "warn");
      return;
    }
    if (historyView) {
      toast("历史视图为只读，请先退出历史视图。", "warn");
      return;
    }
    if (dirRef.current) {
      setCurrentDir("");
      toast("当前版本添加操作写入归档根目录，已切换到根目录。", "info");
    }
    const existing = new Set(
      entriesRef.current
        .filter((e) => e.path.replace(/\/+$/, "").indexOf("/") < 0)
        .map((e) => e.name.toLowerCase()),
    );
    const names = paths.map(baseName);
    const clashes = names.filter((n) => existing.has(n.toLowerCase()));
    if (clashes.length) {
      setModal({ kind: "conflict", paths, names: clashes });
      return;
    }
    beginAdd(paths, "reject");
  }

  function addSkip(paths: string[]) {
    beginAdd(paths, "skip");
  }

  function requestAdd() {
    if (!canEdit) return;
    (async () => {
      try {
        const list = await api.pickInputFiles();
        if (list.length) addPaths(list);
      } catch (e) {
        toastError(e);
      }
    })();
  }

  function requestAddFolder() {
    if (!canEdit) return;
    (async () => {
      try {
        const p = await api.pickInputFolder();
        if (p) addPaths([p]);
      } catch (e) {
        toastError(e);
      }
    })();
  }

  function requestExtract() {
    if (!session || session.locked) return;
    setModal({ kind: "extract", history: !!historyView });
  }

  function requestDelete() {
    if (!canEdit || !selection.size) return;
    const paths = [...selection];
    setModal({
      kind: "confirm",
      title: `删除 ${paths.length} 个项目`,
      confirmLabel: "删除",
      danger: true,
      body: (
        <>
          <p style={{ marginTop: 0 }}>将从当前归档状态中删除：</p>
          <ul style={{ maxHeight: 140, overflow: "auto" }}>
            {paths.map((p) => (
              <li key={p} className="mono">
                {p}
              </li>
            ))}
          </ul>
          <div className="warn-box">
            删除只会修改当前归档状态。历史版本中的数据可能仍然保留；已保存的其他归档副本也不受影响。要释放可回收空间，需要执行“整理”。
          </div>
        </>
      ),
      action: () => {
        const cur = sessionRef.current;
        if (!cur) return;
        launch("删除", () => api.startDelete(cur.id, paths));
        setSelection(new Set());
      },
    });
  }

  function requestRename(entry?: EntryView | null) {
    const target = entry ?? selectedEntry;
    if (!canEdit || !target) return;
    const parent = parentDir(target.path);
    const initial = joinPath(parent, target.name);
    setModal({
      kind: "prompt",
      title: "重命名",
      label: "新名称或新路径",
      initial,
      submitLabel: "重命名",
      hint: "新路径必须位于归档内；不会覆盖已存在的不同条目。",
      action: (v) => {
        const cur = sessionRef.current;
        if (!cur) return;
        launch("重命名", () => api.startRename(cur.id, target.path, v));
      },
    });
  }

  function requestMove(entry?: EntryView | null) {
    const target = entry ?? selectedEntry;
    if (!canEdit || !target) return;
    const initial = joinPath(currentDir, target.name);
    setModal({
      kind: "prompt",
      title: "移动到",
      label: "目标目录或完整路径",
      initial,
      submitLabel: "移动",
      hint: "目标是已存在的文件夹时，项目会保留原名称并移入该文件夹。移动在同一归档内以一次重命名事务完成。",
      action: (v) => {
        const cur = sessionRef.current;
        if (!cur) return;
        launch("移动", () => api.startMove(cur.id, target.path, v));
      },
    });
  }

  function requestCopy(entry?: EntryView | null) {
    const target = entry ?? selectedEntry;
    if (!canEdit || !target) return;
    const initial = joinPath(currentDir, `${target.name} - 副本`);
    setModal({
      kind: "prompt",
      title: "复制到",
      label: "目标路径",
      initial,
      submitLabel: "复制",
      hint: "复制会在归档内创建一份新的加密数据引用；目标路径不能已存在。",
      action: (v) => {
        const cur = sessionRef.current;
        if (!cur) return;
        launch("复制", () => api.startCopy(cur.id, [[target.path, v]]));
      },
    });
  }

  function requestMkdir() {
    if (!canEdit) return;
    const initial = joinPath(currentDir, "新建文件夹");
    setModal({
      kind: "prompt",
      title: "新建文件夹",
      label: "文件夹名称或路径",
      initial,
      submitLabel: "创建",
      action: (v) => {
        const cur = sessionRef.current;
        if (!cur) return;
        launch("新建文件夹", () => api.startMkdir(cur.id, v));
      },
    });
  }

  async function requestReplace(entry?: EntryView | null) {
    const target = entry ?? selectedEntry;
    if (!canEdit || !target || target.kind !== "file") return;
    try {
      const local = await api.pickReplaceFile();
      if (!local) return;
      const cur = sessionRef.current;
      if (!cur) return;
      setModal({
        kind: "confirm",
        title: "替换文件内容",
        confirmLabel: "替换",
        danger: true,
        body: (
          <>
            <p style={{ marginTop: 0 }}>
              用本地文件替换归档中的 <b>{target.path}</b>：
            </p>
            <div className="mono" style={{ marginBottom: 10 }}>
              {local}
            </div>
            <div className="warn-box">
              替换会创建新提交；旧数据块可能保留在历史中，直到执行“整理”。不会静默覆盖，必须在此确认。
            </div>
          </>
        ),
        action: () => {
          launch("替换", () => api.startReplace(cur.id, target.path, local));
        },
      });
    } catch (e) {
      toastError(e);
    }
  }

  function requestVerify() {
    if (!session || session.locked) return;
    const cur = session;
    launch("校验", () => api.startVerify(cur.id, true));
  }

  async function enterHistory(commit: number) {
    if (!session) return;
    try {
      const entries = await api.historyEntries(session.id, commit);
      setHistoryView({ commit, entries });
      setCurrentDir("");
      setSelection(new Set());
      setQuery("");
      setModal(null);
      setScrollTop(0);
    } catch (e) {
      toastError(e);
    }
  }

  function requestRestore() {
    if (!canRestore || !historyView || !selection.size) return;
    const paths = [...selection];
    const commit = historyView.commit;
    setModal({
      kind: "confirm",
      title: `恢复提交 #${commit} 中的 ${paths.length} 个项目`,
      confirmLabel: "恢复（追加新提交）",
      body: (
        <>
          <p style={{ marginTop: 0 }}>
            恢复不会改写历史，而是把这些项目在当前状态中重新写入，并追加一个新提交。后续提交不会被静默丢弃。
          </p>
          <ul style={{ maxHeight: 140, overflow: "auto" }}>
            {paths.map((p) => (
              <li key={p} className="mono">
                {p}
              </li>
            ))}
          </ul>
          <div className="info-box">
            恢复前会读取并认证所选版本的每个数据块；若数据块已被整理清理，操作会明确失败。
          </div>
        </>
      ),
      action: () => {
        const cur = sessionRef.current;
        if (!cur) return;
        launch("恢复历史", () => api.startRestore(cur.id, commit, paths));
        setSelection(new Set());
      },
    });
  }

  function requestCancel() {
    if (!job || isTerminal(job.event.status)) return;
    const cancelable =
      job.title.includes("创建") ||
      job.title.includes("添加") ||
      job.title.includes("提取") ||
      job.title.includes("删除") ||
      job.title.includes("重命名");
    if (!cancelable) {
      toast(
        "当前核心操作不支持中途取消；取消只会在已提交后造成“假取消”，因此此处不提供该按钮。",
        "warn",
      );
      return;
    }
    api
      .cancelJob(job.event.jobId)
      .then((m) => toast(m, "info"))
      .catch(toastError);
  }

  // Derived table rows.
  const sourceEntries = historyView ? historyView.entries : allEntries;
  const tree = useMemo(() => buildTree(sourceEntries), [sourceEntries]);

  const direct = useMemo(() => {
    const prefix = currentDir ? `${currentDir.replace(/\/+$/, "")}/` : "";
    const out = sourceEntries.filter((e) => {
      const p = e.path.replace(/\/+$/, "");
      if (!p.startsWith(prefix)) return false;
      const rest = p.slice(prefix.length);
      return rest.length > 0 && !rest.includes("/");
    });
    out.sort((a, b) => {
      if (a.kind !== b.kind) return a.kind === "directory" ? -1 : 1;
      let r = 0;
      if (sort === "size") r = a.size - b.size;
      else
        r = a.name.localeCompare(b.name, "zh-CN", {
          numeric: true,
          sensitivity: "base",
        });
      return desc ? -r : r;
    });
    return out;
  }, [sourceEntries, currentDir, sort, desc]);

  const rows = query.trim() && !historyView ? searchResults : direct;

  const startIdx = Math.max(0, Math.floor(scrollTop / 30) - 6);
  const endIdx = Math.min(rows.length, startIdx + Math.ceil(viewHeight / 30) + 12);
  const pageRows = rows.slice(startIdx, endIdx);

  const selectedEntry =
    selection.size === 1
      ? sourceEntries.find((e) => selection.has(e.path)) ?? null
      : null;

  const canEdit =
    !!session &&
    !session.locked &&
    session.writable &&
    !historyView &&
    !(job && !isTerminal(job.event.status));

  const canRestore =
    !!session &&
    !session.locked &&
    session.writable &&
    !!historyView &&
    !(job && !isTerminal(job.event.status));

  const canRead = !!session && !session.locked;
  const jobActive = !!job && !isTerminal(job.event.status);


  function navigate(path: string) {
    setCurrentDir(path);
    setSelection(new Set());
    setQuery("");
    setSearchResults([]);
    setScrollTop(0);
    if (bodyRef.current) bodyRef.current.scrollTop = 0;
  }

  function goUp() {
    navigate(parentDir(currentDir));
  }

  function toggleSelect(path: string, index: number, e: ReactMouseEvent) {
    setSelection((prev) => {
      if (e.shiftKey && lastIndex !== null) {
        const [a, b] = [Math.min(lastIndex, index), Math.max(lastIndex, index)];
        const next = new Set(prev);
        for (let i = a; i <= b; i++) next.add(rows[i].path);
        return next;
      }
      if (e.ctrlKey || e.metaKey) {
        const next = new Set(prev);
        if (next.has(path)) next.delete(path);
        else next.add(path);
        return next;
      }
      return new Set([path]);
    });
    setLastIndex(index);
  }

  function rowDoubleClick(entry: EntryView) {
    if (entry.kind === "directory") {
      navigate(entry.path.replace(/\/+$/, ""));
    } else {
      setModal({ kind: "properties", entry });
    }
  }

  function selectAll() {
    setSelection(new Set(rows.map((r) => r.path)));
  }

  // Archive-internal copy/paste. Only regular files are supported; collisions
  // are reported instead of silently overwriting, and the core still enforces
  // its own path and existence checks.
  function copySelection() {
    if (!canRead || !selection.size) return;
    const picked = rows
      .filter((r) => selection.has(r.path) && r.kind === "file")
      .map((r) => r.path);
    if (!picked.length) {
      toast("当前选择中没有可复制的文件（文件夹复制尚未开放）。", "warn");
      return;
    }
    clipboardRef.current = picked;
    toast(`已复制 ${picked.length} 个文件到 ARK-PS 内部剪贴板。`, "success");
  }

  function pasteClipboard() {
    const cur = sessionRef.current;
    const picked = clipboardRef.current;
    if (!cur || cur.locked || !canEdit || !picked.length) return;
    const existing = new Set(rows.map((r) => r.name.toLowerCase()));
    const pairs: [string, string][] = [];
    for (const from of picked) {
      const name = baseName(from);
      const to = joinPath(currentDir, name);
      if (to === from) {
        toast(`“${name}”已经在当前目录，未复制。`, "info");
        return;
      }
      if (existing.has(name.toLowerCase())) {
        toast(`当前目录已有“${name}”；请先重命名或删除后再粘贴。`, "warn");
        return;
      }
      pairs.push([from, to]);
    }
    launch("复制", () => api.startCopy(cur.id, pairs));
    toast(`正在复制 ${pairs.length} 个文件到当前目录。`, "info");
  }

  function onContextMenu(e: ReactMouseEvent, entry: EntryView | null) {
    e.preventDefault();
    if (entry) {
      setSelection((prev) => (prev.has(entry.path) ? prev : new Set([entry.path])));
    } else {
      setSelection(new Set());
    }
    setContext({ x: e.clientX, y: e.clientY, entry });
  }

  useEffect(() => {
    if (!context && !openMenu) return;
    const close = () => {
      setContext(null);
      setOpenMenu(null);
    };
    window.addEventListener("pointerdown", close);
    return () => window.removeEventListener("pointerdown", close);
  }, [context, openMenu]);

  // Keyboard shortcuts.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        if (context) setContext(null);
        else if (openMenu) setOpenMenu(null);
        else if (modal) setModal(null);
        else if (query) setQuery("");
        return;
      }
      if (e.ctrlKey || e.metaKey) {
        if (e.key.toLowerCase() === "o") {
          e.preventDefault();
          chooseArchive();
        } else if (e.key.toLowerCase() === "n") {
          e.preventDefault();
          if (!session || !jobActive) setModal({ kind: "create" });
        } else if (e.key.toLowerCase() === "a" && canRead && !isTypingTarget(e.target)) {
          e.preventDefault();
          selectAll();
        } else if (e.key.toLowerCase() === "c" && canRead && !isTypingTarget(e.target)) {
          e.preventDefault();
          copySelection();
        } else if (e.key.toLowerCase() === "v" && canEdit && !isTypingTarget(e.target)) {
          e.preventDefault();
          pasteClipboard();
        } else if (e.key.toLowerCase() === "f" && canRead) {
          e.preventDefault();
          document.querySelector<HTMLInputElement>(".search input")?.focus();
        }
        return;
      }
      if (e.key === "F5" && session && !session.locked) {
        e.preventDefault();
        reload(session.id);
      } else if (e.key === "Delete" && canEdit && selection.size) {
        e.preventDefault();
        requestDelete();
      } else if (!isTypingTarget(e.target)) {
        if (e.key === "F2" && canEdit && selectedEntry) {
          e.preventDefault();
          requestRename(selectedEntry);
        } else if (e.key === "Enter" && canRead && selectedEntry) {
          e.preventDefault();
          rowDoubleClick(selectedEntry);
        } else if (e.key === "Backspace" && canRead && currentDir) {
          e.preventDefault();
          goUp();
        }
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [modal, query, context, openMenu, session, canEdit, canRead, selection, jobActive, selectedEntry, currentDir, rows]);

  const crumbs = currentDir ? currentDir.split("/").filter(Boolean) : [];
  const ev = job?.event;
  const progressPct = (() => {
    if (!ev) return 0;
    if (ev.status === "COMPLETED") return 100;
    if (ev.bytesTotal && ev.bytesTotal > 0) {
      return Math.min(100, (ev.bytesDone / ev.bytesTotal) * 100);
    }
    return 0;
  })();
  const indeterminate =
    !!ev && !isTerminal(ev.status) && (!ev.bytesTotal || ev.bytesTotal <= 0);
  // Elapsed time is independent of byte progress: the local ticker keeps it
  // moving when the backend is inside Argon2id or an fsync.
  const elapsedShown = !ev
    ? 0
    : isTerminal(ev.status)
      ? ev.elapsedMs
      : Math.max(ev.elapsedMs, clock - jobStartedAt.current);
  const scanning = ev?.phase === "scan";
  const inDataArea = !!ev && (ev.phase === "data" || ev.phase.endsWith(":data"));
  const inCommit = !!ev && ev.phase.endsWith("commit");
  const etaLabel = (() => {
    if (!ev || !ev.etaSeconds) return "";
    return ev.etaConfidence === "preliminary"
      ? `约 ${formatEta(ev.etaSeconds)}（初步估算）`
      : `约 ${formatEta(ev.etaSeconds)}`;
  })();
  const mainDetail = (() => {
    if (!ev) return "";
    if (ev.status === "COMPLETED") {
      // Completion summary keeps the numbers a user needs afterwards: how much
      // was processed, how long it took (total vs data phase), how fast the data
      // phase ran, how big the archive is and whether it was committed.
      const bits: string[] = [];
      const filesBit = ev.filesDone > 0 ? `${ev.filesDone} 个文件` : "";
      bits.push([formatBytes(ev.bytesDone), filesBit].filter(Boolean).join(" · "));
      bits.push(`总用时 ${formatTotalTime(ev.elapsedMs)}`);
      // The average speed is a *data-phase* figure, so it is labelled with the
      // phase it was measured over instead of being passed off as the task-wide rate.
      const dMs = dataPhaseMs(ev);
      if (ev.averageBytesPerSec > 0) {
        bits.push(
          dMs > 0
            ? `数据处理均速 ${formatSpeed(ev.averageBytesPerSec)}（数据阶段 ${formatSpan(dMs)}）`
            : `数据处理均速 ${formatSpeed(ev.averageBytesPerSec)}`,
        );
      }
      if (ev.writtenBytes > 0) {
        bits.push(`归档 ${formatBytes(ev.writtenBytes)}`);
        if (ev.bytesDone > 0) {
          const ratio = ev.writtenBytes / ev.bytesDone;
          bits.push(`归档/原始 ${formatRatio(ratio)}`);
          // Space saving may legitimately be negative (encryption + index +
          // transaction metadata). Report the increase instead of clamping to 0.
          const saving = 1 - ratio;
          bits.push(
            saving >= 0
              ? `空间节省 ${formatRatio(saving)}`
              : `体积增加 ${formatRatio(-saving)}`,
          );
        } else {
          bits.push("原始量为 0，比例不可计算");
        }
      }
      // The trailing word must describe what actually finished: only write jobs
      // commit, a verification that passes is not a "commit".
      const title = job?.title ?? "";
      const tail =
        ev.kind === "create"
          ? "已提交"
          : /校验/.test(title)
            ? "校验通过"
            : /提取/.test(title)
              ? "提取完成"
              : /整理/.test(title)
                ? "整理完成"
                : /轮换/.test(title)
                  ? "轮换完成"
                  : /密码/.test(title)
                    ? "改密完成"
                    : /替换/.test(title)
                      ? "替换已提交"
                      : "已完成";
      bits.push(tail);
      return bits.join(" · ");
    }
    if (scanning) {
      return `已发现 ${ev.filesDone} 个文件 · ${formatBytes(ev.bytesDone)}（正在统计总量）`;
    }
    if (inCommit) {
      return "数据处理完成，正在提交归档…";
    }
    // Any phase that reports a byte total (create/add data, verify, extract, replace,
    // compaction, DEK rotation) gets the determinate readout; index/commit keep their
    // own wording because their byte counters are already at 100 %.
    const totalBytes = ev.bytesTotal ?? 0;
    const determinate =
      totalBytes > 0 && !/commit|:index|^index|done/.test(ev.phase);
    if (determinate) {
      const pct = ((ev.bytesDone / totalBytes) * 100).toFixed(2);
      return [
        `${formatBytes(ev.bytesDone)} / ${formatBytes(totalBytes)}（${pct}%）`,
        ev.filesTotal ? `文件 ${ev.filesDone}/${ev.filesTotal}` : "",
        ev.speedBytesPerSec > 0 ? `实时 ${formatSpeed(ev.speedBytesPerSec)}` : "",
        ev.averageBytesPerSec > 0 ? `平均 ${formatSpeed(ev.averageBytesPerSec)}` : "",
        `已用 ${formatElapsed(elapsedShown)}`,
        etaLabel ? `剩余 ${etaLabel}` : "",
      ]
        .filter(Boolean)
        .join(" · ");
    }
    const bits = [
      ev.bytesDone ? formatBytes(ev.bytesDone) : "",
      ev.filesTotal ? `文件 ${ev.filesDone}/${ev.filesTotal}` : "",
      `已用 ${formatElapsed(elapsedShown)}`,
    ].filter(Boolean);
    return bits.join(" · ");
  })();
  const currentFileDetail = (() => {
    if (!ev || !ev.currentFile) return "";
    if (!inDataArea && !ev.phase.startsWith("verify") && !ev.phase.startsWith("extract")) return "";
    const size = ev.currentFileSize || 0;
    const done = ev.currentFileBytes || 0;
    const part = size > 0 ? `${formatBytes(done)} / ${formatBytes(size)}` : formatBytes(done);
    const blocks =
      ev.blocksTotal > 0 ? ` · 块 ${ev.blocksDone}/${ev.blocksTotal}` : "";
    return `当前文件：${baseName(ev.currentFile)}（${part}${blocks}）`;
  })();

  // 任务条在首页和归档页共用：创建归档时还没有会话，也必须能看到进度并取消。
  const sessionPath = session?.path ?? jobPath;
  const taskPanel = (
            
            <div className="task-panel">
              {job ? (
                <>
                  <div className="task-line">
                    <span className="task-title">{job.title}</span>
                    <span className={`badge ${statusClass(job.event.status)}`}>
                      {job.event.status === "RUNNING" || job.event.status === "QUEUED" ? (
                        <Icon name="spinner" size={11} />
                      ) : null}
                      {STATUS_TEXT[job.event.status] ?? job.event.status}
                    </span>
                    <span className="muted" style={{ fontSize: 11.5 }}>
                      {humanPhase(job.event.phase)}
                      {jobActive && ev && ev.phaseElapsedMs > 1000
                        ? ` · 阶段 ${formatElapsed(ev.phaseElapsedMs)}`
                        : ""}
                    </span>
                    <span className="task-meta">
                      {jobActive
                        ? `已用 ${formatElapsed(elapsedShown)}`
                        : `用时 ${formatElapsed(elapsedShown)}`}
                    </span>
                    {jobActive ? (
                      <button
                        className="small-btn danger"
                        onClick={requestCancel}
                        disabled={job.event.status === "COMMITTING"}
                      >
                        取消
                      </button>
                    ) : (
                      <button className="small-btn" onClick={() => setJob(null)}>
                        清除
                      </button>
                    )}
                  </div>
                  <div className={`progress${indeterminate ? " indeterminate" : ""}`}>
                    <i style={indeterminate ? undefined : { width: `${progressPct}%` }} />
                  </div>
                  <div className="task-sub">
                    <span className="path" title={sessionPath}>
                      {sessionPath}
                    </span>
                    <span>{mainDetail}</span>
                  </div>
                  {currentFileDetail ? (
                    <div className="task-sub">
                      <span>{currentFileDetail}</span>
                    </div>
                  ) : null}
                  {!jobActive && ev && ev.phaseMs && ev.phaseMs.length > 0 ? (
                    <div className="task-sub">
                      <span>阶段耗时：{formatPhaseBreakdown(ev)}</span>
                    </div>
                  ) : null}
                  {job.event.message ? (
                    <div className="task-sub">
                      <span>{job.event.message}</span>
                    </div>
                  ) : null}
                  {job.event.status === "COMMITTING" ? (
                    <div className="task-sub">
                      <span>提交记录已开始写入，不能安全取消。</span>
                    </div>
                  ) : null}
                </>
              ) : (
                <>
                  <div className="task-line">
                    <span className="task-title">任务</span>
                    <span className="badge cancelled">空闲</span>
                    <span className="task-meta">压缩、加密、提取与校验均在后台任务中执行</span>
                  </div>
                  <div className="progress">
                    <i style={{ width: "0%" }} />
                  </div>
                  <div className="task-sub">
                    <span>没有正在执行的任务。</span>
                  </div>
                </>
              )}
            </div>
  );

  return (
    <div className="app">
      {/* menu bar */}
      <div className="menubar">
        <div className="brand">
          <img src="/icon.png" alt="" />
          <span className="brand-name">ARK-PS</span>
          <span className="brand-alpha">RC</span>
        </div>
        <Menu
          id="file"
          label="文件"
          open={openMenu}
          setOpen={setOpenMenu}
          items={[
            { label: "新建归档…", kbd: "Ctrl+N", onClick: () => setModal({ kind: "create" }), disabled: jobActive },
            { label: "打开归档…", kbd: "Ctrl+O", onClick: chooseArchive, disabled: jobActive },
            { label: "关闭归档", onClick: closeNow, disabled: !session },
            { label: "锁定归档", onClick: lockNow, disabled: !canRead },
            { sep: true },
            { label: "设置…", onClick: () => setModal({ kind: "settings" }) },
          ]}
        />
        <Menu
          id="edit"
          label="编辑"
          open={openMenu}
          setOpen={setOpenMenu}
          items={[
            { label: "添加文件…", onClick: requestAdd, disabled: !canEdit },
            { label: "添加文件夹…", onClick: requestAddFolder, disabled: !canEdit },
            { label: "新建文件夹…", onClick: requestMkdir, disabled: !canEdit },
            { sep: true },
            { label: "重命名…", onClick: () => requestRename(), disabled: !canEdit || !selectedEntry },
            { label: "移动到…", onClick: () => requestMove(), disabled: !canEdit || !selectedEntry },
            { label: "复制到…", onClick: () => requestCopy(), disabled: !canEdit || !selectedEntry },
            { label: "替换文件…", onClick: () => requestReplace(), disabled: !canEdit || !selectedEntry || selectedEntry.kind !== "file" },
            { sep: true },
            { label: "删除", kbd: "Delete", onClick: requestDelete, disabled: !canEdit || !selection.size },
            { label: "全选", kbd: "Ctrl+A", onClick: selectAll, disabled: !canRead },
          ]}
        />
        <Menu
          id="view"
          label="查看"
          open={openMenu}
          setOpen={setOpenMenu}
          items={[
            { label: "刷新", kbd: "F5", onClick: () => session && reload(session.id), disabled: !canRead },
            { label: "返回上级", onClick: goUp, disabled: !currentDir },
            { label: "归档根目录", onClick: () => navigate(""), disabled: !canRead },
            { label: "搜索", kbd: "Ctrl+F", onClick: () => document.querySelector<HTMLInputElement>(".search input")?.focus(), disabled: !canRead },
            { sep: true },
            { label: "历史版本…", onClick: () => setModal({ kind: "history" }), disabled: !canRead },
          ]}
        />
        <Menu
          id="tools"
          label="工具"
          open={openMenu}
          setOpen={setOpenMenu}
          items={[
            { label: "校验归档", onClick: requestVerify, disabled: !canRead },
            { label: "整理归档…", onClick: () => setModal({ kind: "compact" }), disabled: !canEdit },
            { label: "修改密码…", onClick: () => setModal({ kind: "changePassword" }), disabled: !canEdit },
            { sep: true },
            {
              label: "重新加密归档（更换数据主密钥）…",
              onClick: () => setModal({ kind: "rotateDek" }),
              disabled: !canEdit || jobActive,
            },
            { sep: true },
            { label: "迁移为 v4…", onClick: () => setModal({ kind: "migrate" }), disabled: !session },
            { label: "设置…", onClick: () => setModal({ kind: "settings" }) },
          ]}
        />
        <Menu
          id="help"
          label="帮助"
          open={openMenu}
          setOpen={setOpenMenu}
          items={[
            { label: "关于 ARK-PS…", onClick: () => setModal({ kind: "about" }) },
            { label: "打开用户指南（交付包）", onClick: () => setModal({ kind: "about" }) },
          ]}
        />
        <div className="menubar-right">
          <span className="offline-pill">
            <Icon name="off" size={13} /> 完全离线
          </span>
        </div>
      </div>

      {/* toolbar */}
      <div className="toolbar">
        <button className="tool primary" onClick={() => setModal({ kind: "create" })} disabled={jobActive}>
          <Icon name="plus" size={19} /> 新建
        </button>
        <button className="tool" onClick={chooseArchive} disabled={jobActive}>
          <Icon name="open" size={19} /> 打开
        </button>
        <div className="tool-sep" />
        <button className="tool" onClick={requestAdd} disabled={!canEdit}>
          <Icon name="add" size={19} /> 添加
        </button>
        <button className="tool" onClick={requestExtract} disabled={!canRead || jobActive}>
          <Icon name="extract" size={19} /> 提取
        </button>
        <button className="tool" onClick={requestDelete} disabled={!canEdit || !selection.size}>
          <Icon name="trash" size={19} /> 删除
        </button>
        <button className="tool" onClick={requestVerify} disabled={!canRead || jobActive}>
          <Icon name="check" size={19} /> 校验
        </button>
        <button className="tool" onClick={() => setModal({ kind: "compact" })} disabled={!canEdit}>
          <Icon name="compact" size={19} /> 整理
        </button>
        <div className="tool-sep" />
        <button className="tool" onClick={() => setModal({ kind: "changePassword" })} disabled={!canEdit}>
          <Icon name="key" size={19} /> 修改密码
        </button>
        <button className="tool" onClick={lockNow} disabled={!canRead}>
          <Icon name="lock" size={19} /> 锁定
        </button>
        <div className="toolbar-spacer" />
        <div className="toolbar-note">
          {session
            ? session.writable
              ? "认证加密 · 可写会话 · 单写者"
              : "只读会话（旧格式或权限受限）"
            : "本地加密归档 · 无网络功能"}
        </div>
      </div>

      {/* persistent outcome banner: never silently drop a failed operation */}
      {outcome ? (
        <div className={`outcome-panel outcome-${outcome.status.toLowerCase()}`} role="alert">
          <div className="outcome-head">
            <span className={`badge ${statusClass(outcome.status)}`}>
              {STATUS_TEXT[outcome.status] ?? outcome.status}
            </span>
            <span className="outcome-title">{outcome.title}</span>
            {outcome.errorCode ? (
              <span className="outcome-code">错误码 {outcome.errorCode}</span>
            ) : null}
            <span className="outcome-time">{outcome.at}</span>
            <button className="small-btn" onClick={() => setOutcome(null)}>
              关闭
            </button>
          </div>
          <div className="outcome-body">
            <div>
              <b>原因：</b>
              {outcome.message}
            </div>
            <div>
              <b>是否已生成有效归档：</b>
              {outcome.archiveCreated === true
                ? "是，归档已提交并可打开。"
                : outcome.archiveCreated === false
                  ? "否，没有可用的归档（未写入提交记录）。"
                  : "无法确定，请按下方建议核查。"}
            </div>
            <div>
              <b>需要检查的半成品：</b>
              {outcome.leftoverPath
                ? outcome.leftoverPath
                : outcome.archiveCreated === false
                  ? "无，失败创建的文件已清理。"
                  : "未发现（如磁盘上仍有 .arkps 文件，请用独立恢复工具确认）。"}
            </div>
            <div>
              <b>下一步：</b>
              {outcome.guidance ||
                (outcome.status === "CANCELLED"
                  ? "可以直接重新执行创建操作，无需重启软件。"
                  : "可以直接重新执行操作；如提示占用，请稍后重试或使用独立恢复工具检查残留文件。")}
            </div>
          </div>
        </div>
      ) : null}

      {/* body */}
      {!session ? (
        <div className="welcome">
          <div className="welcome-inner">
            {job ? <div style={{ marginBottom: 14 }}>{taskPanel}</div> : null}
            <div className="welcome-kicker">
              <Icon name="shield" size={14} /> ARK-Privacy Storage · 个人候选版 {info?.version ?? "0.4.0-rc.2"} · 格式 v4
            </div>
            <h1>把你的文件封进一个加密归档</h1>
            <p className="welcome-lead">
              ARK-PS 是一款完全离线的 Windows 加密归档管理器，操作方式接近传统压缩软件：
              新建归档、拖入文件、按需提取。每个数据块都经过认证加密；归档格式使用双密钥表与认证提交，
              能够识别密钥槽回滚、代际篡改与改密中断。
            </p>
            <div className="welcome-actions">
              <button
                className="big-action primary"
                onClick={() => setModal({ kind: "create" })}
              >
                <span className="ba-icon">
                  <Icon name="archive" size={22} />
                </span>
                <span>
                  <div className="ba-title">新建加密归档</div>
                  <div className="ba-desc">
                    选择文件或文件夹，设置密码，生成 .arkps 归档。
                  </div>
                </span>
              </button>
              <button className="big-action" onClick={chooseArchive}>
                <span className="ba-icon">
                  <Icon name="unlock" size={22} />
                </span>
                <span>
                  <div className="ba-title">打开已有归档</div>
                  <div className="ba-desc">
                    支持 v4 读写；v2/v3 以只读方式打开并可安全迁移。
                  </div>
                </span>
              </button>
            </div>

            <div className="welcome-grid">
              <div className="card">
                <h3>
                  <Icon name="history" size={15} /> 最近打开
                </h3>
                {!prefs.rememberRecent ? (
                  <div className="muted" style={{ fontSize: 12, lineHeight: 1.7 }}>
                    最近记录默认关闭，避免在界面中暴露敏感归档名称。
                    可在“设置”中启用；启用后可随时清除。
                  </div>
                ) : prefs.recent.length === 0 ? (
                  <div className="muted" style={{ fontSize: 12 }}>
                    暂无记录。
                  </div>
                ) : (
                  <ul className="recent-list">
                    {prefs.recent.map((p) => (
                      <li key={p}>
                        <button className="recent-item" onClick={() => openRecent(p)}>
                          <Icon name="archive" size={18} />
                          <span className="recent-main">
                            <div className="recent-name">{baseName(p)}</div>
                            <div className="recent-path">{p}</div>
                          </span>
                          <Icon name="chevronRight" size={14} />
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <div className="card">
                <h3>
                  <Icon name="info" size={15} /> 使用边界
                </h3>
                <ul className="notice-list">
                  <li>
                    <b>完全离线：</b>不联网、不上传、不加载远程页面。
                  </li>
                  <li>
                    <b>密码不可找回：</b>忘记密码无法解密。
                  </li>
                  <li>
                    <b>改密范围有限：</b>只撤销当前文件中的旧密码，旧副本仍可解。
                  </li>
                  <li>
                    <b>个人候选版：</b>不要作为唯一备份；未签名、未经第三方密码学审计，未达到生产就绪（PRODUCTION_READY = NO）。
                  </li>
                </ul>
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="workspace">
          <aside className="sidebar">
            <div className="sidebar-head">
              <span>归档目录</span>
              <span style={{ fontWeight: 400 }}>{stats ? `${stats.entries} 项` : ""}</span>
            </div>
            <div className="sidebar-scroll">
              <button
                className={`tree-row${currentDir === "" ? " active" : ""}`}
                onClick={() => navigate("")}
                disabled={session.locked}
              >
                <Icon name="archive" size={15} />
                <span className="tree-label">{session.name}</span>
              </button>
              {!session.locked ? (
                <div style={{ marginTop: 2 }}>
                  <TreeView nodes={tree} current={currentDir} onNavigate={navigate} />
                </div>
              ) : null}
            </div>
            <div className="sidebar-foot">
              格式 v{session.formatVersion || "—"} ·{" "}
              {session.writable ? "可写" : "只读"}
              <div className="mono" style={{ marginTop: 4, wordBreak: "break-all" }}>
                {session.archiveId ? `ID ${session.archiveId}` : ""}
              </div>
              {session.keyStatePending ? (
                <div className="sidebar-warn">
                  密钥状态待提交：上次改密可能中断，但当前表可用；下次写入会自动补齐。
                </div>
              ) : null}
              {!session.writable && session.readOnlyReason ? (
                <div className="sidebar-warn">{session.readOnlyReason}</div>
              ) : null}
            </div>
          </aside>

          <main className="content">
            <div className="pathbar">
              <button className="nav-btn" onClick={goUp} disabled={!currentDir || session.locked} title="返回上级">
                <Icon name="up" size={16} />
              </button>
              <button className="nav-btn" onClick={() => session && reload(session.id)} disabled={session.locked} title="刷新">
                <Icon name={loading ? "spinner" : "refresh"} size={16} />
              </button>
              <div className="crumbs">
                <button className="crumb" onClick={() => navigate("")} disabled={session.locked}>
                  <Icon name="archive" size={13} /> 根目录
                </button>
                {crumbs.map((c, i) => {
                  const p = crumbs.slice(0, i + 1).join("/");
                  return (
                    <span key={p} style={{ display: "inline-flex", alignItems: "center" }}>
                      <Icon name="chevronRight" size={12} />
                      <button className="crumb" onClick={() => navigate(p)} disabled={session.locked}>
                        {c}
                      </button>
                    </span>
                  );
                })}
              </div>
              <div className="search">
                <Icon name="search" size={15} />
                <input
                  placeholder="搜索文件名（支持 * ?）"
                  value={query}
                  disabled={session.locked || !!historyView}
                  onChange={(e) => setQuery(e.target.value)}
                />
                {query ? (
                  <button className="search-clear" onClick={() => setQuery("")} title="清除">
                    <Icon name="close" size={14} />
                  </button>
                ) : null}
              </div>
            </div>

            {historyView ? (
              <div className="history-banner">
                <Icon name="history" size={16} />
                <span>
                  只读历史视图 · <strong>提交 #{historyView.commit}</strong> · 共{" "}
                  {historyView.entries.length} 个条目。恢复会追加新提交，不改写历史。
                </span>
                <span className="spacer" />
                <button
                  className="btn"
                  onClick={() => setModal({ kind: "extract", history: true })}
                >
                  提取所选/此版本
                </button>
                <button
                  className="btn primary"
                  disabled={!selection.size || !canRestore}
                  onClick={requestRestore}
                >
                  恢复所选到当前
                </button>
                <button
                  className="btn"
                  onClick={() => {
                    setHistoryView(null);
                    setCurrentDir("");
                    setSelection(new Set());
                  }}
                >
                  退出历史视图
                </button>
              </div>
            ) : null}

            <div className="table-wrap">
              <div className="table-head">
                <button
                  className={`th${sort === "name" ? " sorted" : ""}`}
                  onClick={() => {
                    setSort("name");
                    setDesc((d) => (sort === "name" ? !d : false));
                  }}
                >
                  名称
                  {sort === "name" ? (
                    <Icon name={desc ? "sortDesc" : "sortAsc"} size={12} />
                  ) : null}
                </button>
                <div className="th" style={{ cursor: "default" }}>
                  类型
                </div>
                <button
                  className={`th${sort === "size" ? " sorted" : ""}`}
                  style={{ justifyContent: "flex-end" }}
                  onClick={() => {
                    setSort("size");
                    setDesc((d) => (sort === "size" ? !d : false));
                  }}
                >
                  原始大小
                  {sort === "size" ? (
                    <Icon name={desc ? "sortDesc" : "sortAsc"} size={12} />
                  ) : null}
                </button>
                <div className="th" style={{ cursor: "default" }}>
                  修改时间
                </div>
                <div className="th" style={{ cursor: "default" }}>
                  块
                </div>
              </div>

              <div
                className="table-body"
                ref={bodyRef}
                onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
                onClick={(e) => {
                  if (e.target === e.currentTarget) setSelection(new Set());
                }}
                onContextMenu={(e) => onContextMenu(e, null)}
              >
                {session.locked ? (
                  <div className="empty">
                    <Icon name="lock" size={44} />
                    <h3>归档已锁定</h3>
                    <p>
                      目录数据、搜索结果与密钥相关会话状态已从界面清除。
                      输入密码后可重新解锁。
                    </p>
                    <button className="btn primary" onClick={() => setModal({ kind: "unlock" })}>
                      解锁归档
                    </button>
                  </div>
                ) : rows.length === 0 ? (
                  <div className="empty">
                    <Icon name={query ? "search" : "folder"} size={44} />
                    <h3>{query ? "没有匹配的项目" : historyView ? "该历史版本为空" : "此文件夹为空"}</h3>
                    <p>
                      {query
                        ? "搜索只匹配归档内路径，不解密文件内容。"
                        : historyView
                          ? "所选提交在此目录下没有条目。"
                          : "拖入文件或文件夹，或使用工具栏“添加”。空目录也会被保留。"}
                    </p>
                    {!query && !historyView ? (
                      <button className="btn" onClick={requestAdd} disabled={!canEdit}>
                        添加文件…
                      </button>
                    ) : null}
                  </div>
                ) : (
                  <div className="rows-spacer" style={{ height: rows.length * 30 }}>
                    {pageRows.map((entry, i) => {
                      const idx = startIdx + i;
                      const selected = selection.has(entry.path);
                      return (
                        <div
                          key={entry.path}
                          className={`row${selected ? " selected" : ""}`}
                          style={{ top: idx * 30 }}
                          draggable={false}
                          onPointerDown={(e) => {
                            // WebView2 cannot export file paths through HTML5
                            // DnD. Track the press ourselves and hand the
                            // selection to the native OLE drag once the pointer
                            // has actually moved.
                            if (e.button !== 0 || !canRead || historyView) return;
                            const paths =
                              selection.has(entry.path) && selection.size > 1
                                ? Array.from(selection)
                                : [entry.path];
                            const sx = e.clientX;
                            const sy = e.clientY;
                            let started = false;
                            const cleanup = () => {
                              window.removeEventListener("pointermove", move);
                              window.removeEventListener("pointerup", cleanup);
                              window.removeEventListener("pointercancel", cleanup);
                            };
                            const move = (ev: PointerEvent) => {
                              if (started || ev.buttons === 0) return;
                              if (Math.hypot(ev.clientX - sx, ev.clientY - sy) < 6) return;
                              started = true;
                              cleanup();
                              if (!selection.has(entry.path)) {
                                setSelection(new Set([entry.path]));
                              }
                              api
                                .startDragOut(session.id, paths)
                                .catch((err) => toastError(err));
                            };
                            window.addEventListener("pointermove", move);
                            window.addEventListener("pointerup", cleanup);
                            window.addEventListener("pointercancel", cleanup);
                          }}
                          onClick={(e) => toggleSelect(entry.path, idx, e)}
                          onDoubleClick={() => rowDoubleClick(entry)}
                          onContextMenu={(e) => onContextMenu(e, entry)}
                        >
                          <div className="cell cell-name">
                            <span className="file-icon">
                              <Icon
                                name={entry.kind === "directory" ? "folder" : "file"}
                                size={17}
                              />
                            </span>
                            <span className="nm" title={entry.path}>
                              {entry.name}
                            </span>
                          </div>
                          <div className="cell muted">
                            {entry.kind === "directory" ? "文件夹" : "文件"}
                          </div>
                          <div className="cell num">
                            {entry.kind === "directory" ? "—" : formatBytes(entry.size)}
                          </div>
                          <div className="cell muted">—</div>
                          <div className="cell num muted">
                            {entry.kind === "directory" ? "—" : entry.blocks}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>

            {taskPanel}

            <div className="statusbar">
              <span className="status-item grow" title={session.path}>
                <Icon name="archive" size={12} /> {session.path}
              </span>
              <span className="status-item">
                {stats ? `${stats.files} 文件 / ${stats.directories} 文件夹` : "—"}
              </span>
              {selection.size ? (
                <span className="status-item">已选 {selection.size} 项</span>
              ) : null}
              <span className="status-item">
                <span className={`status-dot ${session.locked ? "lock" : "ok"}`} />
                {session.locked ? "已锁定" : session.writable ? "可写" : "只读"}
              </span>
              <span className="status-item">格式 v{session.formatVersion || "—"}</span>
              <span className="status-item" title="当前解锁的密钥槽">
                密钥槽 {session.activeKeySlots}/{session.keySlotCapacity} · 活动 #
                {session.activeSlot + 1}
                {session.keyTableIndex !== null ? ` · 表 ${session.keyTableIndex === 0 ? "A" : "B"}` : ""}
              </span>
              {session.keyStatePending ? (
                <span className="status-item" style={{ color: "var(--warn)" }}>
                  <Icon name="alert" size={12} /> 密钥状态待提交
                </span>
              ) : null}
              <span className="status-item">{session.newestCommit ? `提交 #${session.newestCommit}` : ""}</span>
            </div>
          </main>
        </div>
      )}

      {/* context menu */}
      {context ? (
        <div
          className="ctx-menu"
          style={{
            left: Math.min(context.x, window.innerWidth - 230),
            top: Math.min(context.y, window.innerHeight - 330),
          }}
          onPointerDown={(e) => e.stopPropagation()}
        >
          {context.entry ? (
            <>
              <button className="ctx-item" onClick={() => { requestExtract(); setContext(null); }} disabled={!canRead}>
                提取所选 <span className="muted">{selection.size} 项</span>
              </button>
              {historyView ? (
                <button className="ctx-item" onClick={() => { requestRestore(); setContext(null); }} disabled={!canRestore || !selection.size}>
                  恢复所选到当前
                </button>
              ) : null}
              {context.entry.kind === "file" && !historyView ? (
                <button className="ctx-item" onClick={() => { requestReplace(context.entry); setContext(null); }} disabled={!canEdit}>
                  替换文件内容…
                </button>
              ) : null}
              <div className="ctx-sep" />
              <button className="ctx-item" onClick={() => { requestRename(context.entry); setContext(null); }} disabled={!canEdit}>
                重命名…
              </button>
              <button className="ctx-item" onClick={() => { requestMove(context.entry); setContext(null); }} disabled={!canEdit}>
                移动到…
              </button>
              <button className="ctx-item" onClick={() => { requestCopy(context.entry); setContext(null); }} disabled={!canEdit}>
                复制到…
              </button>
              <div className="ctx-sep" />
              <button className="ctx-item" onClick={() => { setModal({ kind: "properties", entry: context.entry! }); setContext(null); }}>
                属性
              </button>
              <button className="ctx-item danger" onClick={() => { requestDelete(); setContext(null); }} disabled={!canEdit}>
                删除
              </button>
            </>
          ) : (
            <>
              <button className="ctx-item" onClick={() => { requestAdd(); setContext(null); }} disabled={!canEdit}>
                添加文件…
              </button>
              <button className="ctx-item" onClick={() => { requestAddFolder(); setContext(null); }} disabled={!canEdit}>
                添加文件夹…
              </button>
              <button className="ctx-item" onClick={() => { requestMkdir(); setContext(null); }} disabled={!canEdit}>
                新建文件夹…
              </button>
              <div className="ctx-sep" />
              <button className="ctx-item" onClick={() => { requestExtract(); setContext(null); }} disabled={!canRead}>
                提取全部…
              </button>
              <button className="ctx-item" onClick={() => { session && reload(session.id); setContext(null); }} disabled={!canRead}>
                刷新
              </button>
            </>
          )}
        </div>
      ) : null}

      {/* toasts */}
      <div className="toasts">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.tone}`}>
            <Icon
              name={t.tone === "error" ? "alert" : t.tone === "success" ? "check" : "info"}
              size={15}
            />
            <span>{t.text}</span>
          </div>
        ))}
      </div>

      {/* dialogs */}
      {modal?.kind === "open" ? (
        <OpenPasswordDialog
          path={modal.path}
          onClose={() => setModal(null)}
          onOpened={onOpened}
        />
      ) : null}
      {modal?.kind === "create" ? (
        <CreateDialog
          defaultDir={session ? parentDir(session.path) : ""}
          onClose={() => setModal(null)}
          onStarted={(id, out) => {
            setJobPath(out);
            // Keep the previous archive open until the new one is really
            // committed: a failed create must not cost the user their session.
            pendingPrevSession.current = sessionRef.current?.id ?? null;
            jobTitles.current.set(id, "创建归档");
            setModal(null);
            launch("创建归档", async () => id);
          }}
        />
      ) : null}
      {modal?.kind === "unlock" && session ? (
        <UnlockDialog
          session={session}
          onClose={() => setModal(null)}
          onUnlocked={(v) => {
            setModal(null);
            setSession(v);
            reload(v.id);
          }}
        />
      ) : null}
      {modal?.kind === "changePassword" && session ? (
        <ChangePasswordDialog
          session={session}
          onClose={() => setModal(null)}
          onStarted={(id) => launch("修改密码", async () => id)}
        />
      ) : null}
      {modal?.kind === "rotateDek" && session ? (
        <RotateDekDialog
          session={session}
          onClose={() => setModal(null)}
          onStarted={(id) => launch("重新加密归档", async () => id)}
        />
      ) : null}
      {modal?.kind === "extract" && session ? (
        <ExtractDialog
          session={session}
          selected={[...selection]}
          historyCommit={modal.history && historyView ? historyView.commit : null}
          onClose={() => setModal(null)}
          onStarted={(id) =>
            launch(modal.history ? "提取历史版本" : "提取", async () => id)
          }
        />
      ) : null}
      {modal?.kind === "history" && session ? (
        <HistoryDialog
          session={session}
          onClose={() => setModal(null)}
          onBrowse={enterHistory}
        />
      ) : null}
      {modal?.kind === "compact" && session ? (
        <CompactDialog
          session={session}
          onClose={() => setModal(null)}
          onStarted={(id) => launch("整理归档", async () => id)}
        />
      ) : null}
      {modal?.kind === "migrate" && session ? (
        <MigrateDialog
          session={session}
          onClose={() => setModal(null)}
          onStarted={(id) => launch("迁移归档", async () => id)}
        />
      ) : null}
      {modal?.kind === "settings" ? (
        <SettingsDialog
          prefs={prefs}
          onClose={() => setModal(null)}
          onSaved={(p) => setPrefs(p)}
        />
      ) : null}
      {modal?.kind === "about" ? (
        <AboutDialog info={info} onClose={() => setModal(null)} />
      ) : null}
      {modal?.kind === "properties" && session ? (
        <PropertiesDialog
          entry={modal.entry}
          session={session}
          onClose={() => setModal(null)}
        />
      ) : null}
      {modal?.kind === "conflict" ? (
        <ConflictDialog
          names={modal.names}
          onClose={() => setModal(null)}
          onChoose={(policy) => {
            const paths = modal.paths;
            setModal(null);
            if (policy === "skip") addSkip(paths);
            else beginAdd(paths, "replace");
          }}
        />
      ) : null}
      {modal?.kind === "confirm" ? (
        <ConfirmDialog
          title={modal.title}
          body={modal.body}
          confirmLabel={modal.confirmLabel}
          danger={modal.danger}
          onClose={() => setModal(null)}
          onConfirm={modal.action}
        />
      ) : null}
      {modal?.kind === "prompt" ? (
        <PromptDialog
          title={modal.title}
          label={modal.label}
          initial={modal.initial}
          hint={modal.hint}
          submitLabel={modal.submitLabel}
          onClose={() => setModal(null)}
          onSubmit={modal.action}
        />
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Menu
// ---------------------------------------------------------------------------

interface MenuItem {
  label?: string;
  kbd?: string;
  onClick?: () => void;
  disabled?: boolean;
  sep?: boolean;
}

function Menu({
  id,
  label,
  items,
  open,
  setOpen,
}: {
  id: string;
  label: string;
  items: MenuItem[];
  open: string | null;
  setOpen: (v: string | null) => void;
}) {
  const isOpen = open === id;
  return (
    <div className="menu-root">
      <button
        className={`menu-btn${isOpen ? " open" : ""}`}
        onPointerDown={(e) => {
          e.stopPropagation();
          setOpen(isOpen ? null : id);
        }}
      >
        {label}
      </button>
      {isOpen ? (
        <div className="menu-pop" onPointerDown={(e) => e.stopPropagation()}>
          {items.map((it, i) =>
            it.sep ? (
              <div className="menu-sep" key={`sep-${i}`} />
            ) : (
              <button
                key={it.label ?? `item-${i}`}
                className="menu-item"
                disabled={it.disabled}
                onClick={() => {
                  setOpen(null);
                  it.onClick?.();
                }}
              >
                <span>{it.label}</span>
                {it.kbd ? <kbd>{it.kbd}</kbd> : null}
              </button>
            ),
          )}
        </div>
      ) : null}
    </div>
  );
}



