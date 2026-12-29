import { maskIpsInText } from "../lib/format";
import { ERROR_CATALOG } from "./catalog";
import { TRANSIENT_AUTO_RECOVER_MS } from "./types";
import type { ErrorCode, HumanizeOptions, HumanizedError } from "./types";

const CMD_ERR_RE = /^\[ERR:([A-Z0-9_]+)\]\s*(.*)$/s;

const ALLOW_CODE_MAP: Record<string, ErrorCode> = {
  guard_not_running: "ALLOW_GUARD_NOT_RUNNING",
  blocked_by_manual_killswitch: "ALLOW_BLOCKED_BY_MANUAL_KILLSWITCH",
  alert_stale: "ALLOW_ALERT_STALE",
  audit_pending: "ALLOW_AUDIT_PENDING",
};

const UPDATE_FAILURE_MAP: Record<string, ErrorCode> = {
  network: "UPDATE_NETWORK",
  signature: "UPDATE_SIGNATURE",
  "no-release": "UPDATE_NO_RELEASE",
  install: "UPDATE_INSTALL",
  "install-restored": "UPDATE_INSTALL_RESTORED",
};

interface PatternRule {
  code: ErrorCode;
  patterns: RegExp[];
}

const PATTERN_RULES: PatternRule[] = [
  {
    code: "SYSPROXY_DISABLE_ADMIN_AUTH",
    patterns: [/\bDISABLE_ADMIN_AUTH:/i],
  },
  {
    code: "SYSPROXY_PARTIAL_RESTORE",
    patterns: [
      /Часть системных настроек сейчас восстановить нельзя/i,
      /активный VPN держит временные настройки DNS/i,
    ],
  },
  {
    code: "CONNECTION_HELD_BY_GUARD",
    patterns: [/Connection hold superseded/i, /Connection held and blocked by Zastava Risk Auditor/i],
  },
  {
    code: "DNS_TIMEOUT",
    patterns: [
      /entry DNS lookup timed out/i,
      /entry DNS fallback timed out/i,
      /entry DNS fallback found no addresses/i,
    ],
  },
  {
    code: "ROUTE_CONNECTION_REFUSED",
    patterns: [/Connection refused/i, /Connection not allowed by ruleset/i, /Connection reset/i],
  },
  {
    code: "ROUTE_EXPIRED",
    patterns: [/route key has expired/i, /срок действия ключа истёк/i],
  },
  {
    code: "TUNNEL_APPROVAL_REQUIRED",
    patterns: [/ApprovalRequired/i, /needsApproval/i, /(?:^|\D)-413\b/, /\bprovisioning\b/i],
  },
  {
    code: "TUNNEL_SYSTEM_UNAVAILABLE",
    patterns: [/zastava-ne-host/i, /\bSIGKILL\b/i, /exit signal:\s*9\b/i],
  },
  {
    code: "UPSTREAM_TIMEOUT",
    patterns: [/chained proxy connect timed out/i, /timed out/i, /\bETIMEDOUT\b/i],
  },
  {
    code: "OS_PERMISSION_DENIED",
    patterns: [/PermissionDenied/i, /Access is denied/i, /Operation not permitted/i, /\bos error (1|5|13)\b/i],
  },
  {
    code: "INVALID_PROXY_FORMAT",
    patterns: [
      /Invalid SOCKS version/i,
      /Invalid SOCKS response version/i,
      /invalid proxy url/i,
      /invalid port/i,
      /relative url/i,
      /parse error/i,
      /empty host/i,
    ],
  },
  {
    code: "KEY_CONFIG_INVALID",
    patterns: [/Key has no entry nodes/i, /Invalid entry (address|username|password)/i],
  },
  {
    code: "TLS_HANDSHAKE_FAILED",
    patterns: [/TLS setup failed/i, /\bcertificate\b/i, /\bhandshake\b/i, /unexpected eof/i, /\bEOF\b/],
  },
  {
    code: "REMOTE_HTTP_ERROR",
    patterns: [/catalog v2 HTTP/i, /\bHTTP [45]\d{2}\b/i, /\bstatus (502|503|504|403|404|429)\b/i],
  },
  {
    code: "APP_DIR_NOT_FOUND",
    patterns: [/Failed to resolve app data dir/i, /Домашняя директория/i, /\bos error 2\b/i, /No such file/i],
  },
  {
    code: "BACKGROUND_TASK_FAILED",
    patterns: [/\btask failed\b/i],
  },
  {
    code: "CLIPBOARD_ERROR",
    patterns: [
      /Failed to serialize diagnostic bundle/i,
      /pbcopy failed/i,
      /Failed to spawn pbcopy/i,
      /\bClipboard\b/i,
    ],
  },
  {
    code: "PROXY_RELAY_FAILED",
    patterns: [
      /Failed to connect to target/i,
      /Failed to send request to target/i,
      /Failed to bind audit entry relay/i,
      /Route egress lookup failed/i,
    ],
  },
  {
    code: "OS_SETTINGS_OPEN_FAILED",
    patterns: [/Failed to open (macOS|Windows) .* settings/i],
  },
  {
    code: "INVALID_IP_FORMAT",
    patterns: [/Invalid IPv4 (format|octet)/i],
  },
  {
    code: "ALLOW_GUARD_NOT_RUNNING",
    patterns: [/\bguard_not_running\b/i],
  },
  {
    code: "ALLOW_BLOCKED_BY_MANUAL_KILLSWITCH",
    patterns: [/\bblocked_by_manual_killswitch\b/i],
  },
  {
    code: "ALLOW_ALERT_STALE",
    patterns: [/\balert_stale\b/i],
  },
  {
    code: "ALLOW_AUDIT_PENDING",
    patterns: [/\baudit_pending\b/i],
  },
];

function extractRawError(err: unknown): { explicitCode?: ErrorCode; raw: string } {
  if (err && typeof err === "object") {
    const rec = err as Record<string, unknown>;
    if (typeof rec.code === "string" && rec.code in ALLOW_CODE_MAP) {
      const msg = typeof rec.message === "string" ? rec.message : rec.code;
      return { explicitCode: ALLOW_CODE_MAP[rec.code], raw: msg };
    }
    if (typeof rec.kind === "string" && rec.kind in UPDATE_FAILURE_MAP) {
      const msg =
        typeof rec.message === "string" && rec.message.trim().length > 0
          ? rec.message
          : rec.kind;
      return { explicitCode: UPDATE_FAILURE_MAP[rec.kind], raw: msg };
    }
    if (typeof rec.message === "string") {
      return parsePrefixedError(rec.message);
    }
  }
  if (typeof err === "string") {
    return parsePrefixedError(err);
  }
  return { raw: String(err ?? "") };
}

function parsePrefixedError(raw: string): { explicitCode?: ErrorCode; raw: string } {
  const m = CMD_ERR_RE.exec(raw.trim());
  if (!m) return { raw };
  const candidate = m[1] as ErrorCode;
  if (candidate in ERROR_CATALOG) {
    return { explicitCode: candidate, raw: m[2] || raw };
  }
  return { raw };
}

function resolveCode(explicitCode: ErrorCode | undefined, raw: string): ErrorCode {
  if (explicitCode) return explicitCode;
  for (const rule of PATTERN_RULES) {
    if (rule.patterns.some((re) => re.test(raw))) {
      return rule.code;
    }
  }
  return "UNKNOWN_ERROR";
}

/** Преобразует любую техническую ошибку в спокойный русский объект для UI (§8.1–8.2). */
export function humanizeAppError(err: unknown, options: HumanizeOptions = {}): HumanizedError {
  const { explicitCode, raw } = extractRawError(err);
  const code = resolveCode(explicitCode, raw);
  const entry = ERROR_CATALOG[code];

  let level = entry.level;
  if (entry.escalatedLevel !== undefined) {
    const transient = options.elapsedMs !== undefined && options.elapsedMs < TRANSIENT_AUTO_RECOVER_MS;
    level = transient ? 0 : entry.escalatedLevel;
  }

  const rawDetail = maskIpsInText(raw.trim() || code, Boolean(options.hideIpMode));
  return {
    code,
    level,
    title: entry.title,
    description: entry.description,
    actionLabel: entry.actionLabel,
    actionKind: entry.actionKind ?? "none",
    rawDetail,
    dedupKey: `err:${code}`,
    transientGraceMs: entry.escalatedLevel !== undefined ? TRANSIENT_AUTO_RECOVER_MS : undefined,
  };
}

/** Возвращает спокойную русскую строку для inline-полей ошибок (`setError`, `setAuditError`). */
export function humanizeErrorText(err: unknown, options: HumanizeOptions = {}): string {
  const h = humanizeAppError(err, options);
  return `${h.title}. ${h.description}`;
}
