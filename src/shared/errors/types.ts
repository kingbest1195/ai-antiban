/** Уровень спокойствия ошибки (§8.1): 0 — тихое авто-восстановление, 1 — тост/inline, 2 — баннер, 3 — критический попап. */
export type ErrorCalmLevel = 0 | 1 | 2 | 3;

export type ErrorCode =
  | "DNS_TIMEOUT"
  | "ROUTE_CONNECTION_REFUSED"
  | "ROUTE_EXPIRED"
  | "UPSTREAM_TIMEOUT"
  | "OS_PERMISSION_DENIED"
  | "INVALID_PROXY_FORMAT"
  | "KEY_CONFIG_INVALID"
  | "TLS_HANDSHAKE_FAILED"
  | "REMOTE_HTTP_ERROR"
  | "APP_DIR_NOT_FOUND"
  | "BACKGROUND_TASK_FAILED"
  | "CLIPBOARD_ERROR"
  | "PROXY_RELAY_FAILED"
  | "CONNECTION_HELD_BY_GUARD"
  | "OS_SETTINGS_OPEN_FAILED"
  | "INVALID_IP_FORMAT"
  | "ALLOW_GUARD_NOT_RUNNING"
  | "ALLOW_BLOCKED_BY_MANUAL_KILLSWITCH"
  | "ALLOW_ALERT_STALE"
  | "ALLOW_AUDIT_PENDING"
  | "SYSPROXY_DISABLE_ADMIN_AUTH"
  | "SYSPROXY_PARTIAL_RESTORE"
  | "TUNNEL_APPROVAL_REQUIRED"
  | "TUNNEL_SYSTEM_UNAVAILABLE"
  | "BUG_REPORT_NETWORK"
  | "BUG_REPORT_RATE_LIMIT"
  | "BUG_REPORT_TOO_LARGE"
  | "BUG_REPORT_VALIDATION"
  | "UPDATE_NETWORK"
  | "UPDATE_SIGNATURE"
  | "UPDATE_NO_RELEASE"
  | "UPDATE_INSTALL"
  | "UPDATE_INSTALL_RESTORED"
  | "UNKNOWN_ERROR";

export type ErrorActionKind = "retry" | "open_routes" | "elevate_password" | "none";

export interface ErrorCatalogEntry {
  code: ErrorCode;
  level: ErrorCalmLevel;
  escalatedLevel?: ErrorCalmLevel;
  title: string;
  description: string;
  actionLabel?: string;
  actionKind?: ErrorActionKind;
}

export interface HumanizedError {
  code: ErrorCode;
  level: ErrorCalmLevel;
  title: string;
  description: string;
  actionLabel?: string;
  actionKind: ErrorActionKind;
  rawDetail: string;
  dedupKey: string;
  transientGraceMs?: number;
}

export interface HumanizeOptions {
  /** Длительность сбоя в мс: при < 4000 мс транзиентные ошибки остаются на уровне 0. */
  elapsedMs?: number;
  /** Маскировать IP-адреса в `rawDetail` для режима скрытия IP. */
  hideIpMode?: boolean;
}

export const TRANSIENT_AUTO_RECOVER_MS = 4_000;
export const TOAST_CALM_AUTO_HIDE_MS = 5_200;
export const TOAST_ERROR_AUTO_HIDE_MS = 12_000;
export const MAX_VISIBLE_TOASTS = 3;
