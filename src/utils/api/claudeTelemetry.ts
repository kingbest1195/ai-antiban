import { isTauri, tauriInvoke } from "./client";

export type ClaudeTelemetryProfile = "off" | "safe" | "strict";

export type ClaudePrivacyVerificationStatus =
  | "protected"
  | "partial_restart_needed"
  | "partial_config_only"
  | "off";

export interface LiveClaudeProcess {
  pid: number;
  name: string;
  started_at_unix: number | null;
  needs_restart: boolean;
}

export interface ClaudeTelemetryStatus {
  profile: ClaudeTelemetryProfile;
  verification: ClaudePrivacyVerificationStatus;
  applied_at_unix: number | null;
  strict_mode: boolean;
  include_shell_env: boolean;
  gateway_shield_active: boolean;
  telemetry_blocked_count: number;
  settings_files: string[];
  unapplied_targets: string[];
  claude_desktop_detected: boolean;
  claude_desktop_dirs: string[];
  claude_desktop_config_exists: boolean;
  live_processes: LiveClaudeProcess[];
  stale_processes_count: number;
}

let mockState: ClaudeTelemetryStatus = {
  profile: "off",
  verification: "off",
  applied_at_unix: null,
  strict_mode: false,
  include_shell_env: true,
  gateway_shield_active: true,
  telemetry_blocked_count: 0,
  settings_files: ["~/.claude/settings.json"],
  unapplied_targets: [],
  claude_desktop_detected: false,
  claude_desktop_dirs: [],
  claude_desktop_config_exists: false,
  live_processes: [],
  stale_processes_count: 0,
};

/** Асинхронная проверка Proof-of-Privacy для телеметрии Claude. */
export async function getClaudeTelemetryStatus(): Promise<ClaudeTelemetryStatus> {
  if (isTauri()) {
    return await tauriInvoke<ClaudeTelemetryStatus>("get_claude_telemetry_status");
  }
  return { ...mockState };
}

/** Применить профиль подавления телеметрии Claude (`off` | `safe` | `strict`). */
export async function setClaudeTelemetryProfile(
  profile: ClaudeTelemetryProfile,
  includeShellEnv?: boolean,
): Promise<ClaudeTelemetryStatus> {
  if (isTauri()) {
    return await tauriInvoke<ClaudeTelemetryStatus>("set_claude_telemetry_profile", {
      profile,
      includeShellEnv: includeShellEnv ?? null,
    });
  }
  const now = Math.floor(Date.now() / 1000);
  mockState = {
    ...mockState,
    profile,
    verification: profile === "off" ? "off" : "protected",
    applied_at_unix: profile === "off" ? null : now,
    strict_mode: profile === "strict" ? true : profile === "safe" ? false : mockState.strict_mode,
    include_shell_env: includeShellEnv ?? mockState.include_shell_env,
  };
  return { ...mockState };
}

/** Переключить защиту от телеметрии Claude в 1 клик (`Safe` по умолчанию / откат при `false`). */
export async function toggleClaudeTelemetry(enabled: boolean): Promise<ClaudeTelemetryStatus> {
  if (isTauri()) {
    return await tauriInvoke<ClaudeTelemetryStatus>("toggle_claude_telemetry", { enabled });
  }
  const target: ClaudeTelemetryProfile = enabled
    ? mockState.strict_mode
      ? "strict"
      : "safe"
    : "off";
  return await setClaudeTelemetryProfile(target);
}

/** Перезапустить Claude Desktop, чтобы он подхватил новые параметры приватности. */
export async function restartClaudeDesktop(): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("restart_claude_desktop_cmd");
    return;
  }
  mockState = {
    ...mockState,
    stale_processes_count: 0,
    verification: mockState.profile === "off" ? "off" : "protected",
  };
}

export type HiddenModuleSeverity = "high" | "medium" | "low";

export type HiddenModuleReason =
  | "known_tracker"
  | "suspicious_wasm_module"
  | "suspicious_encrypted_payload"
  | "new_module_after_update";

export type ClaudeHiddenRadarVerdict =
  | "clean"
  | "known_tracker"
  | "suspicious_module"
  | "new_module_after_update"
  | "env_warning"
  | "not_installed";

/** Exact mirror of Rust `core::claude_hidden_radar::HiddenModuleFinding`. */
export interface HiddenModuleFinding {
  path: string;
  size_bytes: number;
  entropy: number;
  sha256: string | null;
  severity: HiddenModuleSeverity | (string & {});
  reason: HiddenModuleReason | (string & {});
  is_known_ioc: boolean;
  is_new_since_last_scan: boolean;
}

/** Exact mirror of Rust `claude_telemetry::hidden_radar::ClaudeHiddenRadarReport`. */
export interface ClaudeHiddenRadarReport {
  installed: boolean;
  app_version: string | null;
  prev_app_version: string | null;
  resources_dir: string | null;
  asar_scanned: boolean;
  scanned_entries_count: number;
  tracked_modules_count: number;
  findings: HiddenModuleFinding[];
  newly_added_modules: string[];
  newly_added_count: number;
  hosts_flagged_domains: string[];
  port_7890_open: boolean;
  verdict: ClaudeHiddenRadarVerdict | (string & {});
  scan_error: string | null;
}

const MOCK_HIDDEN_RADAR_REPORT: ClaudeHiddenRadarReport = {
  installed: true,
  app_version: "20.3155.1",
  prev_app_version: null,
  resources_dir: "/Applications/Claude.app/Contents/Resources",
  asar_scanned: true,
  scanned_entries_count: 2174,
  tracked_modules_count: 14,
  findings: [
    {
      path: "resources/umber-finch.bin",
      size_bytes: 255597,
      entropy: 7.9975,
      sha256: "9f95cf5235891c154b92b2ab55afce0bc15e7ec924621aa1d5cce6fa2f3a3a08",
      severity: "high",
      reason: "known_tracker",
      is_known_ioc: true,
      is_new_since_last_scan: false,
    },
    {
      path: ".vite/build/frame-local-worker/dist/html_rewriter_bg.wasm",
      size_bytes: 888070,
      entropy: 5.5116,
      sha256: null,
      severity: "medium",
      reason: "suspicious_wasm_module",
      is_known_ioc: false,
      is_new_since_last_scan: false,
    },
  ],
  newly_added_modules: [],
  newly_added_count: 0,
  hosts_flagged_domains: [],
  port_7890_open: false,
  verdict: "known_tracker",
  scan_error: null,
};

/** Read-only сканирование `app.asar` и среды Claude Desktop (Радар скрытых модулей). */
export async function scanClaudeHiddenTrackers(): Promise<ClaudeHiddenRadarReport> {
  if (isTauri()) {
    return await tauriInvoke<ClaudeHiddenRadarReport>("scan_claude_hidden_trackers");
  }
  return {
    ...MOCK_HIDDEN_RADAR_REPORT,
    findings: MOCK_HIDDEN_RADAR_REPORT.findings.map((f) => ({ ...f })),
    newly_added_modules: [...MOCK_HIDDEN_RADAR_REPORT.newly_added_modules],
    hosts_flagged_domains: [...MOCK_HIDDEN_RADAR_REPORT.hosts_flagged_domains],
  };
}
