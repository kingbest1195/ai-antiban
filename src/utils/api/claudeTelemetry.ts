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
