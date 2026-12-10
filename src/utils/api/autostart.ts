import { isTauri, tauriInvoke } from "./client";

export type ClaudeAutostartPlatform = "windows" | "macos" | "other";

export type ClaudeAutostartSource =
  | "msix_startup"
  | "hkcu_run"
  | "macos_login_items";

export type ClaudeStartupProofVerdict =
  | "before_protection"
  | "after_protection"
  | "unknown";

/** Статус автозапуска Claude Desktop (F3: `ClaudeStartup` / `HKCU\...\Run` / macOS Login Items). */
export interface ClaudeAutostartStatus {
  installed: boolean;
  platform: ClaudeAutostartPlatform | string;
  enabled: boolean | null;
  policy_locked: boolean;
  source: ClaudeAutostartSource | string | null;
  startup_proof: ClaudeStartupProofVerdict | string | null;
  can_disable_one_click: boolean;
  detail: string | null;
}

const DEFAULT_MOCK_CLAUDE_AUTOSTART: ClaudeAutostartStatus = {
  installed: false,
  platform: "macos",
  enabled: null,
  policy_locked: false,
  source: null,
  startup_proof: null,
  can_disable_one_click: false,
  detail: null,
};

let mockClaudeAutostart: ClaudeAutostartStatus = { ...DEFAULT_MOCK_CLAUDE_AUTOSTART };
let mockCanRestore = false;

export function setMockClaudeAutostartStatus(
  next: Partial<ClaudeAutostartStatus>,
): void {
  mockClaudeAutostart = { ...DEFAULT_MOCK_CLAUDE_AUTOSTART, ...next };
}

export function resetMockClaudeAutostartStatus(): void {
  mockClaudeAutostart = { ...DEFAULT_MOCK_CLAUDE_AUTOSTART };
  mockCanRestore = false;
}

/** Быстрая неблокирующая проверка статуса автозапуска Claude Desktop (< 5 мс). */
export async function getClaudeAutostartStatus(): Promise<ClaudeAutostartStatus> {
  if (isTauri()) {
    return await tauriInvoke<ClaudeAutostartStatus>("get_claude_autostart_status");
  }
  return { ...mockClaudeAutostart };
}

/** Отключает автозапуск Claude Desktop на Windows в 1 клик (без UAC, с сохранением отката). */
export async function disableClaudeAutostart(): Promise<ClaudeAutostartStatus> {
  if (isTauri()) {
    return await tauriInvoke<ClaudeAutostartStatus>("disable_claude_autostart");
  }
  if (mockClaudeAutostart.policy_locked) {
    throw new Error(
      "Автозапуск Claude Desktop включён системной политикой (EnabledByPolicy) и не может быть отключён без администратора.",
    );
  }
  if (mockClaudeAutostart.installed && mockClaudeAutostart.enabled === true) {
    mockCanRestore = true;
    mockClaudeAutostart = {
      ...mockClaudeAutostart,
      enabled: false,
      can_disable_one_click: false,
      detail: "Автозапуск Claude Desktop отключён.",
    };
  }
  return { ...mockClaudeAutostart };
}

/** Откатывает последнее отключение автозапуска Claude Desktop на Windows. */
export async function restoreClaudeAutostart(): Promise<ClaudeAutostartStatus> {
  if (isTauri()) {
    return await tauriInvoke<ClaudeAutostartStatus>("restore_claude_autostart");
  }
  if (!mockCanRestore) {
    throw new Error("Снимок отката автозапуска Claude не найден.");
  }
  mockCanRestore = false;
  mockClaudeAutostart = {
    ...mockClaudeAutostart,
    enabled: true,
    can_disable_one_click: !mockClaudeAutostart.policy_locked,
    detail: "Claude Desktop запускается при входе в систему (до VPN и Заставы).",
  };
  return { ...mockClaudeAutostart };
}

/** Открывает системные параметры автозапуска (macOS Login Items / Windows Startup Apps). */
export async function openOsLoginItemsSettings(): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("open_os_login_items_settings");
  }
}
