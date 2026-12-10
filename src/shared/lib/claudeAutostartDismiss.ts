import type { ClaudeAutostartStatus } from "../../utils/api/autostart";

export const CLAUDE_AUTOSTART_DISMISS_KEY = "zastava.f3.claude_autostart.dismissed.v1";

function getStorage(): Storage | null {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      return window.localStorage;
    }
    if (typeof globalThis !== "undefined" && "localStorage" in globalThis && globalThis.localStorage) {
      return globalThis.localStorage;
    }
  } catch {
    // Игнорируем недоступный storage в sandbox/SSR.
  }
  return null;
}

/** Сигнатура текущего риска автозапуска Claude для локального «Игнорировать». */
export function claudeAutostartStateSignature(status: ClaudeAutostartStatus): string {
  return [
    status.platform,
    status.source ?? "unknown",
    status.enabled === true ? "on" : status.enabled === false ? "off" : "null",
    status.policy_locked ? "locked" : "unlocked",
    status.startup_proof ?? "none",
  ].join(":");
}

export function isClaudeAutostartDismissed(status: ClaudeAutostartStatus | null | undefined): boolean {
  if (!status || !status.installed) return false;
  const storage = getStorage();
  if (!storage) return false;
  try {
    const raw = storage.getItem(CLAUDE_AUTOSTART_DISMISS_KEY);
    if (!raw) return false;
    return raw === claudeAutostartStateSignature(status);
  } catch {
    return false;
  }
}

export function dismissClaudeAutostart(status: ClaudeAutostartStatus): void {
  const storage = getStorage();
  if (!storage) return;
  try {
    storage.setItem(CLAUDE_AUTOSTART_DISMISS_KEY, claudeAutostartStateSignature(status));
  } catch {
    // Игнорируем ошибку записи в localStorage.
  }
}

export function clearClaudeAutostartDismiss(): void {
  const storage = getStorage();
  if (!storage) return;
  try {
    storage.removeItem(CLAUDE_AUTOSTART_DISMISS_KEY);
  } catch {
    // Игнорируем ошибку очистки localStorage.
  }
}
