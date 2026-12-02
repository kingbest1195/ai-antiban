import { isTauri, tauriInvoke } from "./client";
import { markMockAiAppRestarted, mockStartupProof } from "./mocks/startupProof";

export type StartupVerdict = "after_protection" | "before_protection" | "unknown";

export const RESTARTABLE_AI_APPS = new Set(["ChatGPT", "Claude", "Cursor", "Antigravity", "VSCode"]);

export function isRestartableAiApp(name: string): boolean {
  return RESTARTABLE_AI_APPS.has(name) || name === "Visual Studio Code" || name === "VS Code";
}

export interface StartupProofApp {
  name: string;
  /** Unix epoch, мс. */
  started_at_ms: number | null;
  verdict: StartupVerdict;
}

/** Контракт `get_startup_proof` (snake_case, без переименований). */
export interface StartupProof {
  /** Unix epoch, мс. */
  process_started_ms: number;
  proxy_bound_ms: number | null;
  protection_on_ms: number | null;
  /** protection_on_ms - process_started_ms, относительные мс. */
  protection_delay_ms: number | null;
  apps: StartupProofApp[];
  log_path: string | null;
}

/** Доказательство порядка запуска: когда включилась защита и когда стартовали фоновые ИИ-приложения. */
export async function getStartupProof(): Promise<StartupProof> {
  if (isTauri()) {
    return await tauriInvoke<StartupProof>("get_startup_proof");
  }
  return mockStartupProof();
}

/** Открывает журнал запуска во внешнем приложении. Ошибка команды пробрасывается строкой. */
export async function openStartupLog(): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("open_startup_log");
  }
}

/** Мягко перезапускает поддерживаемое ИИ-приложение, чтобы его трафик пошёл через Заставу. */
export async function restartAiApp(appName: string): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("restart_ai_app", { appName });
    return;
  }
  markMockAiAppRestarted(appName);
}
