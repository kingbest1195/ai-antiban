import type { StartupProof } from "../startupProof";

const mockRestartedApps = new Set<string>();

/** Помечает ИИ-приложение как перезапущенное после защиты в mock-режиме. */
export function markMockAiAppRestarted(appName: string): void {
  mockRestartedApps.add(appName);
}

/** Сбрасывает mock-состояние перезапусков (для тестов). */
export function resetMockStartupProof(): void {
  mockRestartedApps.clear();
}

/** Мок для не-Tauri окружения: защита включена за 1,4 с, ChatGPT запущен позже, Claude — раньше защиты. */
export function mockStartupProof(): StartupProof {
  const started = 1_700_000_000_000;
  const protectionOn = started + 1400;
  const claudeRestarted = mockRestartedApps.has("Claude");
  return {
    process_started_ms: started,
    proxy_bound_ms: started + 900,
    protection_on_ms: protectionOn,
    protection_delay_ms: 1400,
    apps: [
      { name: "ChatGPT", started_at_ms: protectionOn + 6000, verdict: "after_protection" },
      {
        name: "Claude",
        started_at_ms: claudeRestarted ? protectionOn + 8000 : started - 20_000,
        verdict: claudeRestarted ? "after_protection" : "before_protection",
      },
    ],
    log_path: "/mock/zastava/startup.log",
  };
}
