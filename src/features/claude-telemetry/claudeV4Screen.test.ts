import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ClaudeTelemetryStatus } from "../../utils/api/claudeTelemetry";
import { ClaudePrivacyV4Card, ClaudeV4Screen } from "./index";

function makeTelemetryStatus(overrides: Partial<ClaudeTelemetryStatus> = {}): ClaudeTelemetryStatus {
  return {
    profile: "safe",
    verification: "protected",
    applied_at_unix: 1_700_000_000,
    strict_mode: false,
    include_shell_env: true,
    gateway_shield_active: true,
    telemetry_blocked_count: 9,
    settings_files: ["~/.claude/settings.json"],
    unapplied_targets: [],
    claude_desktop_detected: true,
    claude_desktop_dirs: ["~/Library/Application Support/Claude"],
    claude_desktop_config_exists: true,
    live_processes: [],
    stale_processes_count: 0,
    ...overrides,
  };
}

describe("ClaudeV4Screen & ClaudePrivacyV4Card", () => {
  it("renders Proof-of-Privacy Safe mode, counter, Collapse, and data-explain markers", () => {
    const html = renderToStaticMarkup(
      createElement(ClaudeV4Screen, {
        initialTelemetryStatus: makeTelemetryStatus({
          profile: "safe",
          verification: "protected",
          telemetry_blocked_count: 14,
        }),
      }),
    );

    expect(html).toContain('data-testid="claude-v4-screen"');
    expect(html).toContain('data-provider="claude"');
    expect(html).toContain("za5-wv is-quiet");
    expect(html).toContain("Тишина Claude");
    expect(html).not.toContain("Тишина Claude · без телеметрии");
    expect(html).toContain("Включена (защищено)");
    expect(html).toContain("Безопасный (рекомендуем)");
    expect(html).toContain("Максимальный");
    expect(html).not.toContain("(Strict)");
    expect(html).not.toContain("mcpServers");
    expect(html).not.toContain("event_logging");
    expect(html).toContain("Заблокировано запросов: 14");
    expect(html).toContain("Что именно отключено");
    expect(html).toContain("Технические параметры");
    expect(html).toContain("za-collapse");
    expect(html).toContain('data-explain="silence"');
    expect(html).toContain('data-explain="strict"');
    expect(html).toContain('data-explain="clean"');
    expect(html).toContain('data-explain="claudeMultiAccount"');
    expect(html).toContain("Что переключает и очищает Застава");
    expect(html).toContain("Claude Code CLI + Keychain");
    // Bug #6: data-explain="strict" ONLY on "Максимальный", never wrapping "Безопасный"
    expect(html).not.toContain('class="zs-claude-v4__seg-wrap" data-explain="strict"');
    expect(html).toMatch(/<button[^>]*data-explain="strict"[^>]*>Максимальный<\/button>/);
    expect(html).not.toMatch(/<button[^>]*data-explain="strict"[^>]*>Безопасный \(рекомендуем\)<\/button>/);
    // Профили Claude Desktop (§11.5 #20)
    expect(html).toContain("Профили Claude");
  });

  it("renders Strict warning and restart banner with data-explain=restart when stale processes exist", () => {
    const html = renderToStaticMarkup(
      createElement(ClaudePrivacyV4Card, {
        initialStatus: makeTelemetryStatus({
          profile: "strict",
          strict_mode: true,
          verification: "partial_restart_needed",
          stale_processes_count: 2,
          live_processes: [
            { pid: 101, name: "claude", started_at_unix: 1_699_999_000, needs_restart: true },
          ],
        }),
      }),
    );

    expect(html).toContain("Remote Control");
    expect(html).toContain("5-минутным");
    expect(html).toContain("Перезапустите открытые окна Claude");
    expect(html).toContain("Перезапустить Claude Desktop");
    expect(html).toContain("Если Claude Code запущен в терминале — просто перезапустите окно терминала.");
    expect(html).toContain("Обнаружено запущенных процессов до применения настроек: 2");
    expect(html).toContain('data-explain="restart"');
  });

  it("renders partial_config_only and off verification badges", () => {
    const partialHtml = renderToStaticMarkup(
      createElement(ClaudePrivacyV4Card, {
        initialStatus: makeTelemetryStatus({ verification: "partial_config_only" }),
      }),
    );
    expect(partialHtml).toContain("включите шлюз Zastava для сетевого щита");

    const offHtml = renderToStaticMarkup(
      createElement(ClaudePrivacyV4Card, {
        initialStatus: makeTelemetryStatus({ profile: "off", verification: "off" }),
      }),
    );
    expect(offHtml).toContain("Выключена");
  });
});
