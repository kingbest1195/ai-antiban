import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ClaudePrivacyCard, ClaudePrivacyDetails, claudePrivacyBadgeOf } from "./index";
import type { ClaudeTelemetryStatus } from "../../utils/api/claudeTelemetry";

function makeStatus(overrides: Partial<ClaudeTelemetryStatus> = {}): ClaudeTelemetryStatus {
  return {
    profile: "safe",
    verification: "protected",
    applied_at_unix: 1_700_000_000,
    strict_mode: false,
    include_shell_env: true,
    gateway_shield_active: true,
    telemetry_blocked_count: 4,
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

describe("ClaudePrivacyCard & Proof-of-Privacy UI", () => {
  it("maps all 4 Proof-of-Privacy verification states to clear Russian badges", () => {
    expect(claudePrivacyBadgeOf("protected")).toEqual({ label: "Выключена (защищено)", tone: "ok" });
    expect(claudePrivacyBadgeOf("partial_restart_needed").label).toContain("перезапустите открытый Claude");
    expect(claudePrivacyBadgeOf("partial_config_only").label).toContain("включите шлюз Zastava");
    expect(claudePrivacyBadgeOf("off")).toEqual({ label: "Включена", tone: "neutral" });
  });

  it("renders Safe mode, Strict warning, and expandable 3-layer details", () => {
    const html = renderToStaticMarkup(
      createElement(ClaudePrivacyCard, {
        initialStatus: makeStatus({ profile: "safe", verification: "protected", telemetry_blocked_count: 7 }),
      }),
    );
    expect(html).toContain("Телеметрия Claude");
    expect(html).toContain("Выключена (защищено)");
    expect(html).toContain("Безопасная тишина");
    expect(html).toContain("Заблокировано запросов: 7");

    const strictHtml = renderToStaticMarkup(
      createElement(ClaudePrivacyCard, {
        initialStatus: makeStatus({ profile: "strict", strict_mode: true, verification: "partial_restart_needed" }),
      }),
    );
    expect(strictHtml).toContain("Remote Control");
    expect(strictHtml).toContain("перезапустите открытый Claude/терминал");

    const detailsHtml = renderToStaticMarkup(
      createElement(ClaudePrivacyDetails, {
        status: makeStatus({
          stale_processes_count: 1,
          live_processes: [{ pid: 4242, name: "claude", started_at_unix: 1_699_999_000, needs_restart: true }],
        }),
      }),
    );
    expect(detailsHtml).toContain("Технические параметры");
    expect(detailsHtml).toContain("пользовательские интеграции с Sentry");
    expect(detailsHtml).toContain("claude (PID 4242)");
  });
});
