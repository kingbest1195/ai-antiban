import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { AppCoverageItem, CoverageSnapshot } from "../../types";
import { CoverageAppRow } from "./CoverageAppRow";
import { ProgramsV4Screen } from "./ProgramsV4Screen";

const agApp = (over: Partial<AppCoverageItem> = {}): AppCoverageItem => ({
  id: "antigravity",
  name: "Antigravity",
  category: "ide",
  installed: true,
  status: "off",
  requests_seen: 0,
  ai_requests: 0,
  pac_fetches: 0,
  last_seen_ms: null,
  manual_steps: ["launch_with_env"],
  detail: "Antigravity не использует прокси Заставы: агент может ходить напрямую",
  bypass_suspected: true,
  ...over,
});

describe("ProgramsV4Screen & CoverageAppRow: Antigravity и якорь #programs-terminal-section", () => {
  it("ProgramsV4Screen ставит id='programs-terminal-section' на секцию «Терминал»", () => {
    const noop = () => {};
    const snap: CoverageSnapshot = {
      sysproxy_enabled: true,
      cli_protection_enabled: true,
      chained_proxy: null,
      gateway_addr: "127.0.0.1:40111",
      pac_url: "http://127.0.0.1:40111/proxy.pac",
      generated_at_ms: 1,
      cli_mode: "ai_only",
      apps: [agApp()],
    };

    const html = renderToStaticMarkup(
      createElement(ProgramsV4Screen, {
        overview: {
          reports: {},
          activeReport: null,
          state: null,
          refreshing: false,
          auditError: null,
          currentIp: "1.1.1.1",
          trustScore: 100,
          gatewayStats: null,
          updateInfo: null,
          coverageSnapshot: snap,
          sysproxyActive: true,
          cliProtected: true,
          killswitchFrozen: false,
          onToggleSysproxy: noop,
          onToggleCli: noop,
          onToggleKillswitch: noop,
          onCopyIp: noop,
          onPinIp: noop,
          onUnpinIp: noop,
          onToggleStrict: noop,
          onAllowProvider: noop,
          onUnblockProvider: noop,
          onRetry: noop,
          onFixService: noop,
          onOpenChecks: noop,
          onOpenTimezone: noop,
          onOpenUpdate: noop,
          onOpenCrashTest: noop,
        },
      }),
    );

    expect(html).toContain('id="programs-terminal-section"');
  });

  it("CoverageAppRow для Antigravity показывает кнопку перехода к «Весь терминал» при ai_only и скрывает при global_terminal", () => {
    const item = agApp();
    const aiOnlySnap: CoverageSnapshot = {
      sysproxy_enabled: true,
      cli_protection_enabled: true,
      chained_proxy: null,
      gateway_addr: "127.0.0.1:40111",
      pac_url: "http://127.0.0.1:40111/proxy.pac",
      generated_at_ms: 1,
      cli_mode: "ai_only",
      apps: [item],
    };

    const rowAiOnly = renderToStaticMarkup(
      createElement(CoverageAppRow, {
        app: item,
        snapshot: aiOnlySnap,
        waiting: {},
        now: 1000,
        open: true,
        onToggle: () => {},
        copiedId: null,
        onCopy: () => {},
        onConfirm: () => {},
        busy: null,
        onEnable: () => {},
        onAskDisable: () => {},
        canControl: true,
        canRestart: true,
        restarting: false,
        onAskRestart: () => {},
        onOpenTerminalSection: () => {},
      }),
    );
    expect(rowAiOnly).toContain("Включить «Весь терминал» ниже");
    expect(rowAiOnly).toContain("включите «Весь терминал» ниже в блоке «Терминал»");

    const rowGlobal = renderToStaticMarkup(
      createElement(CoverageAppRow, {
        app: item,
        snapshot: { ...aiOnlySnap, cli_mode: "global_terminal" },
        waiting: {},
        now: 1000,
        open: true,
        onToggle: () => {},
        copiedId: null,
        onCopy: () => {},
        onConfirm: () => {},
        busy: null,
        onEnable: () => {},
        onAskDisable: () => {},
        canControl: true,
        canRestart: true,
        restarting: false,
        onAskRestart: () => {},
        onOpenTerminalSection: () => {},
      }),
    );
    expect(rowGlobal).not.toContain("Включить «Весь терминал» ниже");
  });
});
