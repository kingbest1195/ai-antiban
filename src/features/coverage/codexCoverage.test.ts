import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { AppCoverageItem, AppCoverageStatus, CoverageSnapshot, ManualStepKey } from "../../types";
import {
  CODEX_MSIX_SYSTEM_VPN_STEP,
  coverageNeedsAttention,
  isDirectByMode,
  isSystemVpnAdvisoryApp,
  pollInterval,
  POLL_FAST_MS,
  POLL_SLOW_MS,
  uncoveredAiApps,
  viewOf,
} from "./coverageModel";
import { buildManualSetup } from "./manualSetup";
import { CoverageAppRow } from "./CoverageAppRow";

const makeApp = (id: string, status: AppCoverageStatus, over: Partial<AppCoverageItem> = {}): AppCoverageItem => ({
  id,
  name: id,
  category: "desktop",
  installed: status !== "not_installed",
  status,
  requests_seen: 0,
  ai_requests: 0,
  pac_fetches: 0,
  last_seen_ms: null,
  manual_steps: [],
  detail: "",
  ...over,
});

const makeSnap = (apps: AppCoverageItem[], over: Partial<CoverageSnapshot> = {}): CoverageSnapshot => ({
  sysproxy_enabled: true,
  cli_protection_enabled: true,
  chained_proxy: null,
  gateway_addr: "127.0.0.1:8899",
  pac_url: "http://127.0.0.1:8899/proxy.pac",
  generated_at_ms: 1,
  cli_mode: "ai_only",
  apps,
  ...over,
});

describe("F13 Scenario 17: codex-cli & codex-desktop coverageModel", () => {
  it("codex-cli входит в AI_CLI_IDS: не direct в ai_only и попадает в uncoveredAiApps", () => {
    const cli = makeApp("codex-cli", "off", { category: "cli", name: "Codex CLI" });
    expect(isDirectByMode(cli, "ai_only")).toBe(false);
    expect(viewOf(cli, {}, 0, "ai_only")).toBe("off");
    expect(uncoveredAiApps(makeSnap([cli])).map((a) => a.id)).toEqual(["codex-cli"]);
    expect(coverageNeedsAttention(makeSnap([cli]))).toBe(true);
  });

  it("codex-desktop (codex_msix_system_vpn) не ломает агрегатную готовность и не зацикливает 5с-опрос", () => {
    const codexDesktop = makeApp("codex-desktop", "off", {
      name: "Codex Desktop",
      category: "desktop",
      manual_steps: [CODEX_MSIX_SYSTEM_VPN_STEP as ManualStepKey],
      bypass_suspected: true,
    });
    const cursorOk = makeApp("cursor", "confirmed", { category: "ide", ai_requests: 2, last_seen_ms: 1 });

    expect(isSystemVpnAdvisoryApp(codexDesktop)).toBe(true);
    expect(uncoveredAiApps(makeSnap([codexDesktop, cursorOk]))).toEqual([]);
    expect(coverageNeedsAttention(makeSnap([codexDesktop, cursorOk]))).toBe(false);
    expect(pollInterval(true, [codexDesktop, cursorOk], "ai_only")).toBe(POLL_SLOW_MS);

    // Существующие алерты для antigravity / claude-desktop / chatgpt-desktop сохраняются полностью.
    const antigravity = makeApp("antigravity", "off", {
      category: "ide",
      manual_steps: ["launch_with_env"],
    });
    const claudeDesktop = makeApp("claude-desktop", "off", {
      category: "desktop",
      manual_steps: ["enable_protection"],
    });
    const chatgptDesktop = makeApp("chatgpt-desktop", "off", {
      category: "desktop",
      manual_steps: ["enable_protection"],
    });
    expect(uncoveredAiApps(makeSnap([codexDesktop, antigravity, claudeDesktop, chatgptDesktop])).map((a) => a.id)).toEqual([
      "antigravity",
      "claude-desktop",
      "chatgpt-desktop",
    ]);
    expect(coverageNeedsAttention(makeSnap([codexDesktop, claudeDesktop]))).toBe(true);
    expect(pollInterval(true, [codexDesktop, antigravity], "ai_only")).toBe(POLL_FAST_MS);
  });
});

describe("F13 Scenario 17: manualSetup и CoverageAppRow для Codex Desktop (MSIX)", () => {
  const codexDesktopOff = makeApp("codex-desktop", "off", {
    name: "Codex Desktop",
    category: "desktop",
    manual_steps: [CODEX_MSIX_SYSTEM_VPN_STEP as ManualStepKey],
    detail: "Codex Desktop (MSIX) игнорирует системный PAC",
    bypass_suspected: true,
  });

  it("buildManualSetup строит шаги про общий режим вашего VPN и Codex CLI / IDE без кнопки защиты", () => {
    const setup = buildManualSetup(codexDesktopOff, makeSnap([codexDesktopOff]));
    expect(setup.protection).toBeNull();
    expect(setup.warning?.title).toContain("Codex Desktop (MSIX)");
    expect(setup.steps.length).toBe(2);
    const text = setup.steps.map((s) => `${s.title} ${s.text}`).join(" ");
    expect(text).toContain("в общем режиме");
    expect(text).not.toContain("TUN");
    expect(text).not.toContain("PAC");
    expect(text).toContain("Codex CLI");
    expect(text).toContain("VS Code");
    expect(text).toContain("Cursor");
  });

  it("CoverageAppRow показывает спокойный бейдж «Системный VPN» при off и «Подтверждено» при confirmed", () => {
    const snap = makeSnap([codexDesktopOff]);
    const rowOff = renderToStaticMarkup(
      createElement(CoverageAppRow, {
        app: codexDesktopOff,
        snapshot: snap,
        waiting: {},
        now: 1000,
        open: true,
        onToggle: vi.fn(),
        copiedId: null,
        onCopy: vi.fn(),
        onConfirm: vi.fn(),
        busy: null,
        onEnable: vi.fn(),
        onAskDisable: vi.fn(),
        canControl: true,
        canRestart: false,
        restarting: false,
        onAskRestart: vi.fn(),
      }),
    );
    expect(rowOff).toContain("Codex Desktop");
    expect(rowOff).toContain("Системный VPN");
    expect(rowOff).toContain("zs-badge--info");
    expect(rowOff).not.toContain("Я настроил");
    expect(rowOff).toContain("Codex CLI");

    const codexConfirmed = makeApp("codex-desktop", "confirmed", {
      name: "Codex Desktop",
      category: "desktop",
      ai_requests: 3,
      requests_seen: 3,
      last_seen_ms: 900,
    });
    const rowConfirmed = renderToStaticMarkup(
      createElement(CoverageAppRow, {
        app: codexConfirmed,
        snapshot: makeSnap([codexConfirmed]),
        waiting: {},
        now: 1000,
        open: false,
        onToggle: vi.fn(),
        copiedId: null,
        onCopy: vi.fn(),
        onConfirm: vi.fn(),
        busy: null,
        onEnable: vi.fn(),
        onAskDisable: vi.fn(),
        canControl: true,
        canRestart: false,
        restarting: false,
        onAskRestart: vi.fn(),
      }),
    );
    expect(rowConfirmed).toContain("Подтверждено");
    expect(rowConfirmed).toContain("zs-badge--ok");
  });
});
