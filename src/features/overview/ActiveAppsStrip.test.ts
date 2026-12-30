import { createElement } from "react";
import type { ReactElement, ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { AppCoverageItem, AppStateData, CoverageSnapshot, RiskReport } from "../../types";

const hookState = vi.hoisted(() => ({
  active: false,
  values: [] as unknown[],
  cursor: 0,
  begin() {
    this.active = true;
    this.cursor = 0;
  },
  end() {
    this.active = false;
    this.values = [];
    this.cursor = 0;
  },
}));

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: ((init: unknown) => {
      if (!hookState.active) return actual.useState(init);
      const idx = hookState.cursor++;
      if (idx >= hookState.values.length) {
        hookState.values.push(typeof init === "function" ? (init as () => unknown)() : init);
      }
      return [
        hookState.values[idx],
        (next: unknown) => {
          hookState.values[idx] =
            typeof next === "function"
              ? (next as (prev: unknown) => unknown)(hookState.values[idx])
              : next;
        },
      ];
    }) as typeof actual.useState,
  };
});

import { ShellV4Layout } from "../shell-v4";
import { Button } from "../../ui";
import { ActiveAppsStrip } from "./ActiveAppsStrip";
import { buildActiveAppsStripModel, buildManualOverrideSummary } from "./activeAppsModel";
import { OverviewV4Screen } from "./OverviewV4Screen";
import { clearTrustedExceptions } from "../../utils/api";
import * as coverageApi from "../../utils/api/coverage";

vi.mock("../../utils/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api")>();
  return {
    ...actual,
    clearTrustedExceptions: vi.fn(async () => ({
      pinned_ip: null,
      strict_pinning_enabled: true,
      ip_history: {},
      session_allowed_providers: [],
      blocked_providers: [],
      trusted_exceptions: {},
    })),
  };
});

const noop = () => {};

function makeApp(overrides: Partial<AppCoverageItem> & Pick<AppCoverageItem, "id" | "name">): AppCoverageItem {
  return {
    category: "desktop",
    installed: true,
    status: "confirmed",
    requests_seen: 10,
    ai_requests: 10,
    pac_fetches: 1,
    last_seen_ms: 1000,
    manual_steps: [],
    detail: "Был ИИ-запрос через шлюз",
    running: true,
    ...overrides,
  };
}

function makeSnapshot(apps: AppCoverageItem[]): CoverageSnapshot {
  return {
    sysproxy_enabled: true,
    cli_protection_enabled: true,
    chained_proxy: null,
    gateway_addr: "127.0.0.1:40111",
    pac_url: "http://127.0.0.1:40111/proxy.pac",
    generated_at_ms: 1000,
    cli_mode: "ai_only",
    apps,
  };
}

function collectButtons(node: ReactNode, out: ReactElement[] = []): ReactElement[] {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const child of node) collectButtons(child, out);
    return out;
  }
  const el = node as ReactElement<{ children?: ReactNode }>;
  if (el.type === "button" || el.type === Button) out.push(el);
  if (el.props?.children) collectButtons(el.props.children, out);
  return out;
}

const baseState: AppStateData = {
  pinned_ip: "185.212.102.40",
  strict_pinning_enabled: true,
  ip_history: {},
  session_allowed_providers: [],
  blocked_providers: [],
  trusted_exceptions: {},
  onboarding_v3_done: true,
};

const okReport: RiskReport = {
  provider: "anthropic",
  overall_status: "green",
  trust_score: 100,
  telemetry: { ip: "185.212.102.40", country_code: "NL", isp: "TestNet", resolved_at: 1 },
  geo_result: { status: "ok", code: "OK", message: "ok" },
  pinning_result: { status: "ok", code: "OK", message: "ok" },
  travel_result: { status: "ok", code: "OK", message: "ok" },
  dnsbl_result: { status: "ok", code: "OK", message: "ok" },
  dnsbl_clean_count: "4/4",
  asn_result: { status: "ok", code: "OK", message: "ok" },
  ipv6_result: { status: "ok", code: "OK", message: "ok" },
  timezone_result: { status: "ok", code: "OK", message: "ok" },
  checks: [],
};

describe("ActiveAppsStrip (Wave 3B F0.6.2)", () => {
  it("0 запущенных приложений: спокойная 1-строчная заглушка и кнопка перехода в «Программы»", () => {
    const snap = makeSnapshot([
      makeApp({ id: "claude-desktop", name: "Claude Desktop", running: false }),
      makeApp({ id: "terminal", name: "Terminal", category: "terminal", running: false }),
    ]);

    const model = buildActiveAppsStripModel({ coverageSnapshot: snap, protectionOn: true });
    expect(model.totalRunning).toBe(0);
    expect(model.visible).toEqual([]);
    expect(model.overflowCount).toBe(0);

    const html = renderToStaticMarkup(
      createElement(ActiveAppsStrip, {
        coverageSnapshot: snap,
        protectionOn: true,
        state: baseState,
        onOpenApps: noop,
      }),
    );
    expect(html).toContain("Сейчас запущенных ИИ-программ и терминалов нет");
    expect(html).toContain("Программы");
    expect(html).not.toContain("active-apps-overflow");
  });

  it("1 запущенное приложение: рендерит одну пилюлю с корректным data-explain и без +N", () => {
    const snap = makeSnapshot([
      makeApp({ id: "claude-desktop", name: "Claude Desktop", status: "confirmed", running: true }),
      makeApp({ id: "cursor", name: "Cursor", category: "ide", status: "confirmed", running: false }),
    ]);
    const html = renderToStaticMarkup(
      createElement(ActiveAppsStrip, {
        coverageSnapshot: snap,
        protectionOn: true,
        state: baseState,
        onOpenApps: noop,
      }),
    );
    expect(html).toContain("Claude Desktop");
    expect(html).not.toContain("Cursor");
    expect(html).toContain('data-explain="appStatusProtected"');
    expect(html).not.toContain("active-apps-overflow");
  });

  it("7+ запущенных приложений: сортирует проблемы первыми и показывает 4 пилюли + +N (3 + +N в compact)", () => {
    const snap = makeSnapshot([
      makeApp({ id: "cursor", name: "Cursor", category: "ide", status: "confirmed" }),
      makeApp({ id: "codex-desktop", name: "Codex Desktop", category: "desktop", status: "confirmed" }),
      makeApp({ id: "iterm2", name: "iTerm2", category: "terminal", status: "confirmed" }),
      makeApp({ id: "warp", name: "Warp", category: "terminal", status: "configured" }),
      makeApp({
        id: "chrome",
        name: "Google Chrome",
        category: "browser",
        status: "configured",
        needs_reopen_hint: "Перезапустите Chrome",
      }),
      makeApp({
        id: "terminal",
        name: "Terminal",
        category: "terminal",
        status: "configured",
        needs_reopen_hint: "Перезапустите Terminal",
      }),
      makeApp({
        id: "claude-desktop",
        name: "Claude Desktop",
        category: "desktop",
        status: "off",
        bypass_suspected: true,
      }),
    ]);

    const desktop = buildActiveAppsStripModel({ coverageSnapshot: snap, protectionOn: true, compact: false });
    expect(desktop.totalRunning).toBe(7);
    expect(desktop.visible.map((v) => v.app.id)).toEqual([
      "claude-desktop",
      "chrome",
      "terminal",
      "warp",
    ]);
    expect(desktop.visible.map((v) => v.pillStatus)).toEqual([
      "bypass_suspected",
      "needs_reopen",
      "needs_reopen",
      "needs_reopen",
    ]);
    expect(desktop.overflowCount).toBe(3);

    const compact = buildActiveAppsStripModel({ coverageSnapshot: snap, protectionOn: true, compact: true });
    expect(compact.visible).toHaveLength(3);
    expect(compact.overflowCount).toBe(4);

    const desktopHtml = renderToStaticMarkup(
      createElement(ActiveAppsStrip, {
        coverageSnapshot: snap,
        protectionOn: true,
        compact: false,
        state: baseState,
        onOpenApps: noop,
      }),
    );
    expect(desktopHtml).toContain("+3");
    expect(desktopHtml).toContain('data-explain="appStatusBypassSuspected"');
    expect(desktopHtml).toContain('data-explain="appStatusNeedsReopen"');
    expect(desktopHtml).not.toContain("Codex Desktop");

    const compactHtml = renderToStaticMarkup(
      createElement(ActiveAppsStrip, {
        coverageSnapshot: snap,
        protectionOn: true,
        compact: true,
        state: baseState,
        onOpenApps: noop,
      }),
    );
    expect(compactHtml).toContain("+4");
    expect(compactHtml).not.toContain("Warp");
  });

  it("protectionOn === false: не красит запущенные приложения зелёным «Под защитой» и помечает «Защита выкл.»", () => {
    const snap = makeSnapshot([
      makeApp({ id: "claude-desktop", name: "Claude Desktop", status: "confirmed", running: true }),
    ]);
    const model = buildActiveAppsStripModel({ coverageSnapshot: snap, protectionOn: false });
    expect(model.visible[0]?.tone).toBe("warn");
    expect(model.visible[0]?.pillStatus).toBe("bypass_suspected");

    const html = renderToStaticMarkup(
      createElement(ActiveAppsStrip, {
        coverageSnapshot: snap,
        protectionOn: false,
        state: baseState,
        onOpenApps: noop,
      }),
    );
    expect(html).toContain("Защита выкл.");
    expect(html).toContain('data-explain="appStatusBypassSuspected"');
    expect(html).not.toContain("za-app-pill--ok");
  });

  it("клик по пилюле или по кнопке +N вызывает навигацию в «Программы» (apps)", () => {
    const onOpenApps = vi.fn();
    const snap = makeSnapshot([
      makeApp({ id: "claude-desktop", name: "Claude Desktop", status: "off", bypass_suspected: true }),
      makeApp({ id: "terminal", name: "Terminal", category: "terminal", status: "configured", needs_reopen_hint: "Перезапустите" }),
      makeApp({ id: "codex-desktop", name: "Codex Desktop", status: "confirmed" }),
      makeApp({ id: "cursor", name: "Cursor", category: "ide", status: "confirmed" }),
      makeApp({ id: "warp", name: "Warp", category: "terminal", status: "confirmed" }),
    ]);

    hookState.begin();
    const tree = ActiveAppsStrip({
      coverageSnapshot: snap,
      protectionOn: true,
      state: baseState,
      onOpenApps,
    });
    hookState.end();
    const buttons = collectButtons(tree);
    expect(buttons.length).toBe(5); // 4 visible pills + +1 overflow
    (buttons[0].props as { onClick?: () => void }).onClick?.();
    (buttons[4].props as { onClick?: () => void }).onClick?.();
    expect(onOpenApps).toHaveBeenCalledTimes(2);
  });

  it("активный ручной пропуск: показывает 1-строчный баннер с EX_TEXTS.forceAllow и сбрасывает в 1 клик", async () => {
    const stateWithOverride: AppStateData = {
      ...baseState,
      session_allowed_providers: ["anthropic"],
      trusted_exceptions: { openai: ["185.220.101.5"] },
    };
    const summary = buildManualOverrideSummary(stateWithOverride);
    expect(summary?.providerNames).toEqual(["Claude", "ChatGPT"]);

    const html = renderToStaticMarkup(
      createElement(ActiveAppsStrip, {
        coverageSnapshot: makeSnapshot([]),
        protectionOn: true,
        state: stateWithOverride,
        onOpenApps: noop,
      }),
    );
    expect(html).toContain("active-override-strip");
    expect(html).toContain("Claude, ChatGPT");
    expect(html).toContain('data-explain="forceAllow"');
    expect(html).toContain("Сбросить");

    const frozenHtml = renderToStaticMarkup(
      createElement(ActiveAppsStrip, {
        coverageSnapshot: makeSnapshot([]),
        protectionOn: true,
        killswitchFrozen: true,
        state: stateWithOverride,
        onOpenApps: noop,
      }),
    );
    expect(frozenHtml).not.toContain("active-override-strip");
  });

  it("встраивается в OverviewV4Screen сразу после Hero и до .za-grid2--feed без лишнего polling getCoverageSnapshot", () => {
    const getCoverageSpy = vi.spyOn(coverageApi, "getCoverageSnapshot");
    const onSelectSection = vi.fn();
    const html = renderToStaticMarkup(
      createElement(
        ShellV4Layout,
        {
          section: "overview",
          onSelectSection,
          status: { protectionOn: true, version: "4.3.0" },
        },
        createElement(OverviewV4Screen, {
          reports: { anthropic: okReport },
          activeReport: okReport,
          state: baseState,
          refreshing: false,
          auditError: null,
          currentIp: "185.212.102.40",
          trustScore: 100,
          gatewayStats: null,
          updateInfo: null,
          coverageSnapshot: makeSnapshot([
            makeApp({ id: "terminal", name: "Terminal", category: "terminal", status: "configured", needs_reopen_hint: "Перезапустите окно" }),
          ]),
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
        }),
      ),
    );

    const heroIdx = html.indexOf('data-tour="overview-hero"');
    const stripIdx = html.indexOf('data-testid="active-apps-strip"');
    const gridIdx = html.indexOf("za-grid2--feed");
    expect(heroIdx).toBeGreaterThan(-1);
    expect(stripIdx).toBeGreaterThan(heroIdx);
    expect(gridIdx).toBeGreaterThan(stripIdx);
    expect(html).toContain("Terminal");
    expect(getCoverageSpy).not.toHaveBeenCalled();
    getCoverageSpy.mockRestore();
  });

  it("кнопка «Сбросить» на баннере пропуска вызывает clearTrustedExceptions, onRefreshState, onRetry и onToast", async () => {
    const onRefreshState = vi.fn(async () => {});
    const onRetry = vi.fn();
    const onToast = vi.fn();
    const stateWithOverride: AppStateData = {
      ...baseState,
      session_allowed_providers: ["anthropic"],
    };

    hookState.begin();
    const tree = ActiveAppsStrip({
      coverageSnapshot: makeSnapshot([]),
      protectionOn: true,
      state: stateWithOverride,
      onOpenApps: noop,
      onRefreshState,
      onRetry,
      onToast,
    });
    hookState.end();
    const buttons = collectButtons(tree);
    const resetBtn = buttons.find((b) =>
      String((b.props as { children?: unknown }).children).includes("Сбросить"),
    );
    expect(resetBtn).toBeDefined();
    await (resetBtn!.props as { onClick?: () => Promise<void> | void }).onClick?.();
    await Promise.resolve();
    expect(clearTrustedExceptions).toHaveBeenCalledTimes(1);
    expect(onRefreshState).toHaveBeenCalledTimes(1);
    expect(onRetry).toHaveBeenCalledTimes(1);
    expect(onToast).toHaveBeenCalledWith(
      "Принудительный пропуск сброшен",
      "Застава снова проверяет все запросы к ИИ.",
      "info",
    );
  });

  it("buildManualOverrideSummary фильтрует disabled_providers и различает session vs persisted в summaryText", () => {
    const filteredOut = buildManualOverrideSummary({
      ...baseState,
      disabled_providers: ["anthropic", "openai"],
      session_allowed_providers: ["anthropic"],
      trusted_exceptions: { openai: ["185.220.101.5"] },
    });
    expect(filteredOut).toBeNull();

    const sessionOnly = buildManualOverrideSummary({
      ...baseState,
      disabled_providers: ["openai"],
      session_allowed_providers: ["anthropic", "openai"],
      trusted_exceptions: { openai: ["185.220.101.5"] },
    });
    expect(sessionOnly).toMatchObject({
      providerIds: ["anthropic"],
      hasSessionAllow: true,
      persistedIpCount: 0,
    });
    expect(sessionOnly?.summaryText).toContain("Пропуск (Claude): сессия — проверки ослаблены");
    expect(sessionOnly?.summaryText).not.toContain("IP");

    const persistedOnly = buildManualOverrideSummary({
      ...baseState,
      disabled_providers: ["anthropic"],
      session_allowed_providers: ["anthropic"],
      trusted_exceptions: { openai: ["185.220.101.5", "185.220.101.6"] },
    });
    expect(persistedOnly).toMatchObject({
      providerIds: ["openai"],
      hasSessionAllow: false,
      persistedIpCount: 2,
    });
    expect(persistedOnly?.summaryText).toContain("Пропуск (ChatGPT): 2 сохр. IP — проверки ослаблены");
    expect(persistedOnly?.summaryText).not.toContain("сессия");

    const both = buildManualOverrideSummary({
      ...baseState,
      session_allowed_providers: ["anthropic"],
      trusted_exceptions: { openai: ["185.220.101.5"] },
    });
    expect(both).toMatchObject({
      providerIds: ["anthropic", "openai"],
      hasSessionAllow: true,
      persistedIpCount: 1,
    });
    expect(both?.summaryText).toContain("Пропуск (Claude, ChatGPT): сессия + 1 IP — проверки ослаблены");
  });

  it("ошибка onRefreshState после успешного clearTrustedExceptions не тостит «Не удалось сбросить пропуск»", async () => {
    vi.mocked(clearTrustedExceptions).mockClear();
    const onRefreshState = vi.fn(async () => {
      throw new Error("refresh failed");
    });
    const onRetry = vi.fn();
    const onToast = vi.fn();
    const stateWithOverride: AppStateData = {
      ...baseState,
      session_allowed_providers: ["anthropic"],
    };

    hookState.begin();
    const tree = ActiveAppsStrip({
      coverageSnapshot: makeSnapshot([]),
      protectionOn: true,
      state: stateWithOverride,
      onOpenApps: noop,
      onRefreshState,
      onRetry,
      onToast,
    });
    hookState.end();
    const buttons = collectButtons(tree);
    const resetBtn = buttons.find((b) =>
      String((b.props as { children?: unknown }).children).includes("Сбросить"),
    );
    expect(resetBtn).toBeDefined();
    await (resetBtn!.props as { onClick?: () => Promise<void> | void }).onClick?.();
    await Promise.resolve();

    expect(clearTrustedExceptions).toHaveBeenCalledTimes(1);
    expect(onRefreshState).toHaveBeenCalledTimes(1);
    expect(onToast).toHaveBeenCalledWith(
      "Принудительный пропуск сброшен",
      "Застава снова проверяет все запросы к ИИ.",
      "info",
    );
    expect(onToast).not.toHaveBeenCalledWith(
      "Не удалось сбросить пропуск",
      expect.anything(),
      expect.anything(),
    );
  });

  it("ошибка clearTrustedExceptions тостит «Не удалось сбросить пропуск» и не вызывает onRefreshState", async () => {
    vi.mocked(clearTrustedExceptions).mockRejectedValueOnce(new Error("clear failed"));
    const onRefreshState = vi.fn(async () => {});
    const onToast = vi.fn();
    const stateWithOverride: AppStateData = {
      ...baseState,
      session_allowed_providers: ["anthropic"],
    };

    hookState.begin();
    const tree = ActiveAppsStrip({
      coverageSnapshot: makeSnapshot([]),
      protectionOn: true,
      state: stateWithOverride,
      onOpenApps: noop,
      onRefreshState,
      onToast,
    });
    hookState.end();
    const buttons = collectButtons(tree);
    const resetBtn = buttons.find((b) =>
      String((b.props as { children?: unknown }).children).includes("Сбросить"),
    );
    expect(resetBtn).toBeDefined();
    await (resetBtn!.props as { onClick?: () => Promise<void> | void }).onClick?.();
    await Promise.resolve();

    expect(onRefreshState).not.toHaveBeenCalled();
    expect(onToast).toHaveBeenCalledWith(
      "Не удалось сбросить пропуск",
      expect.any(String),
      "warning",
    );
  });

  it("own_full_vpn_active рисует запущенные программы зелёными («Через туннель»), а без него сохраняет bypass_suspected", () => {
    const apps = [
      makeApp({
        id: "chatgpt-desktop",
        name: "ChatGPT Desktop",
        status: "configured",
        ai_requests: 0,
        requests_seen: 0,
        bypass_suspected: true,
        detail: "Трафик идёт через системный туннель Заставы",
      }),
    ];

    const modelOff = buildActiveAppsStripModel({
      coverageSnapshot: { ...makeSnapshot(apps), own_full_vpn_active: false },
      protectionOn: true,
    });
    expect(modelOff.visible[0].tone).toBe("danger");
    expect(modelOff.visible[0].pillStatus).toBe("bypass_suspected");

    const modelOn = buildActiveAppsStripModel({
      coverageSnapshot: { ...makeSnapshot(apps), own_full_vpn_active: true },
      protectionOn: true,
    });
    expect(modelOn.visible[0].tone).toBe("ok");
    expect(modelOn.visible[0].pillStatus).toBe("protected");
    expect(modelOn.visible[0].statusLabel).toBe("Через туннель");
  });
});
