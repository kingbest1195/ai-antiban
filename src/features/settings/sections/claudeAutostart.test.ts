import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { settings as copy } from "../../../shared/copy/ru";
import {
  clearClaudeAutostartDismiss,
  dismissClaudeAutostart,
  isClaudeAutostartDismissed,
} from "../../../shared/lib/claudeAutostartDismiss";
import {
  disableClaudeAutostart,
  getClaudeAutostartStatus,
  resetMockClaudeAutostartStatus,
  restoreClaudeAutostart,
  setMockClaudeAutostartStatus,
  type ClaudeAutostartStatus,
} from "../../../utils/api/autostart";
import type { PreflightReport } from "../../../utils/api/preflight";
import { PreFlightHeroCard } from "../../checks/PreFlightHeroCard";
import { buildOverviewAdviceItems } from "../../overview/overviewAdvice";
import { ClaudeAutostartBlockView } from "./ClaudeAutostartBlock";

const t = copy.claudeAutostart;

function makeMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear: () => store.clear(),
    getItem: (k: string) => store.get(k) ?? null,
    key: (i: number) => Array.from(store.keys())[i] ?? null,
    removeItem: (k: string) => {
      store.delete(k);
    },
    setItem: (k: string, v: string) => {
      store.set(k, v);
    },
  };
}

function makeAllGreenReport(): PreflightReport {
  return {
    target: "claude",
    checked_at: 1,
    duration_ms: 100,
    green_light: true,
    auto_fix_applied: false,
    can_rollback: false,
    steps: [
      { step: 1, id: "connection_exit", title: "Подключение", status: "ok", summary: "Ок", auto_fixed: false },
      { step: 2, id: "dns_webrtc", title: "DNS", status: "ok", summary: "Ок", auto_fixed: false },
      { step: 3, id: "os_tz_locale", title: "Время", status: "ok", summary: "Ок", auto_fixed: false },
      { step: 4, id: "vpn_conflict", title: "VPN", status: "ok", summary: "Ок", auto_fixed: false },
      { step: 5, id: "client_privacy", title: "Приватность", status: "ok", summary: "Ок", auto_fixed: false },
    ],
  };
}

describe("F3: Claude Desktop autostart UI", () => {
  beforeEach(() => {
    resetMockClaudeAutostartStatus();
    const localStorage = makeMemoryStorage();
    vi.stubGlobal("window", { localStorage });
    vi.stubGlobal("localStorage", localStorage);
    clearClaudeAutostartDismiss();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    resetMockClaudeAutostartStatus();
  });

  it("installed === false (и null): 0 шума в Settings, PreFlightHeroCard и overviewAdvice", () => {
    const notInstalled: ClaudeAutostartStatus = {
      installed: false,
      platform: "windows",
      enabled: null,
      policy_locked: false,
      source: null,
      startup_proof: null,
      can_disable_one_click: false,
      detail: null,
    };

    expect(renderToStaticMarkup(createElement(ClaudeAutostartBlockView, { status: null }))).toBe("");
    expect(renderToStaticMarkup(createElement(ClaudeAutostartBlockView, { status: notInstalled }))).toBe("");

    const preflightHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, {
        initialReport: makeAllGreenReport(),
        initialClaudeAutostart: notInstalled,
      }),
    );
    expect(preflightHtml).not.toContain('data-testid="preflight-claude-autostart"');
    expect(preflightHtml).not.toContain(t.disableAction);

    const advice = buildOverviewAdviceItems({
      osTzStatus: { synced: true, already_matches_target: true },
      state: {
        pinned_ip: null,
        strict_pinning_enabled: false,
        ip_history: {},
        session_allowed_providers: [],
        blocked_providers: [],
        onboarding_v3_done: true,
      },
      activeReport: null,
      tone: "ok",
      sysproxyActive: true,
      claudeAutostart: notInstalled,
      onSyncOsTimezone: vi.fn(),
      onOpenChecks: vi.fn(),
    });
    expect(advice.find((item) => item.id === "claude-autostart")).toBeUndefined();
  });

  it("Windows State 2 (enabled: true, can_disable_one_click: true): предупреждение, 1-клик отключение и откат", async () => {
    setMockClaudeAutostartStatus({
      installed: true,
      platform: "windows",
      enabled: true,
      policy_locked: false,
      source: "msix_startup",
      startup_proof: "before_protection",
      can_disable_one_click: true,
      detail: "Claude Desktop запускается при входе в систему (до VPN и Заставы).",
    });

    const initial = await getClaudeAutostartStatus();
    const warnHtml = renderToStaticMarkup(createElement(ClaudeAutostartBlockView, { status: initial }));
    expect(warnHtml).toContain("zs-banner--warn");
    expect(warnHtml).toContain(t.windowsWarnTitle);
    expect(warnHtml).toContain(t.disableAction);
    expect(warnHtml).toContain(t.openOsAction);
    expect(warnHtml).toContain(t.ignoreAction);

    const preflightHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, {
        initialReport: makeAllGreenReport(),
        initialClaudeAutostart: initial,
      }),
    );
    expect(preflightHtml).toContain('data-testid="preflight-claude-autostart"');
    expect(preflightHtml).toContain(t.disableAction);
    expect(preflightHtml).toContain("Зелёный свет");

    const adviceBefore = buildOverviewAdviceItems({
      osTzStatus: { synced: true, already_matches_target: true },
      state: null,
      activeReport: null,
      tone: "ok",
      sysproxyActive: true,
      claudeAutostart: initial,
      onSyncOsTimezone: vi.fn(),
      onOpenChecks: vi.fn(),
    });
    expect(adviceBefore.find((item) => item.id === "claude-autostart")?.action).toBe("Отключить");

    const disabled = await disableClaudeAutostart();
    expect(disabled.enabled).toBe(false);
    const disabledHtml = renderToStaticMarkup(
      createElement(ClaudeAutostartBlockView, { status: disabled, canRestore: true }),
    );
    expect(disabledHtml).toContain(t.disabledOkTitle);
    expect(disabledHtml).toContain(t.restoreAction);

    const restored = await restoreClaudeAutostart();
    expect(restored.enabled).toBe(true);
  });

  it("Windows State 4 (policy_locked: true): текст о политике администратора и кнопка ОС без 1-клик отключения", () => {
    const lockedStatus: ClaudeAutostartStatus = {
      installed: true,
      platform: "windows",
      enabled: true,
      policy_locked: true,
      source: "msix_startup",
      startup_proof: "before_protection",
      can_disable_one_click: false,
      detail: null,
    };

    const html = renderToStaticMarkup(createElement(ClaudeAutostartBlockView, { status: lockedStatus }));
    expect(html).toContain(t.windowsPolicyText);
    expect(html).toContain(t.openOsAction);
    expect(html).not.toContain(t.disableAction);

    const preflightHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, {
        initialReport: makeAllGreenReport(),
        initialClaudeAutostart: lockedStatus,
      }),
    );
    expect(preflightHtml).toContain(t.windowsPolicyText);
    expect(preflightHtml).toContain(t.openOsAction);
    expect(preflightHtml).not.toContain(t.disableAction);

    const advice = buildOverviewAdviceItems({
      osTzStatus: { synced: true, already_matches_target: true },
      state: null,
      activeReport: null,
      tone: "ok",
      sysproxyActive: true,
      claudeAutostart: lockedStatus,
      onSyncOsTimezone: vi.fn(),
      onOpenChecks: vi.fn(),
    });
    expect(advice.find((item) => item.id === "claude-autostart")?.action).toBe("Параметры ОС");
  });

  it("macOS: before_protection vs after_protection и локальный «Игнорировать» без блокировки green_light", () => {
    const macBefore: ClaudeAutostartStatus = {
      installed: true,
      platform: "macos",
      enabled: null,
      policy_locked: false,
      source: "macos_login_items",
      startup_proof: "before_protection",
      can_disable_one_click: false,
      detail: null,
    };

    const macBeforeHtml = renderToStaticMarkup(
      createElement(ClaudeAutostartBlockView, { status: macBefore, zastavaAutostartEnabled: true }),
    );
    expect(macBeforeHtml).toContain(t.macosBeforeTitle);
    expect(macBeforeHtml).toContain(t.openMacOsAction);
    expect(macBeforeHtml).toContain(t.ignoreAction);

    const preflightMacBefore = renderToStaticMarkup(
      createElement(PreFlightHeroCard, {
        initialReport: makeAllGreenReport(),
        initialClaudeAutostart: macBefore,
      }),
    );
    expect(preflightMacBefore).toContain(t.macosBeforeTitle);
    expect(preflightMacBefore).toContain(t.openMacOsAction);
    expect(preflightMacBefore).toContain("Зелёный свет");
    expect(preflightMacBefore).not.toContain("zs-badge--danger");

    const adviceBefore = buildOverviewAdviceItems({
      osTzStatus: { synced: true, already_matches_target: true },
      state: null,
      activeReport: null,
      tone: "ok",
      sysproxyActive: true,
      claudeAutostart: macBefore,
      onSyncOsTimezone: vi.fn(),
      onOpenChecks: vi.fn(),
    });
    expect(adviceBefore.find((item) => item.id === "claude-autostart")?.action).toBe(t.openMacOsAction);

    // После нажатия «Игнорировать»
    dismissClaudeAutostart(macBefore);
    expect(isClaudeAutostartDismissed(macBefore)).toBe(true);

    const dismissedSettingsHtml = renderToStaticMarkup(
      createElement(ClaudeAutostartBlockView, { status: macBefore, dismissed: true }),
    );
    expect(dismissedSettingsHtml).toContain(t.ignoredSub);
    expect(dismissedSettingsHtml).toContain(t.showAgainAction);

    const dismissedPreflightHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, {
        initialReport: makeAllGreenReport(),
        initialClaudeAutostart: macBefore,
      }),
    );
    expect(dismissedPreflightHtml).not.toContain('data-testid="preflight-claude-autostart"');

    const dismissedAdvice = buildOverviewAdviceItems({
      osTzStatus: { synced: true, already_matches_target: true },
      state: null,
      activeReport: null,
      tone: "ok",
      sysproxyActive: true,
      claudeAutostart: macBefore,
      onSyncOsTimezone: vi.fn(),
      onOpenChecks: vi.fn(),
    });
    expect(dismissedAdvice.find((item) => item.id === "claude-autostart")).toBeUndefined();

    // after_protection: спокойный статус без красных блокеров
    const macAfter: ClaudeAutostartStatus = {
      ...macBefore,
      startup_proof: "after_protection",
    };
    const macAfterHtml = renderToStaticMarkup(
      createElement(ClaudeAutostartBlockView, { status: macAfter, zastavaAutostartEnabled: true }),
    );
    expect(macAfterHtml).toContain(t.macosOkTitle);
    expect(macAfterHtml).not.toContain("zs-banner--danger");
    expect(
      renderToStaticMarkup(
        createElement(PreFlightHeroCard, {
          initialReport: makeAllGreenReport(),
          initialClaudeAutostart: macAfter,
        }),
      ),
    ).not.toContain('data-testid="preflight-claude-autostart"');
  });
});
