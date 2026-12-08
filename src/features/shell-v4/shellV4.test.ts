import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildShellV4Status } from "../../app/shellV4Status";
import type { CheckResult, CoverageSnapshot, RiskReport } from "../../types";
import {
  ALL_12_SECTIONS,
  COMPACT_BREAKPOINT_PX,
  CommandPalette,
  NAV_STEP_COMPACT_PX,
  NAV_STEP_FULL_PX,
  SIDEBAR_HOVER_LEAVE_MS,
  ShellV4Layout,
  Sidebar,
  Topbar,
  buildCommandPaletteItems,
  createSidebarHoverController,
  getNavIndicatorY,
  isShellCompact,
} from "./index";
import { resolveNavMeta, resolveSidebarMascot } from "./sidebarModel";
import type { ShellV4Status } from "./index";

const BASE_STATUS: ShellV4Status = {
  protectionOn: true,
  checksPassed: 12,
  checksTotal: 13,
  attentionCount: 1,
  claudeSilenceOn: false,
  antigravityConfigured: false,
  bunkerLastTime: "11:07",
  locationLabel: "Нидерланды",
  compactLocationLabel: "NL",
  latencyMs: 18,
  version: "4.0.0",
};

describe("shell-v4 каркас", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("определяет компактный режим строго при ширине < 760px", () => {
    expect(COMPACT_BREAKPOINT_PX).toBe(760);
    expect(isShellCompact(759)).toBe(true);
    expect(isShellCompact(460)).toBe(true);
    expect(isShellCompact(760)).toBe(false);
    expect(isShellCompact(960)).toBe(false);
  });

  it("рендерит Sidebar со всеми 12 разделами, деревом Программы → Claude / Antigravity, Настройки перед Гайды и футером", () => {
    const html = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "claude",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        onOpenSupport: vi.fn(),
        onOpenGithub: vi.fn(),
        status: BASE_STATUS,
      }),
    );

    for (const id of ALL_12_SECTIONS) {
      expect(html).toContain(`data-section="${id}"`);
    }
    expect(html).toContain('data-tree-branch="mid"');
    expect(html).toContain('data-tree-branch="last"');
    expect(html).toContain("├─");
    expect(html).toContain("└─");
    expect(html).toContain("Не настроен");
    expect(html).toContain("11:07");
    expect(html).toContain("12/13");

    // Настройки находятся над разделителем .za-side__foot перед Гайды и Помощь при бане
    const settingsPos = html.indexOf('data-section="settings"');
    const footPos = html.indexOf('class="za-side__foot"');
    const guidesPos = html.indexOf('data-section="guides"');
    const sosPos = html.indexOf('data-section="sos"');
    expect(settingsPos).toBeGreaterThan(-1);
    expect(settingsPos).toBeLessThan(footPos);
    expect(guidesPos).toBeGreaterThan(footPos);
    expect(sosPos).toBeGreaterThan(guidesPos);

    // Футер: Поддержать | GitHub + компактная подпись о бесплатности + версия
    expect(html).toContain("Поддержать");
    expect(html).toContain("GitHub");
    expect(html).toContain("Бесплатно · локально");
    expect(html).toContain("4.0.0");

    // Без сырых hex
    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
  });

  it("вычисляет смещение индикатора .za-nav__ind (34px полный / 40px компактный) и сохраняет 12 разделов в compact", () => {
    expect(getNavIndicatorY("overview", false)).toEqual({ y: 0, visible: true });
    expect(getNavIndicatorY("claude", false)).toEqual({ y: 2 * NAV_STEP_FULL_PX, visible: true });
    expect(getNavIndicatorY("claude", true)).toEqual({ y: 2 * NAV_STEP_COMPACT_PX, visible: true });
    expect(getNavIndicatorY("settings", false)).toEqual({ y: 0, visible: false });

    const compactHtml = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "antigravity",
        isCompact: true,
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        status: BASE_STATUS,
      }),
    );
    for (const id of ALL_12_SECTIONS) {
      expect(compactHtml).toContain(`data-section="${id}"`);
    }
    expect(compactHtml).toContain("za-nav__tip");
    expect(compactHtml).toContain("translateY(120px)");
  });

  it("сбрасывает hover сайдбара через 140ms только при уходе курсора", () => {
    vi.useFakeTimers();
    const changes: Array<string | null> = [];
    const ctrl = createSidebarHoverController((h) => changes.push(h));

    ctrl.enter("overview");
    expect(ctrl.getHovered()).toBe("overview");

    ctrl.scheduleLeave();
    vi.advanceTimersByTime(SIDEBAR_HOVER_LEAVE_MS - 10);
    expect(ctrl.getHovered()).toBe("overview");

    // Переход на другой пункт отменяет сброс
    ctrl.enter("bunker");
    vi.advanceTimersByTime(SIDEBAR_HOVER_LEAVE_MS);
    expect(ctrl.getHovered()).toBe("bunker");

    // Уход со всего сайдбара сбрасывает через 140ms
    ctrl.scheduleLeave();
    vi.advanceTimersByTime(SIDEBAR_HOVER_LEAVE_MS);
    expect(ctrl.getHovered()).toBeNull();
    ctrl.destroy();
  });

  it("рендерит Topbar и CommandPalette (12 разделов + быстрые действия)", () => {
    const topHtml = renderToStaticMarkup(
      createElement(Topbar, {
        section: "overview",
        status: BASE_STATUS,
        onOpenPalette: vi.fn(),
        onRefresh: vi.fn(),
      }),
    );
    expect(topHtml).toContain("Обзор");
    expect(topHtml).toContain("Найти действие");
    expect(topHtml).toContain("⌘K");
    expect(topHtml).toContain("Нидерланды · 18 мс");
    expect(topHtml).toContain("Обновить");

    const items = buildCommandPaletteItems({ onNavigate: vi.fn() });
    for (const id of ALL_12_SECTIONS) {
      expect(items.some((item) => item.id === `nav:${id}`)).toBe(true);
    }

    const palHtml = renderToStaticMarkup(
      createElement(CommandPalette, {
        open: true,
        onClose: vi.fn(),
        onNavigate: vi.fn(),
      }),
    );
    expect(palHtml).toContain("za-palette");
    expect(palHtml).toContain("Проверить всё ещё раз");
  });

  it("рендерит ShellV4Layout в Node SSR без window и переключает za-win--compact", () => {
    const fullHtml = renderToStaticMarkup(
      createElement(
        ShellV4Layout,
        {
          section: "overview",
          onSelectSection: vi.fn(),
          status: BASE_STATUS,
          compact: false,
        },
        createElement("div", null, "Контент"),
      ),
    );
    expect(fullHtml).toContain("za-win");
    expect(fullHtml).not.toContain("za-win--compact");
    expect(fullHtml).toContain("Контент");

    const compactHtml = renderToStaticMarkup(
      createElement(
        ShellV4Layout,
        {
          section: "overview",
          onSelectSection: vi.fn(),
          status: BASE_STATUS,
          compact: true,
        },
        createElement("div", null, "Компакт"),
      ),
    );
    expect(compactHtml).toContain("za-win--compact");
    expect(compactHtml).toContain("NL · 18 мс");
  });

  it("buildShellV4Status исключает not_applicable из checksTotal/attentionCount: 12/12 зелёный и 0 замечаний", () => {
    const ok = (code = "OK"): CheckResult => ({ status: "ok", code, message: "ok" });
    const na = (): CheckResult => ({
      status: "unknown",
      code: "OS_LOCATION_NOT_APPLICABLE",
      message: "Не применимо",
      reason: "not_applicable",
    });
    const checks = Array.from({ length: 14 }, (_, i) => (i === 8 || i === 12 ? na() : ok(`C${i}`)));
    const report: RiskReport = {
      provider: "anthropic",
      overall_status: "green",
      trust_score: 100,
      telemetry: { ip: "1.1.1.1", country_code: "NL", resolved_at: 1 },
      geo_result: checks[0],
      pinning_result: checks[1],
      travel_result: checks[2],
      dnsbl_result: checks[3],
      dnsbl_clean_count: "",
      asn_result: checks[4],
      ipv6_result: checks[5],
      timezone_result: checks[7],
      checks,
      applicable_count: 12,
    };

    const status = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: report,
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "4.0.0",
      currentCountry: "NL",
      scanLatencyMs: 18,
    });

    expect(status.checksPassed).toBe(12);
    expect(status.checksTotal).toBe(12);
    expect(status.attentionCount).toBe(0);

    const mascot = resolveSidebarMascot(status, null, false);
    expect(mascot.badgeText).toBe("12/12");
    expect(mascot.badgeTone).toBe("ok");
    expect(mascot.says).toBe("Всё под защитой");

    const navMeta = resolveNavMeta("checks", status, false);
    expect(navMeta.showCount).toBe(false);
    expect(navMeta.count).toBe(0);
    expect(navMeta.effectiveDot).toBe("ok");
  });

  it("resolveNavMeta для Программы (apps): warn при uncoveredAppsCount > 0, ok при 0, danger при !on/vpnDropped/aiPaused", () => {
    const baseSnapshot: CoverageSnapshot = {
      sysproxy_enabled: true,
      cli_protection_enabled: true,
      gateway_addr: "127.0.0.1:18080",
      pac_url: "http://127.0.0.1:18080/proxy.pac",
      generated_at_ms: 1,
      cli_mode: "ai_only",
      apps: [
        {
          id: "claude-desktop",
          name: "Claude",
          category: "desktop",
          installed: true,
          status: "off",
          requests_seen: 0,
          ai_requests: 0,
          pac_fetches: 0,
          last_seen_ms: null,
          manual_steps: ["enable_system_proxy"],
          detail: "Выключено",
        },
        {
          id: "cursor",
          name: "Cursor",
          category: "ide",
          installed: true,
          status: "confirmed",
          requests_seen: 3,
          ai_requests: 3,
          pac_fetches: 0,
          last_seen_ms: 1000,
          manual_steps: [],
          detail: "Под защитой",
        },
      ],
    };

    const statusWithUncovered = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: null,
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "4.0.0",
      currentCountry: "NL",
      scanLatencyMs: null,
      coverageSnapshot: baseSnapshot,
    });
    expect(statusWithUncovered.uncoveredAppsCount).toBe(1);

    const warnMeta = resolveNavMeta("apps", statusWithUncovered, false);
    expect(warnMeta.effectiveDot).toBe("warn");
    expect(warnMeta.dotLive).toBe(false);

    const statusAllCovered = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: null,
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "4.0.0",
      currentCountry: "NL",
      scanLatencyMs: null,
      coverageSnapshot: {
        ...baseSnapshot,
        apps: baseSnapshot.apps.map((app) => ({ ...app, status: "confirmed" })),
      },
    });
    expect(statusAllCovered.uncoveredAppsCount).toBe(0);

    const okMeta = resolveNavMeta("apps", statusAllCovered, false);
    expect(okMeta.effectiveDot).toBe("ok");
    expect(okMeta.dotLive).toBe(true);

    expect(resolveNavMeta("apps", { ...statusWithUncovered, protectionOn: false }, false).effectiveDot).toBe("danger");
    expect(resolveNavMeta("apps", { ...statusWithUncovered, vpnDropped: true }, false).effectiveDot).toBe("danger");
    expect(resolveNavMeta("apps", { ...statusWithUncovered, aiPaused: true }, false).effectiveDot).toBe("danger");
  });
});
