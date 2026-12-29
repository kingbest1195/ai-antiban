// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildShellV4Status } from "../../app/shellV4Status";
import { filterPaletteItems } from "../../ui/Palette";
import type { CheckResult, CoverageSnapshot, RiskReport, RoutesSnapshot, RouteView } from "../../types";
import {
  ALL_12_SECTIONS,
  COMPACT_BREAKPOINT_PX,
  CommandPalette,
  SIDEBAR_HOVER_LEAVE_MS,
  SIDEBAR_NAV_GROUPS,
  ShellV4Layout,
  Sidebar,
  Topbar,
  buildCommandPaletteItems,
  createSidebarHoverController,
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
  version: "4.1.0",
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

  it("рендерит Sidebar со всеми 12 разделами в 3 группах, 1-строчной Рацией в Telegram, Настройками перед футером", () => {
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
    expect(SIDEBAR_NAV_GROUPS.map((g) => g.id)).toEqual(["core", "accounts_ai", "protection_system"]);
    expect(html).toContain('data-nav-group="core"');
    expect(html).toContain('data-nav-group="accounts_ai"');
    expect(html).toContain("Аккаунты и ИИ");
    expect(html).toContain('data-nav-group="protection_system"');
    expect(html).toContain("Защита и система");
    expect(html).toContain("Рация в Telegram");
    expect(html).not.toContain("Ты ушёл, а я на связи");
    expect(html).toContain("Не настроен");
    expect(html).toContain("11:07");
    expect(html).not.toContain("za-mascot__badge");

    // Порядок: Обзор -> Подключение -> Программы -> Claude -> Antigravity -> Чистая комната -> Аккаунты -> Бункер -> Проверки -> Настройки -> футер (Гайды -> Помощь)
    const connectPos = html.indexOf('data-section="connect"');
    const appsPos = html.indexOf('data-section="apps"');
    const claudePos = html.indexOf('data-section="claude"');
    const bunkerPos = html.indexOf('data-section="bunker"');
    const settingsPos = html.indexOf('data-section="settings"');
    const footPos = html.indexOf("za-side__foot");
    const guidesPos = html.indexOf('data-section="guides"');
    const sosPos = html.indexOf('data-section="sos"');
    expect(connectPos).toBeLessThan(appsPos);
    expect(appsPos).toBeLessThan(claudePos);
    expect(claudePos).toBeLessThan(bunkerPos);
    expect(bunkerPos).toBeLessThan(settingsPos);
    expect(settingsPos).toBeGreaterThan(-1);
    expect(settingsPos).toBeLessThan(footPos);
    expect(guidesPos).toBeGreaterThan(footPos);
    expect(sosPos).toBeGreaterThan(guidesPos);

    // Футер: Поддержать | GitHub + компактная подпись о бесплатности + версия
    expect(html).toContain("Поддержать");
    expect(html).toContain("GitHub");
    expect(html).toContain("Бесплатно · локально");
    expect(html).toContain("4.1.0");

    // Без сырых hex
    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
  });

  it("подсвечивает активный пункт через CSS на кнопке (aria-current + za-nav__item--active) и сохраняет 12 разделов в compact", () => {
    const fullHtml = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "settings",
        isCompact: false,
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        status: BASE_STATUS,
      }),
    );
    expect(fullHtml).not.toContain("za-nav__ind");
    expect(fullHtml).toContain('class="za-nav__item za5-nv za-nav__item--active is-on" type="button" aria-current="page"');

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
    expect(compactHtml).toContain('aria-current="page"');
    expect(compactHtml).toContain("za-nav__item--active");

    const sidebarCss = readFileSync(new URL("../../styles/za-sidebar.css", import.meta.url), "utf8");
    expect(sidebarCss).toContain('.za-nav__item[aria-current="page"]::before');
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
        section: "connect",
        status: BASE_STATUS,
        onRefresh: vi.fn(),
      }),
    );
    expect(topHtml).toContain("Подключение");
    expect(topHtml).not.toContain("Найти действие");
    expect(topHtml).not.toContain("⌘K");
    expect(topHtml).toContain("Нидерланды · 18 мс");
    expect(topHtml).toContain("za-top__refresh");
    expect(topHtml).toContain('aria-label="Обновить"');

    const layoutCss = readFileSync(new URL("../../styles/za-layout.css", import.meta.url), "utf8");
    expect(layoutCss).toContain(".za-top__refresh");
    expect(layoutCss).toContain("height: 28px;");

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
          section: "connect",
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
      version: "4.1.0",
      currentCountry: "NL",
      scanLatencyMs: 18,
    });

    expect(status.checksPassed).toBe(12);
    expect(status.checksTotal).toBe(12);
    expect(status.attentionCount).toBe(0);

    const mascot = resolveSidebarMascot(status, null, false);
    expect(mascot.badgeText).toBe("12/12");
    expect(mascot.badgeTone).toBe("ok");
    expect(mascot.says).toBe("Можно работать");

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
      version: "4.1.0",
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
      version: "4.1.0",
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

  it("F1: CommandPalette содержит «Проверить обновления» и находится по словам обновление/версия/апдейт", () => {
    const onCheckUpdates = vi.fn();
    const items = buildCommandPaletteItems({
      onNavigate: vi.fn(),
      onCheckUpdates,
    });

    for (const q of ["обновление", "версия", "апдейт"]) {
      const matched = filterPaletteItems(items, q);
      expect(matched.some((i) => i.id === "quick:check-updates")).toBe(true);
    }

    const updateItem = items.find((i) => i.id === "quick:check-updates");
    expect(updateItem?.label).toBe("Проверить обновления");
    updateItem?.onSelect();
    expect(onCheckUpdates).toHaveBeenCalledTimes(1);
  });

  it("F1: Sidebar и buildShellV4Status показывают компактный бейдж доступного обновления у Настроек", () => {
    const status = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: null,
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "4.1.0",
      updateInfo: {
        current_version: "4.0.1",
        latest_version: "4.1.0",
        update_available: true,
        release_name: "v4.1.0",
        release_notes: "",
        release_url: "https://example.com",
      },
      currentCountry: "NL",
      scanLatencyMs: null,
    });
    expect(status.updateAvailable).toBe(true);
    expect(status.updateVersion).toBe("4.1.0");

    const meta = resolveNavMeta("settings", status, false);
    expect(meta.effectiveDot).toBe("warn");
    expect(meta.dotLive).toBe(true);
    expect(meta.hint).toBe("v4.1.0");

    const html = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        status,
      }),
    );
    const settingsBtn = html.slice(html.indexOf('data-section="settings"'), html.indexOf('class="za-side__foot"'));
    expect(settingsBtn).toContain("v4.1.0");
    expect(settingsBtn).toContain("za-dot--warn za-dot--live");
    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
  });

  it("F6: Sidebar использует .za-mascot-btn на <button> без двойного .za-mascot и передаёт guardian маскоту", () => {
    const html = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        status: { ...BASE_STATUS, guardian: true },
      }),
    );

    const brandHtml = html.slice(html.indexOf("za-brand"), html.indexOf("za-brand__text"));
    expect(brandHtml).toContain('<button class="za-mascot-btn');
    expect(brandHtml).not.toContain('<button class="za-mascot"');
    expect(brandHtml).toContain('data-mascot-guardian="true"');
    expect(brandHtml).toContain("is-gold");
  });

  it("buildShellV4Status и Topbar: единый маршрут (все 4 через один выход) рендерит одну пилюлю без иконок провайдеров", () => {
    const ok = (code = "OK"): CheckResult => ({ status: "ok", code, message: "ok" });
    const mkReport = (provider: RiskReport["provider"], cc: string, latency: number): RiskReport => ({
      provider,
      overall_status: "green",
      trust_score: 100,
      telemetry: { ip: "198.51.100.1", country_code: cc, resolved_at: 1 },
      geo_result: ok(),
      pinning_result: ok(),
      travel_result: ok(),
      dnsbl_result: ok(),
      dnsbl_clean_count: "",
      asn_result: ok(),
      ipv6_result: ok(),
      timezone_result: ok(),
      checks: [ok()],
      gateway_latency_ms: latency,
    });

    const directSnapshot: RoutesSnapshot = {
      routes: [],
      default_route_id: null,
      provider_routes: {},
      effective: { anthropic: null, openai: null, gemini: null, antigravity: null },
      dangling: [],
    };
    const directStatus = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: mkReport("anthropic", "GB", 875),
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "4.1.0",
      currentCountry: "GB",
      scanLatencyMs: 875,
      routesSnapshot: directSnapshot,
    });
    expect(directStatus.routeGroups).toBeUndefined();

    const directHtml = renderToStaticMarkup(
      createElement(Topbar, { section: "connect", status: directStatus, onRefresh: vi.fn() }),
    );
    expect(directHtml).toContain("Великобритания (GB) · 875 мс");
    expect(directHtml).not.toContain("za-top__routes");
    expect(directHtml).not.toContain("data-provider=");

    const seRoute: RouteView = {
      id: "r-se",
      label: "Zastava · Швеция",
      country: "SE",
      exit_ip: "198.51.100.55",
      enabled: true,
      added_at: 1,
      entries: [],
      status: "active",
      is_default: true,
      bound_providers: [],
      is_profile_route: false,
      health: { reachable: true, observed_country: "SE", latency_ms: 375, checked_at: 1 },
    };
    const sameRouteSnapshot: RoutesSnapshot = {
      routes: [seRoute],
      default_route_id: "r-se",
      provider_routes: {},
      effective: { anthropic: "r-se", openai: "r-se", gemini: "r-se", antigravity: "r-se" },
      dangling: [],
    };
    const sameRouteStatus = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: mkReport("anthropic", "SE", 375),
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "4.1.0",
      currentCountry: "SE",
      scanLatencyMs: 375,
      routesSnapshot: sameRouteSnapshot,
    });
    expect(sameRouteStatus.routeGroups).toBeUndefined();
    const sameRouteHtml = renderToStaticMarkup(
      createElement(Topbar, { section: "connect", status: sameRouteStatus }),
    );
    expect(sameRouteHtml).toContain("Швеция (SE) · 375 мс");
    expect(sameRouteHtml).not.toContain("za-top__routes");
    expect(sameRouteHtml).not.toContain("data-provider=");
  });

  it("buildShellV4Status и Topbar: распределённые маршруты (Claude/Gemini/Antigravity GB + ChatGPT SE) группируются с мини-иконками и тултипами", () => {
    const ok = (code = "OK"): CheckResult => ({ status: "ok", code, message: "ok" });
    const mkReport = (provider: RiskReport["provider"], cc: string, latency: number): RiskReport => ({
      provider,
      overall_status: "green",
      trust_score: 100,
      telemetry: { ip: "198.51.100.1", country_code: cc, resolved_at: 1 },
      geo_result: ok(),
      pinning_result: ok(),
      travel_result: ok(),
      dnsbl_result: ok(),
      dnsbl_clean_count: "",
      asn_result: ok(),
      ipv6_result: ok(),
      timezone_result: ok(),
      checks: [ok()],
      gateway_latency_ms: latency,
    });

    const seRoute: RouteView = {
      id: "r-se",
      label: "Zastava · Швеция",
      country: "SE",
      exit_ip: "198.51.100.55",
      enabled: true,
      added_at: 1,
      entries: [],
      status: "active",
      is_default: false,
      bound_providers: ["openai"],
      is_profile_route: false,
      health: { reachable: true, observed_country: "SE", latency_ms: 375, checked_at: 1 },
    };

    const splitSnapshot: RoutesSnapshot = {
      routes: [seRoute],
      default_route_id: null,
      provider_routes: { openai: "r-se" },
      effective: { anthropic: null, openai: "r-se", gemini: null, antigravity: null },
      dangling: [],
    };

    const status = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: mkReport("anthropic", "GB", 875),
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "4.1.0",
      currentCountry: "GB",
      scanLatencyMs: 875,
      routesSnapshot: splitSnapshot,
      reports: {
        anthropic: mkReport("anthropic", "GB", 875),
        openai: mkReport("openai", "SE", 375),
        gemini: mkReport("gemini", "GB", 875),
        antigravity: mkReport("antigravity", "GB", 875),
      },
    });

    expect(status.routeGroups).toHaveLength(2);
    expect(status.routeGroups?.[0]).toMatchObject({
      id: "direct",
      providers: ["anthropic", "gemini", "antigravity"],
      countryCode: "GB",
      latencyMs: 875,
      isDirect: true,
    });
    expect(status.routeGroups?.[1]).toMatchObject({
      id: "route:r-se",
      providers: ["openai"],
      countryCode: "SE",
      routeLabel: "Zastava · Швеция",
      latencyMs: 375,
      isDirect: false,
    });

    const html = renderToStaticMarkup(
      createElement(Topbar, { section: "connect", status, onRefresh: vi.fn() }),
    );
    expect(html).toContain("za-top__routes");
    expect(html.match(/za-top__route-pill/g)?.length).toBe(2);
    expect(html).toContain('data-provider="anthropic"');
    expect(html).toContain('data-provider="gemini"');
    expect(html).toContain('data-provider="antigravity"');
    expect(html).toContain('data-provider="openai"');
    expect(html).toContain("GB");
    expect(html).toContain("875 мс");
    expect(html).toContain("SE");
    expect(html).toContain("375 мс");
    expect(html).toContain("Claude, Gemini, Antigravity: Через ваш VPN — Великобритания (GB) · 875 мс");
    expect(html).toContain("ChatGPT: Zastava · Швеция (SE) · 375 мс");
    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);

    // Compact 420×580 режим сохраняет все группы без сырых hex
    const compactHtml = renderToStaticMarkup(
      createElement(Topbar, { section: "connect", status, isCompact: true, onRefresh: vi.fn() }),
    );
    expect(compactHtml).toContain("za-top__routes");
    expect(compactHtml).toContain("GB");
    expect(compactHtml).toContain("SE");
  });

  it("v4.2.0 UX: главное окно 960×760 (minHeight 660) и скроллируемый .za-nav без сжатия .za-tg-radio", () => {
    const tauriConf = JSON.parse(
      readFileSync(new URL("../../../src-tauri/tauri.conf.json", import.meta.url), "utf8"),
    ) as { app: { windows: Array<{ label: string; height: number; minHeight?: number }> } };
    const mainWin = tauriConf.app.windows.find((w) => w.label === "main");
    expect(mainWin?.height).toBe(760);
    expect(mainWin?.minHeight).toBe(660);

    const sidebarCss = readFileSync(new URL("../../styles/za-sidebar.css", import.meta.url), "utf8");
    expect(sidebarCss).toMatch(/\.za-nav\s*\{[^}]*flex:\s*1 1 auto;[^}]*min-height:\s*0;[^}]*overflow-y:\s*auto;/s);
    expect(sidebarCss).toMatch(/\.za-tg-radio\s*\{[^}]*flex-shrink:\s*0;/s);
  });

  it("rc.4: красный бейдж маскота НИКОГДА не показывает 12/12 при hygieneCriticalCount > 0 (риски с плюрализацией) и Topbar не обрезает заголовок на 960px", () => {
    const cases: Array<[number, string]> = [
      [1, "1 риск"],
      [2, "2 риска"],
      [4, "4 риска"],
      [5, "5 рисков"],
      [11, "11 рисков"],
      [21, "21 риск"],
    ];
    for (const [count, expected] of cases) {
      const st: ShellV4Status = { ...BASE_STATUS, checksPassed: 12, checksTotal: 12, hygieneCriticalCount: count, hygieneIssueCount: count };
      const mascot = resolveSidebarMascot(st, null, false);
      expect(mascot.badgeTone).toBe("danger");
      expect(mascot.badgeText).toBe(expected);
      expect(mascot.badgeText).not.toBe("12/12");
      const html = renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: st }));
      expect(html).not.toContain("za-mascot__badge");
      expect(html).not.toContain(">12/12<");
    }
    const netFail = resolveSidebarMascot({ ...BASE_STATUS, checksPassed: 11, checksTotal: 12, hygieneCriticalCount: 1 }, null, false);
    expect(netFail.badgeTone).toBe("danger");
    expect(netFail.badgeText).toBe("11/12");

    const layoutCss = readFileSync(new URL("../../styles/za-layout.css", import.meta.url), "utf8");
    expect(layoutCss).toMatch(/\.za-win \.za-top__title\s*\{[^}]*flex:\s*0 0 auto;/s);
    expect(layoutCss).toContain("@media (max-width: 1020px)");
    expect(layoutCss).toContain("@media (max-width: 419px)");
  });

  it("Wave 3A: кейс Олега (BY, trustScore=0, paused=true) — Sidebar, Topbar и ShellV4Layout показывают danger, НЕ «ИИ под защитой» и НЕ zs-badge--ok", () => {
    const ok = (code = "OK"): CheckResult => ({ status: "ok", code, message: "ok" });
    const byReport: RiskReport = {
      provider: "anthropic",
      overall_status: "red",
      trust_score: 0,
      telemetry: { ip: "178.120.1.1", country_code: "BY", resolved_at: 1 },
      geo_result: { status: "critical", code: "SANCTIONED_COUNTRY", message: "BY" },
      pinning_result: ok(),
      travel_result: ok(),
      dnsbl_result: ok(),
      dnsbl_clean_count: "",
      asn_result: ok(),
      ipv6_result: ok(),
      timezone_result: ok(),
      checks: [ok()],
    };
    const status = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: byReport,
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "5.1.1",
      currentCountry: "BY",
      scanLatencyMs: 40,
      trustScore: 0,
      guardPauseStatus: {
        paused: true,
        mode: "until_network_change",
        gate: "blocked",
        gate_reason: "BY",
        manual_killswitch: false,
        pending_providers: [],
        blocked_providers: ["anthropic", "openai", "gemini", "antigravity"],
      },
    });
    expect(status.floodTone).toBe("danger");
    expect(status.mascotMood).toBe("m-bad");

    // На Overview Sidebar НЕ прячет danger под quiet!
    const sideHtml = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        status,
      }),
    );
    expect(sideHtml).toContain("za5-cap za5-ton is-bad");
    expect(sideHtml).toContain("Регион запрещён");
    expect(sideHtml).not.toContain("ИИ под защитой");

    const topHtml = renderToStaticMarkup(
      createElement(Topbar, { section: "connect", status }),
    );
    expect(topHtml).toContain("zs-badge--danger");
    expect(topHtml).not.toContain("zs-badge--ok");
    expect(topHtml).toContain("BY · Опасно");

    const shellHtml = renderToStaticMarkup(
      createElement(ShellV4Layout, {
        section: "overview",
        onSelectSection: vi.fn(),
        status,
      }),
    );
    expect(shellHtml).toContain("za5-bar za5-ton is-bad");
  });

  it("Wave 3A: RU/IR/HK/CN, red, paused, partial/auditError НЕ дают zs-badge--ok и «ИИ под защитой», а здоровый DE даёт ok", () => {
    const ok = (code = "OK"): CheckResult => ({ status: "ok", code, message: "ok" });
    const mkReport = (cc: string, overall_status: "green" | "yellow" | "red", trust_score: number, incomplete = false): RiskReport => ({
      provider: "anthropic",
      overall_status,
      trust_score,
      incomplete,
      telemetry: { ip: "185.1.1.1", country_code: cc, resolved_at: 1 },
      geo_result: ok(),
      pinning_result: ok(),
      travel_result: ok(),
      dnsbl_result: ok(),
      dnsbl_clean_count: "",
      asn_result: ok(),
      ipv6_result: ok(),
      timezone_result: ok(),
      checks: [ok()],
    });
    const base = {
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "5.1.1",
      scanLatencyMs: 30,
    };

    for (const cc of ["RU", "IR", "HK", "CN"]) {
      const s = buildShellV4Status({ ...base, activeReport: mkReport(cc, "green", 100), currentCountry: cc, trustScore: 100 });
      expect(s.floodTone).toBe("danger");
      expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: s }))).not.toContain("zs-badge--ok");
      expect(renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: s }))).not.toContain("ИИ под защитой");
    }

    const redS = buildShellV4Status({ ...base, activeReport: mkReport("DE", "red", 10), currentCountry: "DE", trustScore: 10 });
    expect(redS.floodTone).toBe("danger");

    const pausedS = buildShellV4Status({
      ...base,
      activeReport: mkReport("DE", "green", 100),
      currentCountry: "DE",
      trustScore: 100,
      guardPauseStatus: {
        paused: true,
        mode: "until_network_change",
        gate: "blocked",
        gate_reason: "Смена IP",
        manual_killswitch: false,
        pending_providers: [],
        blocked_providers: ["anthropic"],
      },
    });
    expect(pausedS.floodTone).toBe("warn");
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: pausedS }))).toContain("zs-badge--warn");
    expect(renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: pausedS }))).toContain("za5-cap za5-ton is-wrn");

    const partialS = buildShellV4Status({ ...base, activeReport: mkReport("DE", "green", 100, true), currentCountry: "DE", trustScore: 100 });
    expect(partialS.floodTone).toBe("warn");
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: partialS }))).toContain("zs-badge--warn");
    expect(renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: partialS }))).toContain("<b>Есть замечания</b>");
    expect(renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: { ...partialS, attentionCount: 0 } }))).toContain("<b>Частично</b>");

    const pausedAndCooldownS = buildShellV4Status({
      ...base,
      activeReport: mkReport("DE", "green", 100),
      currentCountry: "DE",
      trustScore: 100,
      state: { ip_change_cooldown_until: Math.floor(Date.now() / 1000) + 600 } as unknown as import("../../types").AppStateData,
      guardPauseStatus: {
        paused: true,
        mode: "until_network_change",
        gate: "blocked",
        gate_reason: "Смена IP",
        manual_killswitch: false,
        pending_providers: [],
        blocked_providers: ["anthropic"],
      },
    });
    expect(pausedAndCooldownS.cooldownActive).toBe(true);
    expect(pausedAndCooldownS.guardPaused).toBe(true);
    const pausedCooldownSide = renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: pausedAndCooldownS }));
    expect(pausedCooldownSide).toContain("ИИ на паузе");
    expect(pausedCooldownSide).not.toContain("Подождите");
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: pausedAndCooldownS }))).toContain("ИИ на паузе");

    const errS = buildShellV4Status({ ...base, activeReport: mkReport("DE", "green", 100), currentCountry: "DE", trustScore: 100, auditError: "boom" });
    expect(errS.floodTone).toBe("warn");
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: errS }))).not.toContain("zs-badge--ok");

    const healthyDe = buildShellV4Status({ ...base, activeReport: mkReport("DE", "green", 100), currentCountry: "DE", trustScore: 100 });
    expect(healthyDe.floodTone).toBe("ok");
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: healthyDe }))).toContain("zs-badge--ok");
    expect(renderToStaticMarkup(createElement(Sidebar, { section: "checks", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: healthyDe }))).toContain("ИИ под защитой");

    const pinnedGreenGb = buildShellV4Status({
      ...base,
      activeReport: {
        ...mkReport("GB", "green", 100),
        telemetry: { ip: "185.212.102.40", country_code: "GB", resolved_at: 1 },
      },
      currentIp: "185.212.102.40",
      currentCountry: "GB",
      trustScore: 100,
      state: {
        pinned_ip: "185.212.102.40",
        ip_change_cooldown_until: Math.floor(Date.now() / 1000) + 3600,
      } as unknown as import("../../types").AppStateData,
    });
    expect(pinnedGreenGb.heroState).toBe("on");
    expect(pinnedGreenGb.floodTone).toBe("ok");
    expect(pinnedGreenGb.cooldownActive).toBe(false);
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: pinnedGreenGb }))).toContain("zs-badge--ok");
    expect(renderToStaticMarkup(createElement(Sidebar, { section: "checks", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: pinnedGreenGb }))).toContain("ИИ под защитой");
  });

  it("кнопка питания .za5-cap-key вызывает onTogglePower (не no-op) и подключена в AppShell", async () => {
    const appShellSrc = readFileSync(new URL("../../app/AppShell.tsx", import.meta.url), "utf8");
    expect(appShellSrc).toContain("onTogglePower={() => void toggles.handleToggleSysproxy()}");

    const htmlOn = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        onTogglePower: vi.fn(),
        status: { ...BASE_STATUS, protectionOn: true },
      }),
    );
    expect(htmlOn).toContain('aria-label="Выключить защиту"');

    const htmlOff = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        onTogglePower: vi.fn(),
        status: { ...BASE_STATUS, protectionOn: false },
      }),
    );
    expect(htmlOff).toContain('aria-label="Включить защиту"');

    // Реальный клик по .za5-cap-key вызывает onTogglePower, а не onSelectSection
    const onTogglePower = vi.fn();
    const onSelectSection = vi.fn();
    vi.resetModules();
    vi.doMock("react", async () => {
      const actual = await vi.importActual<typeof import("react")>("react");
      return {
        ...actual,
        useState: (init: unknown) => [typeof init === "function" ? (init as () => unknown)() : init, vi.fn()],
        useRef: (init: unknown) => ({ current: init }),
        useEffect: () => {},
        useLayoutEffect: () => {},
        useCallback: (fn: unknown) => fn,
      };
    });
    try {
      const { Sidebar: IsolatedSidebar } = await import("./Sidebar");
      const tree = IsolatedSidebar({
        section: "overview",
        onSelectSection,
        onOpenPalette: vi.fn(),
        onTogglePower,
        status: BASE_STATUS,
      });
      const findByClass = (node: unknown, cls: string): { props?: { onClick?: () => void } } | null => {
        if (!node || typeof node !== "object") return null;
        if (Array.isArray(node)) {
          for (const item of node) {
            const hit = findByClass(item, cls);
            if (hit) return hit;
          }
          return null;
        }
        const el = node as { props?: { className?: string; onClick?: () => void; children?: unknown } };
        if (typeof el.props?.className === "string" && el.props.className.split(/\s+/).includes(cls)) {
          return el;
        }
        return findByClass(el.props?.children, cls);
      };
      const powerBtn = findByClass(tree, "za5-cap-key");
      expect(powerBtn?.props?.onClick).toBeTypeOf("function");
      powerBtn?.props?.onClick?.();
      expect(onTogglePower).toHaveBeenCalledTimes(1);
      expect(onSelectSection).not.toHaveBeenCalled();
    } finally {
      vi.doUnmock("react");
      vi.resetModules();
    }
  });
});
