// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { pushRoute, popRoute, resetRouteStack } from "../../shared/hooks/useNavigation";
import type { Route } from "../../shared/hooks/useNavigation";
import type { AppStateData, PersonaRiskReport } from "../../types";
import type { OverviewScreenProps } from "../overview/OverviewScreen";
import type { OverviewView } from "./types";
import { HeaderBar, menuWithout } from "./HeaderBar";
import { HomeHub, buildHomeHubIpMenu, resolveMascotState, resolvePersonaPill } from "./HomeHub";
import { NotificationStack } from "./NotificationStack";
import { PowerPill } from "./PowerPill";
import { SectionList } from "./SectionList";
import { AlertStrip, selectAlertPriorityIds } from "./AlertStrip";
import { shouldShowWhatsNew } from "./WhatsNewSheet";

const shellV3CssRaw = readFileSync(new URL("./shellV3.css", import.meta.url), "utf8");

function makeBaseOverview(overrides: Partial<OverviewScreenProps> = {}): OverviewScreenProps {
  return {
    reports: {},
    activeReport: null,
    state: null,
    refreshing: false,
    auditError: null,
    startupPending: false,
    partial: null,
    currentIp: "1.2.3.4",
    trustScore: 95,
    gatewayStats: {
      protected_ai_requests: 12,
      intercepted_leaks: 0,
      direct_bypassed_requests: 5,
      active_ai_tunnels: 1,
      uptime_seconds: 120,
      last_protected_host: "api.anthropic.com",
      recent_events: [],
    },
    updateInfo: null,
    coverageSnapshot: null,
    routesSnapshot: null,
    hideIpMode: false,
    dataAgeMinutes: null,
    sysproxyActive: true,
    cliProtected: true,
    killswitchFrozen: false,
    onToggleSysproxy: vi.fn(),
    onToggleCli: vi.fn(),
    onToggleKillswitch: vi.fn(),
    onCopyIp: vi.fn(),
    onPinIp: vi.fn(),
    onUnpinIp: vi.fn(),
    onToggleStrict: vi.fn(),
    onAllowProvider: vi.fn(),
    onUnblockProvider: vi.fn(),
    onRetry: vi.fn(),
    onFixService: vi.fn(),
    onOpenChecks: vi.fn(),
    onOpenTimezone: vi.fn(),
    onOpenUpdate: vi.fn(),
    onOpenCrashTest: vi.fn(),
    ...overrides,
  };
}

function makeBaseView(overrides: Partial<OverviewView> = {}): OverviewView {
  return {
    loading: false,
    failed: false,
    progress: { done: 13, total: 13 },
    model: {
      verdict: "Вы защищены",
      tone: "ok",
      checksPassed: 13,
      checksTotal: 13,
      checksUnknown: 0,
      checksLabel: "13 из 13",
      pinState: "none",
      providerName: "Cloudflare",
      banner: null,
      services: [
        { id: "anthropic", status: "ok" },
        { id: "openai", status: "ok" },
        { id: "gemini", status: "ok" },
      ],
    },
    ...overrides,
  };
}

describe("Shell v3 navStack", () => {
  it("preserves route params across push and pop (Clean Room Step 4 -> Guide -> Back)", () => {
    let stack: Route[] = [{ page: "home" }];
    stack = pushRoute(stack, { page: "clean-room", cleanRoomTab: "launchpad", cleanRoomStep: 4 });
    stack = pushRoute(stack, { page: "guides", guideRef: "02-safe-payment-cards" });
    expect(stack).toHaveLength(3);

    stack = popRoute(stack);
    expect(stack[stack.length - 1]).toEqual({
      page: "clean-room",
      cleanRoomTab: "launchpad",
      cleanRoomStep: 4,
    });
  });

  it("returns from Clean Room Step 1 back to SOS/Backup with sosBranch preserved", () => {
    let stack: Route[] = [{ page: "home" }];
    stack = pushRoute(stack, { page: "backup", sosBranch: "banned" });
    stack = pushRoute(stack, { page: "clean-room", cleanRoomTab: "launchpad", cleanRoomStep: 1 });
    stack = popRoute(stack);
    expect(stack[stack.length - 1]).toEqual({ page: "backup", sosBranch: "banned" });
  });

  it("preserves checksProvider when returning from Guides", () => {
    let stack: Route[] = [{ page: "home" }];
    stack = pushRoute(stack, { page: "checks", checksProvider: "openai" });
    stack = pushRoute(stack, { page: "guides", guideRef: "01-personal-vpn-15min" });
    stack = popRoute(stack);
    expect(stack[stack.length - 1]).toEqual({ page: "checks", checksProvider: "openai" });
    expect(resetRouteStack()).toEqual([{ page: "home" }]);
  });
});

describe("PowerPill", () => {
  it("disables button during startupPending or togglingSysproxy and uses mascot transition classes", () => {
    const htmlPending = renderToStaticMarkup(
      createElement(PowerPill, { on: false, startupPending: true, toggling: false, onToggle: vi.fn() }),
    );
    expect(htmlPending).toContain("disabled");
    expect(htmlPending).toContain("Запуск защиты");
    expect(htmlPending).toContain("zs-power-transition");

    const htmlToggling = renderToStaticMarkup(
      createElement(PowerPill, { on: false, startupPending: false, toggling: true, onToggle: vi.fn() }),
    );
    expect(htmlToggling).toContain("disabled");
    expect(htmlToggling).toContain("zs-power-transition--waking");
    expect(htmlToggling).toContain("Включаем защиту");
  });
});

describe("AlertStrip", () => {
  it("orders banners by priority: problem > cowork > cooldown > expiring", () => {
    expect(
      selectAlertPriorityIds({
        hasProblem: true,
        coworkNeedsRepair: true,
        hasCooldown: true,
        hasExpiringKey: true,
      }),
    ).toEqual(["problem", "cowork", "cooldown", "expiring"]);
  });

  it("renders top 1 banner and 'ещё N' expand pill when multiple alerts are active", () => {
    const html = renderToStaticMarkup(
      createElement(AlertStrip, {
        view: makeBaseView({ model: { ...makeBaseView().model, banner: "stopped" } }),
        overview: makeBaseOverview(),
        coworkGuard: {
          status: {
            platform: "windows",
            supported: true,
            service_present: true,
            service_running: true,
            start_type: 2,
            task_installed: false,
            task_healthy: false,
            needs_repair: true,
            detected_ai_apps: [],
            summary: "CoworkVMService needs repair",
          },
          needsRepair: true,
          repairing: false,
          error: null,
          repair: vi.fn(async () => null),
          refresh: vi.fn(async () => null),
        },
        ipChangeCooldownUntil: Math.floor(Date.now() / 1000) + 3600,
        routeUnavailableBanner: null,
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
      }),
    );
    expect(html).toContain("ещё 2");
  });

  it("показывает ошибку coworkGuard.error и человеческое имя службы при сбое ремонта", () => {
    const html = renderToStaticMarkup(
      createElement(AlertStrip, {
        view: makeBaseView(),
        overview: makeBaseOverview(),
        coworkGuard: {
          status: {
            platform: "windows",
            supported: true,
            service_present: true,
            service_running: true,
            start_type: 2,
            task_installed: false,
            task_healthy: false,
            needs_repair: true,
            detected_ai_apps: [],
            summary: "Задача планировщика отсутствует",
          },
          needsRepair: true,
          repairing: false,
          error: "Запрос прав администратора отменён",
          repair: vi.fn(async () => null),
          refresh: vi.fn(async () => null),
        },
        ipChangeCooldownUntil: null,
        routeUnavailableBanner: null,
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
      }),
    );
    expect(html).toContain("Фоновая служба Claude не защищена");
    expect(html).toContain("Запрос прав администратора отменён");
    expect(html).not.toContain("CoworkVMService");
  });
});

describe("WhatsNewSheet visibility", () => {
  it("shows only for v2->v3 migrators with onboarding_v3_done=true and whats_new_v3_seen=false", () => {
    const migrator = { onboarding_v3_done: true, whats_new_v3_seen: false } as AppStateData;
    const seen = { onboarding_v3_done: true, whats_new_v3_seen: true } as AppStateData;
    const freshUser = { onboarding_v3_done: false, whats_new_v3_seen: false } as AppStateData;

    expect(shouldShowWhatsNew(migrator)).toBe(true);
    expect(shouldShowWhatsNew(seen)).toBe(false);
    expect(shouldShowWhatsNew(freshUser)).toBe(false);
    expect(shouldShowWhatsNew(null)).toBe(false);
  });
});

describe("HomeHub & HeaderBar & NotificationStack", () => {
  it("renders 5 sections and Persona pill on HomeHub", () => {
    const personaRisk: PersonaRiskReport = {
      score: 62,
      level: "high",
      factors: [],
      self_check: {
        bought_or_grey_account: false,
        virtual_sms_used: false,
        reseller_payment_used: false,
        multi_account_same_browser: false,
      },
      recommended_actions: ["Check IP"],
      evaluated_at: 1,
    };
    const html = renderToStaticMarkup(
      createElement(HomeHub, {
        overview: makeBaseOverview(),
        view: makeBaseView(),
        togglingSysproxy: false,
        coworkGuard: {
          status: null,
          needsRepair: false,
          repairing: false,
          error: null,
          repair: vi.fn(async () => null),
          refresh: vi.fn(async () => null),
        },
        personaRisk,
        gatewayStats: {
      protected_ai_requests: 12,
      intercepted_leaks: 0,
      direct_bypassed_requests: 5,
      active_ai_tunnels: 1,
      uptime_seconds: 120,
      last_protected_host: "api.anthropic.com",
      recent_events: [],
    },
        state: null,
        routeUnavailableBanner: null,
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
        version: "3.0.0",
      }),
    );

    expect(html).toContain("Нейросети и защита");
    expect(html).toContain("Чистая комната");
    expect(html).toContain("Аккаунты, Бункер и SOS");
    expect(html).toContain("VPN и ключи");
    expect(html).toContain("Проверки и гайды");
    expect(html).toContain("Риск: Высокий");
    expect(html).toContain("Остановить сеть");
    expect(html).toContain("❤️ Поддержать");
    expect(html).toContain("★ GitHub");
    expect(shellV3CssRaw).toContain("grid-template-columns: 1fr 1fr;");
    expect(shellV3CssRaw).toContain("width: 100%;");
  });

  it("maps mascot and persona pill states accurately", () => {
    expect(resolveMascotState({ sysproxyActive: true, killswitchFrozen: false, overallStatus: "green" })).toBe("protected");
    expect(resolveMascotState({ sysproxyActive: false, killswitchFrozen: false })).toBe("sleep");
    expect(resolveMascotState({ sysproxyActive: true, killswitchFrozen: true })).toBe("alert");
    expect(resolvePersonaPill(10)).toEqual({ label: "Риск: Низкий", tone: "ok" });
    expect(resolvePersonaPill(35)).toEqual({ label: "Риск: Средний", tone: "warn" });
    expect(resolvePersonaPill(70)).toEqual({ label: "Риск: Высокий", tone: "danger" });
  });

  it("excludes subscription, rescan, syncTimezone from HeaderBar menu and preserves CopyErrorLogButton", () => {
    const filtered = menuWithout([
      { id: "subscription", label: "Sub", onSelect: vi.fn() },
      { id: "rescan", label: "Rescan", onSelect: vi.fn() },
      { id: "timezone", label: "TZ", onSelect: vi.fn() },
      { id: "settings", label: "Settings", onSelect: vi.fn() },
    ]);
    expect(filtered.map((m) => m.id)).toEqual(["settings"]);

    const headerHtml = renderToStaticMarkup(
      createElement(HeaderBar, {
        pingMs: 42,
        refreshing: false,
        onRescan: vi.fn(),
        hideIpMode: false,
        onToggleHideIp: vi.fn(),
        updateInfo: null,
        onOpenUpdate: vi.fn(),
        menuItems: [],
      }),
    );
    expect(headerHtml).toContain("42 мс");

    const slowHeaderHtml = renderToStaticMarkup(
      createElement(HeaderBar, {
        pingMs: 4252,
        refreshing: false,
        onRescan: vi.fn(),
        hideIpMode: false,
        onToggleHideIp: vi.fn(),
        updateInfo: null,
        onOpenUpdate: vi.fn(),
        menuItems: [],
      }),
    );
    expect(slowHeaderHtml).toContain("4,3 с");
    expect(slowHeaderHtml).not.toContain("4252 мс");

    const notesHtml = renderToStaticMarkup(
      createElement(NotificationStack, {
        toasts: [{ id: "1", tone: "danger", title: "Ошибка", description: "Детали ошибки" }],
        onDismiss: vi.fn(),
      }),
    );
    expect(notesHtml).toContain("Ошибка");
  });

  it("renders SectionList with 5 rows", () => {
    const html = renderToStaticMarkup(
      createElement(SectionList, {
        overview: makeBaseOverview(),
        view: makeBaseView(),
        state: null,
        personaRisk: null,
        onPushRoute: vi.fn(),
      }),
    );
    expect(html.match(/<li class="zs-row/g)?.length).toBe(5);
  });

  it("AlertStrip (photo_349): использует понятный русский заголовок без CoworkVMService в заголовке и показывает coworkGuard.error", () => {
    const onToast = vi.fn();
    const repair = vi.fn(async () => null);
    const overview = { ...makeBaseOverview(), onToast };
    const view = { ...makeBaseView(), model: { ...makeBaseView().model, banner: null } };

    const html = renderToStaticMarkup(
      createElement(AlertStrip, {
        view,
        overview,
        coworkGuard: {
          status: null,
          needsRepair: true,
          repairing: false,
          error: "Доступ запрещён (отменено UAC)",
          repair,
          refresh: vi.fn(async () => null),
        },
        ipChangeCooldownUntil: null,
        routeUnavailableBanner: null,
        routesSnapshot: null,
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
      }),
    );

    expect(html).toContain("Фоновая служба Claude не защищена");
    expect(html).not.toContain("CoworkVMService");
    expect(html).toContain("Доступ запрещён (отменено UAC)");
    expect(html).toContain('role="alert"');
  });

  it("HomeHub показывает TZ-баннер ТОЛЬКО при warn/crit (включая TIMEZONE_SYNCED_CLI_ONLY) и без primary CTA в AlertStrip", () => {
    const cliOnlyReport = {
      provider: "anthropic" as const,
      overall_status: "yellow" as const,
      trust_score: 90,
      telemetry: { ip: "185.212.102.40", country_code: "NL", timezone: "Europe/Amsterdam", resolved_at: 1 },
      geo_result: { status: "ok" as const, code: "GEO_OK", message: "ok" },
      pinning_result: { status: "ok" as const, code: "PIN_OK", message: "ok" },
      travel_result: { status: "ok" as const, code: "TRAVEL_OK", message: "ok" },
      dnsbl_result: { status: "ok" as const, code: "DNSBL_OK", message: "ok" },
      dnsbl_clean_count: "",
      asn_result: { status: "ok" as const, code: "ASN_OK", message: "ok" },
      ipv6_result: { status: "ok" as const, code: "IPV6_OK", message: "ok" },
      timezone_result: { status: "warning" as const, code: "TIMEZONE_SYNCED_CLI_ONLY", message: "CLI only" },
      checks: [],
    };
    const commonHomeProps = {
      togglingSysproxy: false,
      coworkGuard: {
        status: null,
        needsRepair: false,
        repairing: false,
        error: null,
        repair: vi.fn(async () => null),
        refresh: vi.fn(async () => null),
      },
      personaRisk: null,
      gatewayStats: null,
      state: null,
      routeUnavailableBanner: null,
      onPushRoute: vi.fn(),
      onDismissRouteUnavailable: vi.fn(),
      onRefreshRoutes: vi.fn(async () => {}),
      onRefreshState: vi.fn(async () => {}),
      onAuditRefresh: vi.fn(),
      version: "3.1.0",
    };

    const htmlWarn = renderToStaticMarkup(
      createElement(HomeHub, {
        ...commonHomeProps,
        overview: makeBaseOverview({ activeReport: cliOnlyReport }),
        view: makeBaseView({ model: { ...makeBaseView().model, banner: "timezone" } }),
      }),
    );
    expect(htmlWarn).toContain("Часовой пояс системы отличается от IP");
    expect(htmlWarn).toContain("Синхронизировать пояс системы");
    expect(htmlWarn).not.toContain("zs-btn--primary");

    const htmlOk = renderToStaticMarkup(
      createElement(HomeHub, {
        ...commonHomeProps,
        overview: makeBaseOverview({
          activeReport: {
            ...cliOnlyReport,
            overall_status: "green",
            timezone_result: { status: "ok", code: "TIMEZONE_OK", message: "ok" },
          },
        }),
        view: makeBaseView({ model: { ...makeBaseView().model, banner: null } }),
        osTz: {
          osTzStatus: {
            synced: true,
            current_os_tz: "Europe/Amsterdam",
            original_os_tz: "Europe/Moscow",
            synced_target_tz: "Europe/Amsterdam",
            auto_restore_pending: true,
          },
          osTzLoading: false,
          syncOsTimezone: vi.fn(),
          restoreOsTimezone: vi.fn(),
        },
      }),
    );
    expect(htmlOk).not.toContain("Часовой пояс системы отличается от IP");
    expect(htmlOk).not.toContain("Часовой пояс не совпадает со страной IP");
  });

  it("§7.7 при активном route://unavailable HomeHub переводит маскот в alert и НЕ показывает зелёный щит 100 из 100", () => {
    expect(
      resolveMascotState({
        sysproxyActive: true,
        killswitchFrozen: false,
        overallStatus: "green",
        routeUnavailable: true,
      }),
    ).toBe("alert");
    expect(
      resolveMascotState({
        sysproxyActive: true,
        killswitchFrozen: false,
        guardGate: "pending",
      }),
    ).toBe("scanning");

    const htmlBroken = renderToStaticMarkup(
      createElement(HomeHub, {
        togglingSysproxy: false,
        coworkGuard: {
          status: null,
          needsRepair: false,
          repairing: false,
          error: null,
          repair: vi.fn(async () => null),
          refresh: vi.fn(async () => null),
        },
        personaRisk: null,
        gatewayStats: null,
        state: null,
        routeUnavailableBanner: {
          route_id: "key-1",
          provider: "anthropic",
          reason: "unreachable",
          message: "Маршрут недоступен",
        },
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
        version: "3.2.0",
        overview: makeBaseOverview({ trustScore: 100 }),
        view: makeBaseView({
          model: {
            ...makeBaseView().model,
            verdict: "Маршрут недоступен",
            tone: "danger",
            banner: "stopped",
            services: [
              { id: "anthropic", status: "critical" },
              { id: "openai", status: "checking" },
              { id: "gemini", status: "ok" },
            ],
          },
        }),
      }),
    );

    expect(htmlBroken).toContain("Маршрут недоступен");
    expect(htmlBroken).toContain("Проверка адреса недоступна");
    expect(htmlBroken).toContain("zs-v3-trust__num--danger");
    expect(htmlBroken).not.toContain("0 из 100");
    expect(htmlBroken).not.toContain("100 из 100");
    expect(htmlBroken).not.toContain("zs-v3-persona-pill--ok");
    expect(htmlBroken).not.toContain("Запросы к ИИ удерживаются");
    expect(htmlBroken).toContain("Заблокированы: Claude");
    expect(htmlBroken).not.toContain("❤️ Поддержать");
    expect(htmlBroken).not.toContain("★ GitHub");

    const htmlFrozen = renderToStaticMarkup(
      createElement(HomeHub, {
        togglingSysproxy: false,
        coworkGuard: {
          status: null,
          needsRepair: false,
          repairing: false,
          error: null,
          repair: vi.fn(async () => null),
          refresh: vi.fn(async () => null),
        },
        personaRisk: null,
        gatewayStats: null,
        state: null,
        routeUnavailableBanner: null,
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
        version: "3.3.0",
        overview: makeBaseOverview({ killswitchFrozen: true }),
        view: makeBaseView({ model: { ...makeBaseView().model, tone: "ok" } }),
      }),
    );
    expect(htmlFrozen).not.toContain("❤️ Поддержать");
    expect(htmlFrozen).not.toContain("★ GitHub");
  });

  it("HomeHub IP-меню содержит Включить/Выключить строгий режим, Закрепить/Открепить IP, Скопировать IP и компактный бейдж", () => {
    const onCopyIp = vi.fn();
    const onPinIp = vi.fn();
    const onUnpinIp = vi.fn();
    const onToggleStrict = vi.fn();
    const overview = makeBaseOverview({
      currentIp: "185.220.101.5",
      onCopyIp,
      onPinIp,
      onUnpinIp,
      onToggleStrict,
    });

    // 1. Не закреплён и строгий выключен -> меню содержит «Закрепить текущий IP» и «Включить строгий режим»
    const unpinnedState: AppStateData = {
      pinned_ip: null,
      strict_pinning_enabled: false,
      ip_history: {},
      session_allowed_providers: [],
      blocked_providers: [],
    };
    const { menu: unpinnedMenu, pinned: isPinned1, strict: isStrict1 } = buildHomeHubIpMenu(overview, unpinnedState);
    expect(isPinned1).toBe(false);
    expect(isStrict1).toBe(false);
    expect(unpinnedMenu.map((m) => (m.type === "separator" ? "-" : m.label))).toEqual([
      "Скопировать IP",
      "Закрепить текущий IP",
      "Включить строгий режим",
    ]);

    const pinEntry = unpinnedMenu.find((m) => m.id === "pin");
    const strictOnEntry = unpinnedMenu.find((m) => m.id === "strict");
    const copyEntry = unpinnedMenu.find((m) => m.id === "copy");
    if (copyEntry && copyEntry.type !== "separator") copyEntry.onSelect();
    if (pinEntry && pinEntry.type !== "separator") pinEntry.onSelect();
    if (strictOnEntry && strictOnEntry.type !== "separator") strictOnEntry.onSelect();
    expect(onCopyIp).toHaveBeenCalledTimes(1);
    expect(onPinIp).toHaveBeenCalledWith("185.220.101.5", undefined);
    expect(onToggleStrict).toHaveBeenCalledTimes(1);

    // 2. Закреплён и строгий включён -> «Открепить IP», «Выключить строгий режим» и inline-индикатор «Строгий» в zs-v3-meta
    const pinnedStrictState: AppStateData = {
      ...unpinnedState,
      pinned_ip: "185.220.101.5",
      strict_pinning_enabled: true,
    };
    const { menu: pinnedMenu, pinned: isPinned2, strict: isStrict2 } = buildHomeHubIpMenu(overview, pinnedStrictState);
    expect(isPinned2).toBe(true);
    expect(isStrict2).toBe(true);
    expect(pinnedMenu.map((m) => (m.type === "separator" ? "-" : m.label))).toEqual([
      "Скопировать IP",
      "Открепить IP",
      "Выключить строгий режим",
    ]);
    const unpinEntry = pinnedMenu.find((m) => m.id === "unpin");
    const strictOffEntry = pinnedMenu.find((m) => m.id === "strict");
    if (unpinEntry && unpinEntry.type !== "separator") unpinEntry.onSelect();
    if (strictOffEntry && strictOffEntry.type !== "separator") strictOffEntry.onSelect();
    expect(onUnpinIp).toHaveBeenCalledWith(undefined);
    expect(onToggleStrict).toHaveBeenCalledTimes(2);

    const htmlStrict = renderToStaticMarkup(
      createElement(HomeHub, {
        overview,
        view: makeBaseView(),
        togglingSysproxy: false,
        coworkGuard: {
          status: null,
          needsRepair: false,
          repairing: false,
          error: null,
          repair: vi.fn(async () => null),
          refresh: vi.fn(async () => null),
        },
        personaRisk: null,
        gatewayStats: null,
        state: pinnedStrictState,
        routeUnavailableBanner: null,
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
        version: "3.3.0",
      }),
    );
    expect(htmlStrict).toContain('aria-label="Действия с IP"');
    expect(htmlStrict).toContain("zs-v3-meta--ip");
    expect(htmlStrict).toContain("zs-v3-meta__strict");
    expect(htmlStrict).toContain("Строгий");
    expect(shellV3CssRaw).toContain(".zs-v3-meta--ip");
    expect(shellV3CssRaw).toContain("flex-wrap: nowrap");
  });
});
