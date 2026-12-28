// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { CleanRoomAuditReport, CleanRoomProfile, RouteView } from "../../types";
import { createCleanProfile, launchCleanBrowser, listCleanProfiles, selectCleanProfile } from "../../utils/api/cleanRoom";
import { ConnectV4Screen } from "../connect/ConnectV4Screen";
import { CleanRoomV4CreateForm } from "./CleanRoomV4CreateForm";
import { CleanRoomV4ProfileItem } from "./CleanRoomV4ProfileItem";
import { CleanRoomV4SandboxCard } from "./CleanRoomV4SandboxCard";
import { CleanRoomV4Screen } from "./CleanRoomV4Screen";
import { CleanRoomWorkView } from "./CleanRoomWorkView";
import { PreFlightAuditCard } from "./PreFlightAuditCard";
import { buildRadarLayers } from "./auditRadarModel";
import {
  findRouteConflictForCreation,
  pickNextFreeRouteId,
  resolveFindingCollision,
} from "./cleanRoomCollision";

const ROUTES: RouteView[] = [
  {
    id: "route-us-1",
    label: "US Proxy 1",
    country: "US",
    exit_ip: "198.51.100.10",
    enabled: true,
    status: "active",
    is_default: true,
    is_profile_route: false,
    added_at: 1_700_000_000,
    bound_providers: [],
    entries: [{ host: "198.51.100.10", port: 1080, proto: "socks5", has_password: false }],
  },
  {
    id: "route-us-2",
    label: "US Proxy 2",
    country: "US",
    exit_ip: "198.51.100.20",
    enabled: true,
    status: "active",
    is_default: false,
    is_profile_route: false,
    added_at: 1_700_000_000,
    bound_providers: [],
    entries: [{ host: "198.51.100.20", port: 1080, proto: "socks5", has_password: false }],
  },
];

const PROFILES: CleanRoomProfile[] = [
  {
    id: "cr-main",
    label: "Основная · Работа",
    provider: "anthropic",
    browser_engine: "chrome",
    bound_route_id: "route-us-1",
    status: "ready",
    created_at: 1_700_000_000,
    last_opened_at: 1_700_000_100,
    last_exit_ip: "198.51.100.10",
    last_exit_country: "US",
    warmup_started_at: null,
    launchpad_step: 1,
    completed_checklist: [],
  },
];

describe("CleanRoomV4 collision & §11.4 mental model", () => {
  it("detects pre-emptive route and exit_ip conflict before creation", () => {
    const byRoute = findRouteConflictForCreation("route-us-1", PROFILES, ROUTES, "__direct__");
    expect(byRoute?.reason).toBe("same_route");
    expect(byRoute?.conflictProfile.id).toBe("cr-main");

    const sameIpRoute: RouteView = { ...ROUTES[1], id: "route-dup-ip", exit_ip: "198.51.100.10" };
    const byIp = findRouteConflictForCreation("route-dup-ip", PROFILES, [...ROUTES, sameIpRoute], "__direct__");
    expect(byIp?.reason).toBe("same_exit_ip");

    const free = findRouteConflictForCreation("route-us-2", PROFILES, ROUTES, "__direct__");
    expect(free).toBeNull();
    expect(pickNextFreeRouteId("route-us-1", PROFILES, ROUTES, "__direct__")).toBe("route-us-2");
  });

  it("resolves enriched collision finding metadata with unused duplicate detection", () => {
    const unused = resolveFindingCollision(
      {
        id: "ip_used_by_other_profile",
        category: "network",
        severity: "critical",
        title: "IP занят",
        detail: "IP уже использовался",
        path_hint: null,
        fix_action: { kind: "switch_route_or_vpn" },
        conflict_profile_id: "cr-unused",
        conflict_profile_label: "Запасная 2",
        last_opened_at: null,
      },
      PROFILES,
    );
    expect(unused).toEqual({
      findingId: "ip_used_by_other_profile",
      conflictProfileId: "cr-unused",
      conflictProfileLabel: "Запасная 2",
      lastOpenedAt: null,
      isUnusedDuplicate: true,
    });

    const used = resolveFindingCollision(
      {
        id: "ip_used_by_other_profile",
        category: "network",
        severity: "critical",
        title: "IP занят",
        detail: "IP уже использовался",
        path_hint: null,
        fix_action: { kind: "switch_route_or_vpn" },
        conflict_profile_id: "cr-main",
        conflict_profile_label: "Основная · Работа",
        last_opened_at: 1_700_000_100,
      },
      PROFILES,
    );
    expect(used?.isUnusedDuplicate).toBe(false);
  });

  it("renders §11.4 purpose selector without Claude-vs-Gemini trap and shows pre-emptive warning", () => {
    const html = renderToStaticMarkup(
      createElement(CleanRoomV4CreateForm, {
        profiles: PROFILES,
        routes: ROUTES,
        browsers: [{ engine: "chrome", display_name: "Google Chrome", available: true, executable_path: "/Applications/Google Chrome.app" }],
        availableBrowsers: [{ engine: "chrome", display_name: "Google Chrome", available: true, executable_path: "/Applications/Google Chrome.app" }],
        hideIpMode: false,
        purpose: "separate",
        label: "",
        provider: "anthropic",
        engine: "chrome",
        routeChoice: "route-us-1",
        busy: false,
        onPurposeChange: vi.fn(),
        onLabelChange: vi.fn(),
        onProviderChange: vi.fn(),
        onEngineChange: vi.fn(),
        onRouteChoiceChange: vi.fn(),
        onSelectConflictProfile: vi.fn(),
        onSubmit: vi.fn(),
      }),
    );

    expect(html).toContain("Основная (все AI)");
    expect(html).toContain("Отдельный аккаунт (другой IP)");
    expect(html).toContain("Стартовый сервис (вторично)");
    expect(html).toContain("Этот маршрут уже держит комната «Основная · Работа»");
    expect(html).toContain("Открыть комнату «Основная · Работа»");
    expect(html).toContain("Выбрать другой маршрут");
    expect(html).not.toContain('aria-label="Сценарий"');
  });

  it("renders enriched audit collision card with unused duplicate deletion CTA", () => {
    const auditWithCollision: CleanRoomAuditReport = {
      exit_ip: "198.51.100.10",
      exit_country: "US",
      exit_timezone: "America/New_York",
      ip_is_tainted: false,
      os_tz_matches_exit: true,
      requires_os_sync: false,
      critical_count: 1,
      warning_count: 0,
      ready_to_launch: false,
      checked_at: 1_700_000_200,
      findings: [
        {
          id: "ip_used_by_other_profile",
          category: "network",
          severity: "critical",
          title: "IP используется другим аккаунтом",
          detail: "Совпадает адрес выхода",
          path_hint: null,
          fix_action: { kind: "switch_route_or_vpn" },
          conflict_profile_id: "cr-unused",
          conflict_profile_label: "Черновик US",
          last_opened_at: null,
        },
      ],
    };

    const html = renderToStaticMarkup(
      createElement(CleanRoomV4Screen, {
        initialAudit: auditWithCollision,
        initialBrowsers: [{ engine: "chrome", display_name: "Google Chrome", available: true, executable_path: "/Applications/Google Chrome.app" }],
        routesSnapshot: {
          routes: ROUTES,
          default_route_id: "route-us-1",
          provider_routes: {},
          effective: {},
          dangling: [],
          profile_route_error: null,
        },
        state: {
          clean_room: {
            profiles: PROFILES,
            active_profile_id: "cr-main",
            tainted_ips: {},
          },
        } as never,
      }),
    );

    expect(html).toContain("Адрес уже используется комнатой «Черновик US»");
    expect(html).toContain("Открыть комнату «Черновик US»");
    expect(html).toContain("Привязать другой маршрут");
    expect(html).toContain("Удалить неиспользованный дубликат");
  });
});

describe("ConnectV4Screen tariffs §11.6 & data-explain", () => {
  it("renders actual §11.6 tariffs and data-explain markers", () => {
    const html = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: null,
        initialTab: "shop",
        routesSnapshot: {
          routes: ROUTES,
          default_route_id: "route-us-1",
          provider_routes: {},
          effective: {},
          dangling: [
            { kind: "provider", provider: "openai", route_id: "gone" },
          ],
          profile_route_error: null,
        },
        currentIp: "198.51.100.10",
        currentCountry: "US",
        onRefreshState: vi.fn().mockResolvedValue(undefined),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );

    expect(html).toContain("769 ₽");
    expect(html).toContain("1 949 ₽");
    expect(html).toContain("590 ₽/мес");
    expect(html).toContain("890 ₽/мес");
    expect(html).toContain("1 490 ₽/мес");
    expect(html).toContain("Оптимум 15 ГБ");
    expect(html).toContain("Zastava Pro · 199 ₽/мес");
    expect(html).toContain("Домашние IP, нет в спам-базах · 12 стран");
    expect(html).toContain("Полный пульт в Telegram");
    expect(html).not.toContain("390 ₽");
    expect(html).not.toContain("1/1");
    expect(html).toContain("Подарить другу 5 дней");
    expect(html).toContain("5 дней и 2 ГБ чистого прокси без карты");
    expect(html).toContain("Настройка под ключ · 4 990 ₽");
    expect(html).toContain("4 990 ₽");
    expect(html).toContain("6 990 ₽");
    expect(html).not.toContain("790 ₽");
    expect(html).not.toContain("1 190 ₽");
    expect(html).not.toContain("1 390 ₽");
    expect(html).not.toContain("Настройка под ключ · 1 490 ₽");
    expect(html).toContain("Для команды (3–5 чел.)");
    expect(html).toContain("Свой сервер (VPS)");
    expect(html).toContain("Бесплатно");
    expect(html).not.toContain("Concierge Team");
    expect(html).not.toContain('data-explain="proxy"');
    expect(html).toContain('data-explain="drop"');

    const serversHtml = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: null,
        initialTab: "servers",
        routesSnapshot: {
          routes: ROUTES,
          default_route_id: "route-us-1",
          provider_routes: {},
          effective: {},
          dangling: [
            { kind: "provider", provider: "openai", route_id: "gone" },
          ],
          profile_route_error: null,
        },
        currentIp: "198.51.100.10",
        currentCountry: "US",
        onRefreshState: vi.fn().mockResolvedValue(undefined),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );
    expect(serversHtml).toContain('data-explain="key"');
    expect(serversHtml).toContain('data-explain="route"');
    expect(serversHtml).toContain('data-explain="drop"');
    expect(serversHtml).not.toContain('<div data-tour="connect-key" data-explain="key">');
  });

  it("does not render misleading 'Сейчас:' card when routes exist and providers use direct VPN", () => {
    const html = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: null,
        routesSnapshot: {
          routes: ROUTES,
          default_route_id: null,
          provider_routes: {
            anthropic: "__direct__",
            openai: "__direct__",
          },
          effective: {},
          dangling: [],
          profile_route_error: null,
        },
        currentIp: "198.51.100.10",
        currentCountry: "US",
        onRefreshState: vi.fn().mockResolvedValue(undefined),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );

    expect(html).not.toContain("Сейчас:");
    expect(html).not.toContain("Маршруты настроены ниже");
    expect(html).toContain("Разные серверы для разных ИИ");
    expect(html).toContain("Через ваш VPN");
  });

  it("buildRadarLayers: personal_browsers_present -> ok; real browser critical/warn -> critical/warn; ip_seen_in_history tip clarifies severity", () => {
    const baseReport: CleanRoomAuditReport = {
      checked_at: 1_700_000_000,
      exit_ip: "198.51.100.10",
      ip_is_tainted: false,
      exit_country: "US",
      exit_timezone: "America/New_York",
      os_tz_matches_exit: true,
      requires_os_sync: false,
      critical_count: 0,
      warning_count: 1,
      ready_to_launch: true,
      findings: [
        {
          id: "personal_browsers_present",
          category: "browser",
          title: "Обнаружены обычные браузеры",
          detail: "Найдены профили Chrome.",
          severity: "warning",
          path_hint: null,
          fix_action: { kind: "acknowledge_sandbox_isolation" },
        },
        {
          id: "ip_seen_in_history",
          category: "ip_collision",
          title: "Этот IP уже встречался в истории подключений",
          detail: "Для нового аккаунта лучше сменить IP/ключ; если этот аккаунт уже использовался на данном IP — допустимо.",
          severity: "warning",
          path_hint: null,
          fix_action: { kind: "switch_route_or_vpn" },
        },
      ],
    };

    const infoOnlyLayers = buildRadarLayers(baseReport, false);
    const browserLayer = infoOnlyLayers.find((l) => l.id === "browsers");
    const networkLayer = infoOnlyLayers.find((l) => l.id === "network");
    expect(browserLayer?.status).toBe("ok");
    expect(browserLayer?.tip).toContain("изолировано");
    expect(networkLayer?.status).toBe("warn");
    expect(networkLayer?.tip).toContain("Для нового аккаунта лучше сменить IP/ключ");

    const criticalBrowserReport: CleanRoomAuditReport = {
      ...baseReport,
      critical_count: 1,
      ready_to_launch: false,
      findings: [
        ...baseReport.findings,
        {
          id: "browser_profile_leak",
          category: "browser",
          title: "Критичная утечка профиля",
          detail: "Детали",
          severity: "critical",
          path_hint: null,
          fix_action: null,
        },
      ],
    };
    const criticalLayers = buildRadarLayers(criticalBrowserReport, false);
    expect(criticalLayers.find((l) => l.id === "browsers")?.status).toBe("critical");
  });

  it("CleanRoomV4ProfileItem: hides duplicate route line and renders launch CTA only for active profile", () => {
    const commonProps = {
      profile: PROFILES[0],
      showCreate: false,
      routeSelectOptions: [{ value: "route-us-1", label: "US Proxy 1 (198.51.100.10)" }],
      directValue: "__direct__",
      hideIpMode: false,
      readyToLaunch: true,
      manualKillswitch: false,
      busyId: null,
      onChangeRoute: vi.fn(),
      onLaunch: vi.fn(),
      onSelectProfile: vi.fn(),
      onRequestTaint: vi.fn(),
      onRequestDelete: vi.fn(),
    };

    const activeHtml = renderToStaticMarkup(createElement(CleanRoomV4ProfileItem, { ...commonProps, isActive: true }));
    expect(activeHtml).toContain("Открыть песочницу");
    expect(activeHtml).toContain("cr-profile-card--active");
    expect(activeHtml).not.toContain("cr-profile-card--tainted");
    expect(activeHtml).not.toContain("Выбрать");
    expect(activeHtml).not.toContain("Маршрут:</span>");

    const taintedActiveHtml = renderToStaticMarkup(
      createElement(CleanRoomV4ProfileItem, {
        ...commonProps,
        profile: { ...PROFILES[0], status: "tainted" },
        isActive: true,
      }),
    );
    expect(taintedActiveHtml).toContain("cr-profile-card--active");
    expect(taintedActiveHtml).toContain("cr-profile-card--tainted");

    const inactiveHtml = renderToStaticMarkup(createElement(CleanRoomV4ProfileItem, { ...commonProps, isActive: false }));
    expect(inactiveHtml).not.toContain("Открыть песочницу");
    expect(inactiveHtml).not.toContain("cr-profile-card--active");
    expect(inactiveHtml).toContain("Выбрать");
    expect(inactiveHtml).not.toContain("Маршрут:</span>");
  });

  it("R4: selectCleanProfile updates active_profile_id in mock state and rejects unknown profiles", async () => {
    const first = await createCleanProfile({
      label: "Комната 1",
      provider: "anthropic",
      browser_engine: "chrome",
      bound_route_id: null,
    });
    const second = await createCleanProfile({
      label: "Комната 2",
      provider: "openai",
      browser_engine: "chrome",
      bound_route_id: null,
    });
    expect((await listCleanProfiles()).active_profile_id).toBe(second.id);

    await selectCleanProfile(first.id);
    expect((await listCleanProfiles()).active_profile_id).toBe(first.id);

    await expect(selectCleanProfile("missing-profile-id")).rejects.toThrow(/не найден/i);
  });

  it("рендерит переключатель 3 режимов, по умолчанию «Постоянная работа» при наличии комнат и «Новый аккаунт (4 шага)» без комнат", async () => {
    const emptyHtml = renderToStaticMarkup(
      createElement(CleanRoomV4Screen, {
        initialAudit: null,
        initialBrowsers: [],
        routesSnapshot: { routes: [], default_route_id: null, provider_routes: {}, effective: {}, dangling: [], profile_route_error: null },
        state: { clean_room: { profiles: [], active_profile_id: null, tainted_ips: {} } } as never,
      }),
    );

    expect(emptyHtml).toContain("cr-header");
    expect(emptyHtml).toContain("cr-header__lead");
    expect(emptyHtml).toContain("cr-header__tabs");
    expect(emptyHtml).toContain("cr-mode-seg");
    expect(emptyHtml).toContain("Постоянная работа");
    expect(emptyHtml).toContain("Новый аккаунт (4 шага)");
    expect(emptyHtml).toContain("Оплата и прогрев");
    expect(emptyHtml).toContain('data-tour="clean-room-audit"');

    const workHtml = renderToStaticMarkup(
      createElement(CleanRoomV4Screen, {
        initialAudit: {
          checked_at: 1_700_000_000,
          exit_ip: "198.51.100.10",
          exit_country: "US",
          exit_timezone: "America/New_York",
          ip_is_tainted: false,
          os_tz_matches_exit: true,
          requires_os_sync: false,
          findings: [],
          critical_count: 0,
          warning_count: 0,
          ready_to_launch: true,
        },
        initialBrowsers: [],
        routesSnapshot: { routes: ROUTES, default_route_id: "route-us-1", provider_routes: {}, effective: {}, dangling: [], profile_route_error: null },
        state: { clean_room: { profiles: PROFILES, active_profile_id: "cr-main", tainted_ips: {} } } as never,
      }),
    );
    expect(workHtml).toContain("Комнаты на каждый день");
    expect(workHtml).toContain("Готова к работе");
    expect(workHtml).toContain("Открывать вкладку проверки перед стартом");
    expect(workHtml).toContain("Открыть браузер");
    expect(workHtml).toContain('data-tour="clean-room-audit"');
    expect(workHtml).toContain('data-tour="clean-room-sandbox"');
    expect(workHtml).not.toContain('data-tour="clean-room-steps"');

    const workViewHtml = renderToStaticMarkup(
      createElement(CleanRoomWorkView, {
        profiles: PROFILES,
        activeProfile: PROFILES[0],
        routes: ROUTES,
        auditReport: {
          checked_at: 1_700_000_000,
          exit_ip: "198.51.100.10",
          exit_country: "US",
          exit_timezone: "America/New_York",
          ip_is_tainted: false,
          os_tz_matches_exit: true,
          requires_os_sync: false,
          findings: [],
          critical_count: 0,
          warning_count: 0,
          ready_to_launch: true,
        },
        externalAuditMode: true,
        hideIpMode: false,
        manualKillswitch: false,
        onSelectProfile: vi.fn(),
        onAuditUpdated: vi.fn(),
        onProfilesChanged: vi.fn(),
        onGoLaunchpad: vi.fn(),
      }),
    );
    expect(workViewHtml).toContain("Claude");
    expect(workViewHtml).toContain("ChatGPT");
    expect(workViewHtml).toContain("Gemini");
    expect(workViewHtml).toContain("AI Studio");

    const created = await createCleanProfile({ label: "Daily", provider: "anthropic", browser_engine: "chrome" });
    const preflightLaunch = await launchCleanBrowser(created.id, "https://claude.ai", true);
    expect(preflightLaunch.target_url).toContain("/zastava-preflight");
    expect(preflightLaunch.target_url).toContain("target=https%3A%2F%2Fclaude.ai");

    const cleanRoomCss = readFileSync(new URL("./cleanRoom.css", import.meta.url), "utf8");
    const zaComponentsCss = readFileSync(new URL("../../styles/za-components.css", import.meta.url), "utf8");
    expect(cleanRoomCss).toContain(".cr-header");
    expect(cleanRoomCss).toContain("flex-wrap: wrap");
    expect(cleanRoomCss).toContain(".za-win--compact .cr-header__tabs");
    expect(zaComponentsCss).toContain("padding: 5px var(--space-3)");
    expect(zaComponentsCss).toContain(".za-win--compact .za-seg button");
  });

  it("показывает баннер «Маршрут профиля недоступен» и предупреждение о Cloudflare при route_reachable=false", () => {
    const brokenAudit: CleanRoomAuditReport = {
      checked_at: 1_700_000_000,
      exit_ip: "198.51.100.10",
      exit_country: "US",
      exit_timezone: "America/New_York",
      ip_is_tainted: false,
      os_tz_matches_exit: true,
      requires_os_sync: false,
      findings: [],
      critical_count: 1,
      warning_count: 0,
      ready_to_launch: false,
      route_reachable: false,
      route_error: "Маршрут профиля недоступен: ключ «US Proxy 1» выключен",
    };

    const html = renderToStaticMarkup(
      createElement(PreFlightAuditCard, {
        activeProfileId: "cr-main",
        routes: ROUTES,
        audit: brokenAudit,
        onNavigateToConnect: vi.fn(),
      }),
    );
    expect(html).toContain("Маршрут профиля недоступен");
    expect(html).toContain("Cloudflare и ИИ не загрузятся");
  });

  it("рендерит opt-in переключатель CDP-часового пояса в CleanRoomV4SandboxCard", () => {
    const html = renderToStaticMarkup(
      createElement(CleanRoomV4SandboxCard, {
        profiles: PROFILES,
        activeProfileId: "cr-main",
        routes: ROUTES,
        readyToLaunch: true,
        initialBrowsers: [
          {
            engine: "chrome",
            display_name: "Google Chrome",
            executable_path: "/Applications/Google Chrome.app",
            available: true,
          },
        ],
        onSelectProfile: vi.fn(),
      }),
    );
    expect(html).toContain("Подмена часового пояса в браузере (CDP)");
    expect(html).toContain("Только если системный пояс не помог (на Windows по умолчанию выкл., чтобы не триггерить Cloudflare)");
  });

  it("CleanRoomWorkView (#3): показывает 1-клик «Включить маршрут» для выключенного маршрута и не смешивает красный статус с зелёным «Совпадает»", () => {
    const disabledRoute: RouteView = {
      ...ROUTES[0],
      enabled: false,
      status: "disabled",
    };
    const blockedAudit: CleanRoomAuditReport = {
      checked_at: 1_700_000_000,
      exit_ip: "198.51.100.10",
      exit_country: "US",
      exit_timezone: "America/New_York",
      ip_is_tainted: false,
      os_tz_matches_exit: true,
      requires_os_sync: false,
      findings: [],
      critical_count: 1,
      warning_count: 0,
      ready_to_launch: false,
      route_reachable: false,
      route_error: "Маршрут выключен",
    };

    const disabledHtml = renderToStaticMarkup(
      createElement(CleanRoomV4Screen, {
        state: {
          pinned_ip: "198.51.100.10",
          strict_pinning_enabled: true,
          ip_history: {},
          session_allowed_providers: [],
          blocked_providers: [],
          dismissed_hints: [],
          clean_room: { profiles: PROFILES, active_profile_id: "cr-main", tainted_ips: {} },
        },
        routesSnapshot: {
          routes: [disabledRoute],
          default_route_id: "r-us",
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        initialTab: "work",
        initialAudit: blockedAudit,
      }),
    );

    expect(disabledHtml).toContain("Привязанный маршрут «US Proxy 1» сейчас выключен");
    expect(disabledHtml).toContain("Включить маршрут");
    expect(disabledHtml).not.toContain("устраните критические замечания в проверке среды выше");
    expect(disabledHtml).not.toContain("Совпадает");
    expect(disabledHtml).not.toContain("Авто в песочнице");

    const criticalFindingAudit: CleanRoomAuditReport = {
      ...blockedAudit,
      route_reachable: true,
      route_error: null,
      findings: [
        {
          id: "claude_cookies",
          category: "desktop_traces",
          title: "Найдены следы старой сессии Claude",
          detail: "Очистите локальный кэш перед запуском нового аккаунта.",
          severity: "critical",
          path_hint: null,
          fix_action: { kind: "clean_app_cache", provider: "anthropic" },
        },
      ],
    };

    const findingHtml = renderToStaticMarkup(
      createElement(CleanRoomV4Screen, {
        state: {
          pinned_ip: "198.51.100.10",
          strict_pinning_enabled: true,
          ip_history: {},
          session_allowed_providers: [],
          blocked_providers: [],
          dismissed_hints: [],
          clean_room: { profiles: PROFILES, active_profile_id: "cr-main", tainted_ips: {} },
        },
        routesSnapshot: {
          routes: ROUTES,
          default_route_id: "r-us",
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        initialTab: "work",
        initialAudit: criticalFindingAudit,
      }),
    );

    expect(findingHtml).toContain("Найдены следы старой сессии Claude");
    expect(findingHtml).toContain("Очистите локальный кэш перед запуском нового аккаунта.");
    expect(findingHtml).not.toContain("устраните критические замечания в проверке среды выше");
    expect(findingHtml).not.toContain("Совпадает");
  });
});
