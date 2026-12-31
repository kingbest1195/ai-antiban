import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { CleanRoomAuditReport, CleanRoomProfile, RouteView } from "../../types";
import { AntiKycWarningCard } from "../subscription/AntiKycWarningCard";
import { CleanRoomV4SandboxCard } from "./CleanRoomV4SandboxCard";
import { CleanRoomV4Screen } from "./CleanRoomV4Screen";
import { PreFlightAuditCard } from "./PreFlightAuditCard";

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
];

const PROFILES: CleanRoomProfile[] = [
  {
    id: "cr-main",
    label: "Основная · Работа",
    provider: "anthropic",
    browser_engine: "chrome",
    bound_route_id: "route-us-1",
    status: "active",
    created_at: 1_700_000_000,
    last_opened_at: 1_700_000_100,
    last_exit_ip: "198.51.100.10",
    last_exit_country: "US",
    warmup_started_at: null,
    launchpad_step: 1,
    completed_checklist: [],
  },
];

describe("Clean Room v5.1.4 regressions (P0-5)", () => {
  it("показывает CDP-часовой пояс в CleanRoomV4SandboxCard только на Windows", () => {
    const browsers = [
      {
        engine: "chrome",
        display_name: "Google Chrome",
        executable_path: "/Applications/Google Chrome.app",
        available: true,
      },
    ];
    const origNav = globalThis.navigator;
    Object.defineProperty(globalThis, "navigator", {
      value: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X)" },
      configurable: true,
    });
    const macHtml = renderToStaticMarkup(
      createElement(CleanRoomV4SandboxCard, {
        profiles: PROFILES,
        activeProfileId: "cr-main",
        routes: ROUTES,
        readyToLaunch: true,
        initialBrowsers: browsers,
        onSelectProfile: vi.fn(),
      }),
    );
    expect(macHtml).not.toContain("Подмена часового пояса в браузере (CDP)");

    Object.defineProperty(globalThis, "navigator", {
      value: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
      configurable: true,
    });
    const winHtml = renderToStaticMarkup(
      createElement(CleanRoomV4SandboxCard, {
        profiles: PROFILES,
        activeProfileId: "cr-main",
        routes: ROUTES,
        readyToLaunch: true,
        initialBrowsers: browsers,
        onSelectProfile: vi.fn(),
      }),
    );
    expect(winHtml).toContain("Подмена часового пояса в браузере (CDP)");
    expect(winHtml).toContain("Только если системный пояс не помог");
    Object.defineProperty(globalThis, "navigator", { value: origNav, configurable: true });
  });

  it("на вкладке «Новый аккаунт» показывает 1-клик «Включить маршрут» при route_disabled, а в CleanRoomWorkView нет дубля", () => {
    const disabledRoute: RouteView = { ...ROUTES[0], enabled: false, status: "disabled" };
    const disabledAudit: CleanRoomAuditReport = {
      checked_at: 1_700_000_000,
      exit_ip: null,
      exit_country: null,
      exit_timezone: null,
      ip_is_tainted: false,
      os_tz_matches_exit: true,
      requires_os_sync: false,
      findings: [],
      critical_count: 0,
      warning_count: 0,
      ready_to_launch: false,
      route_reachable: false,
      route_disabled: true,
      route_missing: false,
      route_error: "Маршрут профиля отключён — включите его",
    };

    const launchpadHtml = renderToStaticMarkup(
      createElement(PreFlightAuditCard, {
        activeProfileId: "cr-main",
        activeProfileRouteId: "route-us-1",
        routes: [disabledRoute],
        audit: disabledAudit,
        onNavigateToConnect: vi.fn(),
      }),
    );
    expect(launchpadHtml).toContain("Включить маршрут");
    expect(launchpadHtml).toContain("Маршрут выключен");
    expect(launchpadHtml).not.toContain("Заблокировано · замечаний: 0");
    expect(launchpadHtml).toContain("Не определена");
    expect(launchpadHtml).toContain("Не проверено");
    expect(launchpadHtml).not.toContain(">Совпадает<");

    const workHtml = renderToStaticMarkup(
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
          default_route_id: "route-us-1",
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        initialTab: "work",
        initialAudit: disabledAudit,
      }),
    );
    expect((workHtml.match(/>Включить маршрут</g) ?? []).length).toBe(1);
    expect(workHtml).not.toContain("Можно\nоткрывать");
    expect(workHtml).toContain("Нужна\nпроверка");
  });

  it("при удалённом маршруте (route_missing) показывает «Нужно выбрать маршрут» и не противоречит зелёным hero", () => {
    const missingAudit: CleanRoomAuditReport = {
      checked_at: 1_700_000_000,
      exit_ip: null,
      exit_country: null,
      exit_timezone: null,
      ip_is_tainted: false,
      os_tz_matches_exit: true,
      requires_os_sync: false,
      findings: [],
      critical_count: 0,
      warning_count: 0,
      ready_to_launch: false,
      route_reachable: false,
      route_disabled: false,
      route_missing: true,
      route_error: "Привязанный маршрут был удалён — выберите новый маршрут",
    };

    const launchpadHtml = renderToStaticMarkup(
      createElement(CleanRoomV4Screen, {
        state: {
          pinned_ip: null,
          strict_pinning_enabled: true,
          ip_history: {},
          session_allowed_providers: [],
          blocked_providers: [],
          dismissed_hints: [],
          clean_room: { profiles: PROFILES, active_profile_id: "cr-main", tainted_ips: {} },
        },
        routesSnapshot: {
          routes: ROUTES,
          default_route_id: "route-us-1",
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        initialTab: "launchpad",
        initialAudit: missingAudit,
        onNavigateToConnect: vi.fn(),
      }),
    );
    expect(launchpadHtml).toContain("Нужно выбрать маршрут");
    expect(launchpadHtml).toContain("Выбрать маршрут");
    expect(launchpadHtml).not.toContain("Заблокировано · замечаний: 0");
    expect(launchpadHtml).not.toContain("Можно\nоткрывать");

    const workMissingHtml = renderToStaticMarkup(
      createElement(CleanRoomV4Screen, {
        state: {
          pinned_ip: null,
          strict_pinning_enabled: true,
          ip_history: {},
          session_allowed_providers: [],
          blocked_providers: [],
          dismissed_hints: [],
          clean_room: {
            profiles: [{ ...PROFILES[0], bound_route_id: "r-deleted" }],
            active_profile_id: "cr-main",
            tainted_ips: {},
          },
        },
        routesSnapshot: {
          routes: ROUTES,
          default_route_id: "route-us-1",
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        initialTab: "work",
        initialAudit: missingAudit,
      }),
    );
    expect(workMissingHtml).toContain("Нужно выбрать маршрут");
    expect(workMissingHtml).not.toContain("Готова к работе");
    expect(workMissingHtml).not.toContain("Можно\nоткрывать");
  });

  it("AntiKycWarningCard не дублирует заголовок «Если Claude запросил верификацию личности»", () => {
    const html = renderToStaticMarkup(createElement(AntiKycWarningCard, {}));
    const matches = html.match(/Если Claude запросил верификацию личности/g) ?? [];
    expect(matches.length).toBe(1);
    expect(html).not.toMatch(/zs-banner__title[^>]*>[^<]+/);
  });
});
