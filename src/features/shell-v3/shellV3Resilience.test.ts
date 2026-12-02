// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import type { ReactElement } from "react";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

const reactHookMode = vi.hoisted(() => ({ direct: false }));
vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: ((init: unknown) =>
      reactHookMode.direct
        ? [typeof init === "function" ? (init as () => unknown)() : init, vi.fn()]
        : actual.useState(init)) as typeof actual.useState,
    useEffect: ((fn: () => void, deps?: unknown[]) =>
      reactHookMode.direct ? undefined : actual.useEffect(fn, deps)) as typeof actual.useEffect,
  };
});
import type { AppStateData, RoutesSnapshot } from "../../types";
import { Button } from "../../ui";
import type { OverviewScreenProps } from "../overview/OverviewScreen";
import { AlertStrip } from "./AlertStrip";
import { HomeHub } from "./HomeHub";
import { NotificationStack } from "./NotificationStack";
import { StopNetwork } from "./StopNetwork";
import type { OverviewView } from "./types";

const shellV3Raw = readFileSync(new URL("./shellV3.css", import.meta.url), "utf8");
const shellV3ExtrasRaw = readFileSync(new URL("./shellV3Extras.css", import.meta.url), "utf8");
const stopNetworkCssRaw = readFileSync(new URL("./stopNetwork.css", import.meta.url), "utf8");
const tauriConfRaw = readFileSync(new URL("../../../src-tauri/tauri.conf.json", import.meta.url), "utf8");

function makeOverview(overrides: Partial<OverviewScreenProps> = {}): OverviewScreenProps {
  return {
    reports: {},
    activeReport: null,
    state: null,
    refreshing: false,
    auditError: null,
    startupPending: false,
    partial: null,
    currentIp: "2a13:7c00:5:26:f816:3eff:fe13:39b1",
    trustScore: 98,
    gatewayStats: null,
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

function makeView(overrides: Partial<OverviewView> = {}): OverviewView {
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

const baseCowork = {
  status: null,
  needsRepair: false,
  repairing: false,
  error: null,
  repair: vi.fn(async () => null),
  refresh: vi.fn(async () => null),
};

describe("Shell v3 v3.3.1 layout, admin auth & gift key resilience", () => {
  it("обрезает длинный 39-символьный IPv6 через ellipsis с title={ip} и сохраняет strict_pinning + меню", () => {
    const ipv6 = "2a13:7c00:5:26:f816:3eff:fe13:39b1";
    const pinnedState: AppStateData = {
      pinned_ip: ipv6,
      strict_pinning_enabled: true,
      ip_history: {},
      session_allowed_providers: [],
      blocked_providers: [],
    };
    const html = renderToStaticMarkup(
      createElement(HomeHub, {
        overview: makeOverview({
          currentIp: ipv6,
          activeReport: {
            provider: "anthropic",
            overall_status: "green",
            trust_score: 98,
            telemetry: { ip: ipv6, country_code: "NL", resolved_at: 1 },
            geo_result: { status: "ok", code: "OK", message: "ok" },
            pinning_result: { status: "ok", code: "OK", message: "ok" },
            travel_result: { status: "ok", code: "OK", message: "ok" },
            dnsbl_result: { status: "ok", code: "OK", message: "ok" },
            dnsbl_clean_count: "4/4",
            asn_result: { status: "ok", code: "OK", message: "ok" },
            ipv6_result: { status: "ok", code: "OK", message: "ok" },
            timezone_result: { status: "ok", code: "OK", message: "ok" },
            checks: [],
          },
        }),
        view: makeView(),
        togglingSysproxy: false,
        coworkGuard: baseCowork,
        personaRisk: null,
        gatewayStats: null,
        state: pinnedState,
        routeUnavailableBanner: null,
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
        version: "3.3.1",
      }),
    );

    expect(html).toContain("zs-v3-meta__ip");
    expect(html).toContain(`title="${ipv6}"`);
    expect(html).toContain("2a13:7c00:…:39b1");
    expect(html).toContain("zs-v3-meta__strict");
    expect(html).toContain("zs-v3-meta__menu");
    expect(shellV3ExtrasRaw).toContain(".zs-v3-meta__ip");
    expect(shellV3ExtrasRaw).toContain("text-overflow: ellipsis");
    expect(shellV3ExtrasRaw).toContain("flex: none");
    expect(shellV3ExtrasRaw).toContain(".zs-v3-hero__copy");
  });

  it("показывает inline-баннер «Разрешить с паролем» на HomeHub при adminAuthMessage и сохраняет компактный community-bar", () => {
    const enableSysproxyPrivileged = vi.fn(async () => true);
    const html = renderToStaticMarkup(
      createElement(HomeHub, {
        overview: makeOverview({
          protection: {
            enableSysproxy: vi.fn(async () => true),
            enableSysproxyPrivileged,
            disableSysproxy: vi.fn(async () => true),
            enableCli: vi.fn(async () => null),
            disableCli: vi.fn(async () => true),
            adminAuthMessage: "Требуется пароль администратора macOS",
            retryingAdminAuth: false,
            dismissAdminAuth: vi.fn(),
          },
        }),
        view: makeView(),
        togglingSysproxy: false,
        coworkGuard: baseCowork,
        personaRisk: null,
        gatewayStats: null,
        state: null,
        routeUnavailableBanner: null,
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
        version: "3.3.1",
      }),
    );

    expect(html).toContain("Разрешить с паролем");
    expect(html).toContain("Требуется пароль администратора macOS");
    expect(html).toContain("zs-v3-home--with-alert");
    expect(html).toContain("zs-v3-community-bar--compact");
    expect(html).toContain("❤️ Поддержать");
    expect(html).toContain("★ GitHub");
  });

  it("NotificationStack рендерит кастомную кнопку action («Разрешить с паролем») и вызывает её + onDismiss", () => {
    const onAction = vi.fn();
    const onDismiss = vi.fn();
    const toasts = [
      {
        id: "t-auth",
        tone: "danger" as const,
        title: "Нужны права",
        description: "Нажмите «Разрешить с паролем»",
        action: { label: "Разрешить с паролем", onClick: onAction },
      },
    ];
    const html = renderToStaticMarkup(createElement(NotificationStack, { toasts, onDismiss }));
    expect(html).toContain("Разрешить с паролем");
    expect(html).toContain("Скопировать лог");

    reactHookMode.direct = true;
    let tree!: ReactElement;
    try {
      tree = NotificationStack({ toasts, onDismiss }) as ReactElement;
    } finally {
      reactHookMode.direct = false;
    }

    const findActionBtn = (node: unknown): ReactElement<{ onClick?: () => void; children?: unknown }> | null => {
      if (!node || typeof node !== "object") return null;
      if (Array.isArray(node)) {
        for (const item of node) {
          const hit = findActionBtn(item);
          if (hit) return hit;
        }
        return null;
      }
      const el = node as ReactElement<Record<string, unknown>>;
      if (el.type === Button && el.props?.children === "Разрешить с паролем") {
        return el as ReactElement<{ onClick?: () => void; children?: unknown }>;
      }
      if (el.props?.action) {
        const hit = findActionBtn(el.props.action);
        if (hit) return hit;
      }
      if (el.props?.children) {
        return findActionBtn(el.props.children);
      }
      return null;
    };

    const btn = findActionBtn(tree);
    expect(btn).not.toBeNull();
    btn!.props.onClick?.();
    expect(onAction).toHaveBeenCalledTimes(1);
    expect(onDismiss).toHaveBeenCalledWith("t-auth");
  });

  it("AlertStrip не показывает баннер истечения для свежего zst_gift_* (72ч) и показывает «Оформить постоянный» при <12ч", () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const giftSnap = (expiresInSec: number): RoutesSnapshot => ({
      routes: [
        {
          id: "zst_gift_demo72",
          label: "Гостевой ключ",
          country: "NL",
          exit_ip: "185.10.10.5",
          enabled: true,
          added_at: nowSec,
          expires_at: nowSec + expiresInSec,
          entries: [{ proto: "https", host: "proxy.example.com", port: 443, has_password: false }],
          status: "active",
          is_default: true,
          bound_providers: [],
          is_profile_route: false,
        },
      ],
      provider_routes: {},
      effective: {},
      dangling: [],
    });

    const freshHtml = renderToStaticMarkup(
      createElement(AlertStrip, {
        view: makeView(),
        overview: makeOverview({ routesSnapshot: giftSnap(72 * 3600) }),
        coworkGuard: baseCowork,
        ipChangeCooldownUntil: null,
        routeUnavailableBanner: null,
        routesSnapshot: giftSnap(72 * 3600),
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
      }),
    );
    expect(freshHtml).toBe("");

    const criticalHtml = renderToStaticMarkup(
      createElement(AlertStrip, {
        view: makeView(),
        overview: makeOverview({ routesSnapshot: giftSnap(11 * 3600) }),
        coworkGuard: baseCowork,
        ipChangeCooldownUntil: null,
        routeUnavailableBanner: null,
        routesSnapshot: giftSnap(11 * 3600),
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
      }),
    );
    expect(criticalHtml).toContain("Оформить постоянный");
    expect(criticalHtml).not.toContain(">Продлить<");
  });

  it("HomeHub сохраняет вертикальный воздух между секциями (14px в норме, 12px с AlertStrip) и группирует нижние действия", () => {
    const html = renderToStaticMarkup(
      createElement(HomeHub, {
        overview: makeOverview(),
        view: makeView(),
        togglingSysproxy: false,
        coworkGuard: baseCowork,
        personaRisk: null,
        gatewayStats: null,
        state: null,
        routeUnavailableBanner: null,
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
        version: "3.3.1",
      }),
    );

    expect(html).toContain('class="zs-v3-actions"');
    expect(shellV3Raw).toMatch(/\.zs-v3-home\s*\{[^}]*gap:\s*14px/);
    expect(shellV3ExtrasRaw).toMatch(/\.zs-v3-home--with-alert\s*\{[^}]*gap:\s*var\(--space-3\)/);
    expect(shellV3ExtrasRaw).not.toMatch(/\.zs-v3-home--with-alert\s*\{[^}]*gap:\s*[0-8]px/);
    const conf = JSON.parse(tauriConfRaw) as { app: { windows: Array<{ label: string; height: number }> } };
    const mainWin = conf.app.windows.find((w) => w.label === "main");
    expect(mainWin?.height).toBe(700);
  });

  it("HomeHub при routeBroken скрывает «0 из 100» и зелёный «Риск: Низкий», а при vpn_conflict показывает guidance в AlertStrip", () => {
    const html = renderToStaticMarkup(
      createElement(HomeHub, {
        overview: makeOverview({ trustScore: 98 }),
        view: makeView({
          model: {
            ...makeView().model,
            verdict: "Маршрут недоступен",
            tone: "danger",
            banner: "stopped",
            services: [
              { id: "anthropic", status: "critical" },
              { id: "openai", status: "ok" },
              { id: "gemini", status: "ok" },
            ],
          },
        }),
        togglingSysproxy: false,
        coworkGuard: baseCowork,
        personaRisk: {
          score: 5,
          level: "low",
          factors: [],
          self_check: {
            bought_or_grey_account: false,
            virtual_sms_used: false,
            reseller_payment_used: false,
            multi_account_same_browser: false,
          },
          recommended_actions: [],
          evaluated_at: 1,
        },
        gatewayStats: null,
        state: null,
        routeUnavailableBanner: {
          route_id: "key-1",
          provider: "anthropic",
          reason: "unreachable",
          message: "all entry nodes failed",
          vpn_conflict: "AmneziaVPN",
        },
        onPushRoute: vi.fn(),
        onDismissRouteUnavailable: vi.fn(),
        onRefreshRoutes: vi.fn(async () => {}),
        onRefreshState: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(),
        version: "3.4.0",
      }),
    );

    expect(html).not.toContain("0 из 100");
    expect(html).not.toContain("zs-v3-persona-pill--ok");
    expect(html).not.toContain("Запросы к ИИ удерживаются");
    expect(html).toContain("Конфликт с внешним VPN");
    expect(html).toContain(
      "Ключ Заставы конфликтует с включённым сторонним VPN — отключите внешний VPN или переключите режим",
    );
    expect(html).toContain("AmneziaVPN");
  });

  it("R3 StopNetwork: спокойный контурный стиль при выключенном kill-switch и сплошная красная заливка только при активном", () => {
    const calmHtml = renderToStaticMarkup(
      createElement(StopNetwork, { p: makeOverview({ killswitchFrozen: false }) }),
    );
    expect(calmHtml).toContain("Остановить сеть");
    expect(calmHtml).toContain("zs-v3-stop__btn--calm");
    expect(calmHtml).not.toContain("zs-btn--danger-solid");
    expect(calmHtml).not.toContain("zs-btn--primary");

    const frozenHtml = renderToStaticMarkup(
      createElement(StopNetwork, { p: makeOverview({ killswitchFrozen: true }) }),
    );
    expect(frozenHtml).toContain("Возобновить сеть");
    expect(frozenHtml).toContain("zs-btn--danger-solid");
    expect(frozenHtml).toContain("zs-v3-stop__btn--active");
    expect(frozenHtml).not.toContain("zs-v3-stop__btn--calm");

    expect(stopNetworkCssRaw).toContain("background: transparent;");
    expect(stopNetworkCssRaw).toContain("box-sizing: border-box;");
    expect(stopNetworkCssRaw).not.toMatch(/#[0-9a-fA-F]{3,8}|rgb\(/);
  });
});
