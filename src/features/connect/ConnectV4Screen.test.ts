import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { RouteView, RoutesSnapshot } from "../../types";

const apiMocks = vi.hoisted(() => ({
  activateProToken: vi.fn(async () => ({
    is_pro_allowed: true,
    plan: "pro_month",
    expires_at: 1_800_000_000,
  })),
  upsertRoute: vi.fn(async () => ({
    id: "r-new",
    label: "Новый сервер",
    country: "NL",
    exit_ip: "185.212.102.40",
    enabled: true,
    added_at: 1,
    entries: [],
    status: "active" as const,
    is_default: false,
    bound_providers: [],
    is_profile_route: false,
  })),
  bindProviderRoute: vi.fn(async () => ({
    routes: [],
    provider_routes: {},
    effective: {},
    dangling: [],
  })),
  getRoutesSnapshot: vi.fn(async () => ({
    routes: [],
    provider_routes: {},
    effective: {},
    dangling: [],
  })),
  getTunnelStatus: vi.fn(async () => ({
    state: "stopped" as const,
    active_backend: "pac_compat" as const,
    tunnel_mode: "smart_ai_tunnel" as const,
    transport_mode: "auto" as const,
    failover_policy: "auto_fallback" as const,
    channel_status: "inactive" as const,
    tun_available: false,
    signing_gate_reason: null,
    profile_id: null,
    profile_name: null,
    node_count: 0,
    integrity_error: null,
    fail_closed_active: false,
  })),
  stopTunnel: vi.fn(async () => ({
    state: "stopped" as const,
    active_backend: "pac_compat" as const,
    tunnel_mode: "smart_ai_tunnel" as const,
    transport_mode: "auto" as const,
    failover_policy: "auto_fallback" as const,
    channel_status: "inactive" as const,
    tun_available: false,
    signing_gate_reason: null,
    profile_id: null,
    profile_name: null,
    node_count: 0,
    integrity_error: null,
    fail_closed_active: false,
  })),
  setDefaultRoute: vi.fn(async () => ({ routes: [], provider_routes: {}, effective: {}, dangling: [] })),
  setRouteEnabled: vi.fn(async () => ({ routes: [], provider_routes: {}, effective: {}, dangling: [] })),
  clearUpstreamProxy: vi.fn(async () => true),
  getPostPaymentQuarantineStatus: vi.fn(async () => ({
    active: false,
    remainingHours: 0,
    remainingSecs: 0,
    quarantine: null,
    warning: null,
  })),
}));

const setupBundleMock = vi.hoisted(() => ({
  requestSetupBundlePreview: vi.fn(),
}));

const switchUserVpnMock = vi.hoisted(() => ({
  switchZastavaToUserVpnMode: vi.fn(async () => {}),
}));

vi.mock("../../utils/api", async () => {
  const actual = await vi.importActual<typeof import("../../utils/api")>("../../utils/api");
  return {
    ...actual,
    activateProToken: apiMocks.activateProToken,
    upsertRoute: apiMocks.upsertRoute,
    bindProviderRoute: apiMocks.bindProviderRoute,
    getRoutesSnapshot: apiMocks.getRoutesSnapshot,
    getTunnelStatus: apiMocks.getTunnelStatus,
    stopTunnel: apiMocks.stopTunnel,
    setDefaultRoute: apiMocks.setDefaultRoute,
    setRouteEnabled: apiMocks.setRouteEnabled,
    clearUpstreamProxy: apiMocks.clearUpstreamProxy,
    getPostPaymentQuarantineStatus: apiMocks.getPostPaymentQuarantineStatus,
  };
});

vi.mock("../supporter/useV33DeepLinks", async () => {
  const actual = await vi.importActual<typeof import("../supporter/useV33DeepLinks")>("../supporter/useV33DeepLinks");
  return {
    ...actual,
    requestSetupBundlePreview: setupBundleMock.requestSetupBundlePreview,
  };
});

vi.mock("./switchToUserVpn", () => ({
  switchZastavaToUserVpnMode: switchUserVpnMock.switchZastavaToUserVpnMode,
}));

const hookRuntime = vi.hoisted(() => {
  let slots: unknown[] = [];
  let cursor = 0;
  let active = false;
  return {
    run<T>(fn: () => T): T {
      slots = [];
      cursor = 0;
      active = true;
      try {
        return fn();
      } finally {
        active = false;
      }
    },
    isActive: () => active,
    nextState<T>(init: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (!(idx in slots)) {
        slots[idx] = typeof init === "function" ? (init as () => T)() : init;
      }
      const setter = (next: T | ((prev: T) => T)) => {
        slots[idx] = typeof next === "function" ? (next as (prev: T) => T)(slots[idx] as T) : next;
      };
      return [slots[idx] as T, setter];
    },
    nextRef<T>(init: T): { current: T } {
      const idx = cursor++;
      if (!(idx in slots)) slots[idx] = { current: init };
      return slots[idx] as { current: T };
    },
  };
});

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: (<T,>(init: T | (() => T)) =>
      hookRuntime.isActive() ? hookRuntime.nextState(init) : actual.useState(init)) as typeof actual.useState,
    useEffect: ((fn: () => void) =>
      hookRuntime.isActive() ? undefined : actual.useEffect(fn)) as typeof actual.useEffect,
    useRef: (<T,>(init: T) =>
      hookRuntime.isActive() ? hookRuntime.nextRef(init) : actual.useRef(init)) as typeof actual.useRef,
    useCallback: (<T extends (...args: never[]) => unknown>(fn: T) =>
      hookRuntime.isActive() ? fn : actual.useCallback(fn, [])) as typeof actual.useCallback,
    useContext: ((ctx: { _currentValue?: unknown }) =>
      hookRuntime.isActive() ? (ctx?._currentValue ?? null) : actual.useContext(ctx as never)) as typeof actual.useContext,
  };
});

import { CoreTunnelCard } from "../tunnel";
import { ConnectV4Showcase } from "./ConnectV4Showcase";
import { ConnectV4Screen } from "./ConnectV4Screen";
import { ProviderRoutesSection } from "./ProviderRoutesSection";
import { RouteListSection } from "./RouteListSection";
import { useConnectScreen } from "./useConnectScreen";

function makeRoute(overrides: Partial<RouteView> = {}): RouteView {
  return {
    id: "r-nl",
    label: "Нидерланды",
    country: "NL",
    exit_ip: "185.212.102.40",
    enabled: true,
    added_at: 1,
    entries: [{ proto: "https", host: "nl.example.com", port: 443, has_password: false }],
    status: "active",
    is_default: true,
    bound_providers: [],
    is_profile_route: false,
    health: { reachable: true, latency_ms: 42, checked_at: 1 },
    ...overrides,
  };
}

function findElements(
  node: unknown,
  predicate: (el: ReactElement<Record<string, unknown>>) => boolean,
  out: Array<ReactElement<Record<string, unknown>>> = [],
): Array<ReactElement<Record<string, unknown>>> {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const item of node) findElements(item, predicate, out);
    return out;
  }
  const el = node as ReactElement<Record<string, unknown>>;
  if (predicate(el)) out.push(el);
  if (el.props?.children) findElements(el.props.children, predicate, out);
  return out;
}

describe("ConnectV4Screen UX3B: единое окно подключения, развилка VPN, сворачивание и витрина", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("рендерит только 1 поле ввода (CoreTunnelCard), без ConnectV4KeyCard и connect_intro, и показывает бейдж «Сейчас: поверх вашего VPN» при отсутствии маршрутов", () => {
    const emptySnapshot: RoutesSnapshot = {
      routes: [],
      default_route_id: null,
      provider_routes: {},
      effective: {},
      dangling: [],
    };
    const html = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: null,
        routesSnapshot: emptySnapshot,
        currentIp: "95.165.10.22",
        currentCountry: "RU",
        onRefreshState: vi.fn(async () => {}),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );

    expect(html).toContain('data-testid="core-tunnel-card"');
    expect(html).not.toContain("Уже есть ключ или код настройки");
    expect(html).not.toContain('data-hint-id="connect_intro"');
    expect(html).toContain('data-testid="connect-vpn-fork-strip"');
    expect(html).toContain("Сейчас: поверх вашего VPN");
    expect(html).toContain("Застава страхует ваш Happ / Amnezia / Outline от обрывов и смены IP.");
    expect(html).not.toContain('data-testid="connect-switch-user-vpn-btn"');
    expect(html).toContain("Если нужен готовый чистый сервер");

    // Проверяем переданные в CoreTunnelCard пропсы
    const tree = hookRuntime.run(() =>
      ConnectV4Screen({
        state: null,
        routesSnapshot: emptySnapshot,
        currentIp: "95.165.10.22",
        currentCountry: "RU",
        onRefreshState: vi.fn(async () => {}),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );
    const coreCard = findElements(tree, (el) => el.type === CoreTunnelCard)[0];
    expect(coreCard).toBeDefined();
    expect(typeof coreCard.props.onSubmitRouteOrPro).toBe("function");
    expect(typeof coreCard.props.onSwitchToUserVpn).toBe("function");
    expect(coreCard.props.isUsingExternalVpn).toBe(true);
    expect(coreCard.props.smartInputRef).toBeDefined();
  });

  it("при активном маршруте показывает кнопку «Переключиться на ваш VPN» и кнопку «+ Добавить ключ или прокси» без дублирующей AddKeyForm", () => {
    const activeRoute = makeRoute({ id: "r-1", enabled: true });
    const snapshot: RoutesSnapshot = {
      routes: [activeRoute],
      default_route_id: "r-1",
      provider_routes: {},
      effective: { anthropic: "r-1", openai: "r-1", gemini: "r-1", antigravity: "r-1" },
      dangling: [],
    };
    const html = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: null,
        routesSnapshot: snapshot,
        currentIp: "185.212.102.40",
        currentCountry: "NL",
        onRefreshState: vi.fn(async () => {}),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );

    expect(html).toContain('data-testid="connect-switch-user-vpn-btn"');
    expect(html).toContain("Переключиться на ваш VPN");
    expect(html).not.toContain("Сейчас: поверх вашего VPN");
    expect(html).toContain('data-testid="route-list-add-btn"');
    expect(html).toContain("+ Добавить ключ или прокси");
    expect(html).not.toContain("Куда применить ключ");
  });

  it("RouteListSection сохраняет все действия над маршрутами, заголовок «Мои серверы и прокси» и бейджи типов маршрутов", () => {
    const giftRoute = makeRoute({
      id: "zst_gift_1",
      label: "Гостевой",
      is_default: true,
      has_sub_url: true,
      expires_at: Math.floor(Date.now() / 1000) + 72 * 3600,
    });
    const extraRoute = makeRoute({
      id: "p_2",
      label: "Запасной",
      is_default: false,
      tier: "dedicated_isp",
      expires_at: Math.floor(Date.now() / 1000) + 20 * 86_400,
    });
    const vpnRoute = makeRoute({
      id: "zst_vpn_1",
      label: "NL VPN",
      is_default: false,
    });
    const thirdPartyRoute = makeRoute({
      id: "r-proxyma",
      label: "proxy.proxyma.io",
      is_default: false,
    });

    const onFocusAddInput = vi.fn();
    const html = renderToStaticMarkup(
      createElement(RouteListSection, {
        routes: [giftRoute, extraRoute, vpnRoute, thirdPartyRoute],
        upstream: null,
        currentIp: "185.212.102.40",
        currentCountry: "NL",
        hideIpMode: false,
        testingId: null,
        togglingId: null,
        deletingId: null,
        onFocusAddInput,
        onToggleRoute: vi.fn(),
        onTestRoute: vi.fn(),
        onRefreshSubscription: vi.fn(),
        onSetDefaultRoute: vi.fn(),
        onRemoveRoute: vi.fn(),
        onLegacyToggle: vi.fn(),
        onLegacyDisconnect: vi.fn(),
      }),
    );

    expect(html).toContain("Мои серверы и прокси");
    expect(html).toContain("Прокси для ИИ");
    expect(html).toContain("VPN Заставы");
    expect(html).toContain("Сторонний прокси");
    expect(html).toContain("Маршрут активен");
    expect(html).toContain("Проверить");
    expect(html).toContain("Обновить статус");
    expect(html).toContain("Оформить постоянный");
    expect(html).toContain("Остаток / продлить в боте");
    expect(html).toContain("Сделать основным");
    expect(html).toContain("Удалить");
    expect(html).toContain("+ Добавить ключ или прокси");
  });

  it("ProviderRoutesSection: свёрнут при ≤1 маршруте без кастомных привязок, открыт при ≥2 или кастомной привязке, и использует новые формулировки без дыры flex-basis", () => {
    const r1 = makeRoute({ id: "r-1", label: "Сервер 1" });
    const r2 = makeRoute({ id: "r-2", label: "Сервер 2", is_default: false });

    const singleCollapsedHtml = renderToStaticMarkup(
      createElement(ProviderRoutesSection, {
        snapshot: {
          routes: [r1],
          default_route_id: "r-1",
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        routes: [r1],
        currentCountry: "NL",
        hideIpMode: false,
        onBindProvider: vi.fn(),
      }),
    );
    expect(singleCollapsedHtml).toContain("Разные серверы для разных ИИ");
    expect(singleCollapsedHtml).toContain("zc-provider-routes__title");
    expect(singleCollapsedHtml).not.toContain('class="zs-card__title"');
    expect(singleCollapsedHtml).toContain('aria-expanded="false"');
    expect(singleCollapsedHtml).toContain("Через ваш VPN");
    expect(singleCollapsedHtml).toContain("Основной добавленный сервер");
    expect(singleCollapsedHtml).not.toContain("По умолчанию (как в «Подключении»)");
    expect(singleCollapsedHtml).not.toContain("Через текущий VPN");
    expect(singleCollapsedHtml).not.toContain("Ключ по умолчанию");

    const showcaseHtml = renderToStaticMarkup(
      createElement(ConnectV4Showcase, { onOpenGuide: vi.fn() }),
    );
    expect(showcaseHtml).toContain("🇺🇸 США");
    expect(showcaseHtml).toContain("🇳🇱 Нидерланды");
    expect(showcaseHtml).toContain("🇯🇵 Япония");
    expect(showcaseHtml).toContain("+3");
    expect(showcaseHtml).toContain("+4");

    const singleCustomOpenHtml = renderToStaticMarkup(
      createElement(ProviderRoutesSection, {
        snapshot: {
          routes: [r1],
          default_route_id: "r-1",
          provider_routes: { openai: "direct" },
          effective: {},
          dangling: [],
        },
        routes: [r1],
        currentCountry: "NL",
        hideIpMode: false,
        onBindProvider: vi.fn(),
      }),
    );
    expect(singleCustomOpenHtml).toContain('aria-expanded="true"');

    const multiOpenHtml = renderToStaticMarkup(
      createElement(ProviderRoutesSection, {
        snapshot: {
          routes: [r1, r2],
          default_route_id: "r-1",
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        routes: [r1, r2],
        currentCountry: "NL",
        hideIpMode: false,
        onBindProvider: vi.fn(),
      }),
    );
    expect(multiOpenHtml).toContain('aria-expanded="true"');
  });

  it("useConnectScreen: маршрутизирует ZSTV-PRO, ZSTV-XXXX-XXXX, zastava:// и proxy с target; останавливает туннель при переходе на ваш VPN", async () => {
    const onRefreshState = vi.fn(async () => {});
    const onRefreshRoutes = vi.fn(async () => {});
    const onAuditRefresh = vi.fn(async () => {});
    const onToast = vi.fn();

    const hook = hookRuntime.run(() =>
      useConnectScreen({
        state: null,
        propSnapshot: {
          routes: [],
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        hideIpMode: false,
        onRefreshState,
        onRefreshRoutes,
        onAuditRefresh,
        onToast,
      }),
    );

    // 1. ZSTV-PRO-... -> activateProToken
    const proRes = await hook.handleSubmitRouteOrPro("ZSTV-PRO-AB12-CD34", "all");
    expect(proRes.ok).toBe(true);
    expect(apiMocks.activateProToken).toHaveBeenCalledWith("ZSTV-PRO-AB12-CD34");

    // 2. ZSTV-XXXX-XXXX -> setup bundle preview
    const bundleRes = await hook.handleSubmitRouteOrPro("ZSTV-AB29-XY7Z", "all");
    expect(bundleRes.ok).toBe(true);
    expect(setupBundleMock.requestSetupBundlePreview).toHaveBeenCalledWith("ZSTV-AB29-XY7Z");

    // 3. socks5:// -> upsertRoute + bindProviderRoute для конкретного ИИ
    const proxyRes = await hook.handleSubmitRouteOrPro("socks5://user:pass@1.2.3.4:1080", "claude");
    expect(proxyRes.ok).toBe(true);
    expect(apiMocks.upsertRoute).toHaveBeenCalledWith("socks5://user:pass@1.2.3.4:1080", null, false);
    expect(apiMocks.bindProviderRoute).toHaveBeenCalledWith("anthropic", "r-new");
    expect(onAuditRefresh).toHaveBeenCalledWith("anthropic");

    // 4. zastava:// с target=all -> upsertRoute(..., true)
    const routeRes = await hook.handleSubmitRouteOrPro("zastava://eyJ2IjoxfQ==", "all");
    expect(routeRes.ok).toBe(true);
    expect(apiMocks.upsertRoute).toHaveBeenCalledWith("zastava://eyJ2IjoxfQ==", null, true);

    // 5. handleSwitchToUserVpn останавливает запущенный туннель и переводит в режим вашего VPN
    apiMocks.getTunnelStatus.mockResolvedValueOnce({
      state: "running",
      active_backend: "mixed_port_sidecar",
      tunnel_mode: "smart_ai_tunnel",
      transport_mode: "auto",
      failover_policy: "auto_fallback",
      channel_status: "primary",
      tun_available: false,
      signing_gate_reason: null,
      profile_id: "p1",
      profile_name: "Профиль",
      node_count: 1,
      integrity_error: null,
      fail_closed_active: false,
    } as never);
    await hook.handleSwitchToUserVpn();
    expect(apiMocks.stopTunnel).toHaveBeenCalledTimes(1);
    expect(switchUserVpnMock.switchZastavaToUserVpnMode).toHaveBeenCalledTimes(1);
  });
});
