import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { RouteView, RoutesSnapshot } from "../../types";

const apiMocks = vi.hoisted(() => ({
  activateProToken: vi.fn(async () => ({ is_pro_allowed: true, plan: "pro_month", expires_at: 1_800_000_000 })),
  upsertRoute: vi.fn(async () => ({
    id: "r-new", label: "Новый сервер", country: "NL", exit_ip: "185.212.102.40", enabled: true,
    added_at: 1, entries: [], status: "active" as const, is_default: false, bound_providers: [], is_profile_route: false,
  })),
  bindProviderRoute: vi.fn(async () => ({ routes: [], provider_routes: {}, effective: {}, dangling: [] })),
  getRoutesSnapshot: vi.fn(async () => ({ routes: [], provider_routes: {}, effective: {}, dangling: [] })),
  getTunnelStatus: vi.fn(async () => ({
    state: "stopped" as const, active_backend: "pac_compat" as const, tunnel_mode: "smart_ai_tunnel" as const,
    transport_mode: "auto" as const, failover_policy: "auto_fallback" as const, channel_status: "inactive" as const,
    tun_available: false, signing_gate_reason: null, profile_id: null, profile_name: null, node_count: 0,
    integrity_error: null, fail_closed_active: false,
  })),
  stopTunnel: vi.fn(async () => ({
    state: "stopped" as const, active_backend: "pac_compat" as const, tunnel_mode: "smart_ai_tunnel" as const,
    transport_mode: "auto" as const, failover_policy: "auto_fallback" as const, channel_status: "inactive" as const,
    tun_available: false, signing_gate_reason: null, profile_id: null, profile_name: null, node_count: 0,
    integrity_error: null, fail_closed_active: false,
  })),
  setDefaultRoute: vi.fn(async () => ({ routes: [], provider_routes: {}, effective: {}, dangling: [] })),
  setRouteEnabled: vi.fn(async () => ({ routes: [], provider_routes: {}, effective: {}, dangling: [] })),
  clearUpstreamProxy: vi.fn(async () => true),
  getPostPaymentQuarantineStatus: vi.fn(async () => ({ active: false, remainingHours: 0, remainingSecs: 0, quarantine: null, warning: null })),
}));

const setupBundleMock = vi.hoisted(() => ({ requestSetupBundlePreview: vi.fn() }));
const switchUserVpnMock = vi.hoisted(() => ({ switchZastavaToUserVpnMode: vi.fn(async () => {}) }));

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
  return { ...actual, requestSetupBundlePreview: setupBundleMock.requestSetupBundlePreview };
});

vi.mock("./switchToUserVpn", () => ({ switchZastavaToUserVpnMode: switchUserVpnMock.switchZastavaToUserVpnMode }));
vi.mock("./PairIphoneModal", () => ({ PairIphoneModal: () => null }));

const hookRuntime = vi.hoisted(() => {
  let slots: unknown[] = [];
  let cursor = 0;
  let active = false;
  return {
    run<T>(fn: () => T): T {
      slots = []; cursor = 0; active = true;
      try { return fn(); } finally { active = false; }
    },
    rerender<T>(fn: () => T): T {
      cursor = 0; active = true;
      try { return fn(); } finally { active = false; }
    },
    isActive: () => active,
    nextState<T>(init: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (!(idx in slots)) slots[idx] = typeof init === "function" ? (init as () => T)() : init;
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
    useState: (<T,>(init: T | (() => T)) => (hookRuntime.isActive() ? hookRuntime.nextState(init) : actual.useState(init))) as typeof actual.useState,
    useEffect: ((fn: () => void) => (hookRuntime.isActive() ? undefined : actual.useEffect(fn))) as typeof actual.useEffect,
    useRef: (<T,>(init: T) => (hookRuntime.isActive() ? hookRuntime.nextRef(init) : actual.useRef(init))) as typeof actual.useRef,
    useCallback: (<T extends (...args: never[]) => unknown>(fn: T) => (hookRuntime.isActive() ? fn : actual.useCallback(fn, []))) as typeof actual.useCallback,
    useContext: ((ctx: { _currentValue?: unknown }) => (hookRuntime.isActive() ? (ctx?._currentValue ?? null) : actual.useContext(ctx as never))) as typeof actual.useContext,
  };
});

import { buildShellV4Status } from "../../app/shellV4Status";
import { ConnectV4Screen } from "./ConnectV4Screen";
import { ConnectV4Showcase } from "./ConnectV4Showcase";
import { ProviderRoutesSection } from "./ProviderRoutesSection";
import { RouteListSection } from "./RouteListSection";
import { LatencyPill, LegacyRouteRow, SubscriptionGroupCard } from "./UnifiedServerGroup";
import { useConnectScreen } from "./useConnectScreen";

function makeRoute(overrides: Partial<RouteView> = {}): RouteView {
  return {
    id: "r-nl", label: "Нидерланды", country: "NL", exit_ip: "185.212.102.40", enabled: true, added_at: 1,
    entries: [{ proto: "https", host: "nl.example.com", port: 443, has_password: false }],
    status: "active", is_default: true, bound_providers: [], is_profile_route: false,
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

describe("ConnectV4Screen DS v5.1: 3 вкладки, 2-клик «Удалить?», «Проверить» и iPhone guard", () => {
  beforeEach(() => { vi.clearAllMocks(); });

  it("рендерит 3 вкладки, тёмный верх, видимые настройки сбоя/способа и скрывает карточку iPhone по умолчанию", () => {
    const emptySnapshot: RoutesSnapshot = { routes: [], default_route_id: null, provider_routes: {}, effective: {}, dangling: [] };
    const html = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: null, routesSnapshot: emptySnapshot, currentIp: "95.165.10.22", currentCountry: "RU",
        onRefreshState: vi.fn(async () => {}), onOpenGuide: vi.fn(), onToast: vi.fn(),
      }),
    );

    expect(html).toContain('data-testid="connect-tabs"');
    expect(html).toContain("Серверы");
    expect(html).toContain("Правила");
    expect(html).toContain("Готовые серверы");
    expect(html).toContain('data-testid="core-tunnel-card"');
    expect(html).not.toContain('data-testid="connect-inline-controls"');
    expect(html).toContain("Детали для поддержки");
    expect(html).toContain('data-testid="unified-server-library"');
    expect(html).toContain("Мои серверы и подписки");
    expect(html).toContain("Своих серверов пока нет");
    expect(html).toContain("Уже есть ключ или код настройки");
    expect(html).toContain('data-testid="connect-vpn-fork-strip"');
    expect(html).toContain("Сейчас: поверх вашего VPN");
    expect(html).not.toContain('data-testid="connect-iphone-card"');
    expect(html).not.toContain("Если нужен готовый чистый сервер");
  });

  it("initialTab=rules открывает Правила маршрутизации, initialTab=shop открывает Готовые серверы", () => {
    const baseProps = {
      state: null,
      routesSnapshot: { routes: [], default_route_id: null, provider_routes: {}, effective: {}, dangling: [] },
      currentIp: "185.212.102.40", currentCountry: "NL",
      onRefreshState: vi.fn(async () => {}), onOpenGuide: vi.fn(), onToast: vi.fn(),
    };
    const rulesHtml = renderToStaticMarkup(createElement(ConnectV4Screen, { ...baseProps, initialTab: "rules" }));
    expect(rulesHtml).toContain("Правила маршрутизации");
    expect(rulesHtml).not.toContain('data-testid="unified-server-library"');

    const shopHtml = renderToStaticMarkup(createElement(ConnectV4Screen, { ...baseProps, initialTab: "shop" }));
    expect(shopHtml).toContain("Если нужен готовый чистый сервер");
    expect(shopHtml).toContain("Прокси для ИИ, 5 дней бесплатно");
    expect(shopHtml).not.toContain('data-testid="unified-server-library"');
  });

  it("при активном маршруте показывает кнопку «Переключиться на ваш VPN» и строку сервера", () => {
    const activeRoute = makeRoute({ id: "r-1", enabled: true });
    const snapshot: RoutesSnapshot = {
      routes: [activeRoute], default_route_id: "r-1", provider_routes: {},
      effective: { anthropic: "r-1", openai: "r-1", gemini: "r-1", antigravity: "r-1" }, dangling: [],
    };
    const html = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: null, routesSnapshot: snapshot, currentIp: "185.212.102.40", currentCountry: "NL",
        onRefreshState: vi.fn(async () => {}), onOpenGuide: vi.fn(), onToast: vi.fn(),
      }),
    );
    expect(html).toContain('data-testid="connect-switch-user-vpn-btn"');
    expect(html).toContain("Переключиться на ваш VPN");
    expect(html).toContain('data-explain="tunnelSwitchUserVpn"');
    expect(html).toContain('data-explain="tunnelReset"');
    expect(html).toContain('data-testid="unified-server-library-sub"');
    expect(html).toContain("Happ / V2Box");
    expect(html).toContain('data-testid="legacy-route-row-r-1"');
    expect(html).toContain("Отдельные серверы и прокси");
  });

  it("zc-hero__sub адаптируется при активном full_vpn_except_ru без деградации", () => {
    const emptySnapshot: RoutesSnapshot = { routes: [], default_route_id: null, provider_routes: {}, effective: {}, dangling: [] };
    const fullHtml = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: null,
        routesSnapshot: emptySnapshot,
        initialTunnelStatus: {
          state: "running",
          active_backend: "tun_gated",
          tunnel_mode: "full_vpn_except_ru",
          transport_mode: "auto",
          failover_policy: "manual",
          channel_status: "primary",
          tun_available: true,
          tun_elevated: true,
          signing_gate_reason: null,
          profile_id: "p1",
          profile_name: "Основной",
          node_count: 1,
          active_node: "NL · Основной",
          integrity_error: null,
          fail_closed_active: false,
        },
        currentIp: "185.212.102.40",
        currentCountry: "NL",
        onRefreshState: vi.fn(async () => {}),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );
    const visibleFullHtml = fullHtml.replace(/<pre class="zc-support-pre"[^>]*>[\s\S]*?<\/pre>/g, "");
    expect(fullHtml).toContain("Весь зарубежный трафик идёт через этот сервер. Банки, Госуслуги и РФ-сайты идут напрямую.");
    expect(fullHtml).not.toContain("ИИ видят вас здесь. Соединение защищено.");
    expect(fullHtml).toContain("Системный туннель");
    expect(visibleFullHtml).not.toContain("tun_gated");
    expect(visibleFullHtml).not.toContain("mixed_port_sidecar");
    expect(visibleFullHtml).not.toContain("pac_compat");

    const degradedHtml = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: null,
        routesSnapshot: emptySnapshot,
        initialTunnelStatus: {
          state: "running",
          active_backend: "mixed_port_sidecar",
          tunnel_mode: "full_vpn_except_ru",
          transport_mode: "auto",
          failover_policy: "manual",
          channel_status: "primary",
          tun_available: true,
          tun_elevated: false,
          signing_gate_reason: null,
          profile_id: "p1",
          profile_name: "Основной",
          node_count: 1,
          active_node: "NL · Основной",
          integrity_error: null,
          fail_closed_active: false,
        },
        currentIp: "185.212.102.40",
        currentCountry: "NL",
        onRefreshState: vi.fn(async () => {}),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );
    const visibleDegradedHtml = degradedHtml.replace(/<pre class="zc-support-pre"[^>]*>[\s\S]*?<\/pre>/g, "");
    expect(degradedHtml).toContain("Локальный шлюз для ИИ работает, но системный туннель не активен.");
    expect(degradedHtml).not.toContain("ИИ видят вас здесь. Соединение защищено.");
    expect(degradedHtml).toContain("Локальный шлюз");
    expect(visibleDegradedHtml).not.toContain("mixed_port_sidecar");
    expect(visibleDegradedHtml).not.toContain("tun_gated");
    expect(visibleDegradedHtml).not.toContain("pac_compat");
  });

  it("SubscriptionGroupCard: 2-клик «Удалить?» (1-й клик не удаляет, 2-й удаляет), «Проверить» вместо «Пинг» и SVG-флаги", () => {
    const onDeleteProfile = vi.fn();
    const onDeleteNode = vi.fn();
    const props = {
      profile: {
        id: "sub_1", name: "Личная подписка", kind: "subscription" as const, has_source_url: true, updated_at: 0,
        nodes: [{ name: "NL · Амстердам", display_name: "Амстердам", protocol: "VLESS", country_code: "NL", exit_ip: null, latency_ms: 212, profile_id: "sub_1" }],
      },
      open: true, activeNode: "NL · Амстердам", isTunnelRunning: true,
      busyNode: false, busyPing: false, busyRefresh: false, busyDeleteKey: null,
      onToggleOpen: vi.fn(), onSelectNode: vi.fn(), onRefresh: vi.fn(), onPing: vi.fn(),
      onDeleteProfile, onDeleteNode,
    };

    const tree1 = hookRuntime.run(() => SubscriptionGroupCard(props));
    const html1 = renderToStaticMarkup(tree1);
    expect(html1).toContain("Проверить");
    expect(html1).not.toContain(">Пинг<");
    expect(html1).toContain('data-country="NL"');
    expect(html1).not.toContain("🇳🇱");
    expect(html1).toContain("zs-badge--warn");

    const delBtn1 = findElements(tree1, (el) => el.props.testId === "subscription-delete-sub_1")[0];
    (delBtn1.props.onClick as () => void)();
    expect(onDeleteProfile).not.toHaveBeenCalled();

    const tree2 = hookRuntime.rerender(() => SubscriptionGroupCard(props));
    const html2 = renderToStaticMarkup(tree2);
    expect(html2).toContain("Удалить?");
    expect(html2).toContain('data-armed="true"');

    const delBtn2 = findElements(tree2, (el) => el.props.testId === "subscription-delete-sub_1")[0];
    (delBtn2.props.onClick as () => void)();
    expect(onDeleteProfile).toHaveBeenCalledTimes(1);

    const warnHtml = renderToStaticMarkup(createElement(LatencyPill, { delayMs: 200 }));
    const okHtml = renderToStaticMarkup(createElement(LatencyPill, { delayMs: 199 }));
    expect(warnHtml).toContain("zs-badge--warn");
    expect(okHtml).toContain("zs-badge--ok");
  });

  it("LegacyRouteRow показывает «Обновить» ТОЛЬКО при has_sub_url", () => {
    const base = { isSelected: false, hideIpMode: false, testing: false, refreshing: false, toggling: false, deleting: false, onSelect: vi.fn(), onTest: vi.fn(), onRefreshSub: vi.fn(), onDelete: vi.fn() };
    const withoutSub = renderToStaticMarkup(createElement(LegacyRouteRow, { ...base, route: makeRoute({ has_sub_url: false }) }));
    const withSub = renderToStaticMarkup(createElement(LegacyRouteRow, { ...base, route: makeRoute({ has_sub_url: true }) }));
    expect(withoutSub).not.toContain(">Обновить<");
    expect(withSub).toContain(">Обновить<");
    expect(withSub).not.toContain("🇳🇱");
    expect(withSub).toContain('data-country="NL"');
  });

  it("buildShellV4Status приоритезирует 2-буквенный ISO compactLocationLabel для countryCode", () => {
    const status = buildShellV4Status({
      sysproxyActive: true, routeUnavailableBanner: null, killswitchFrozen: false, refreshing: false,
      activeReport: null, partialAudit: null, state: null, isGuardian: false, version: "5.1.0",
      currentCountry: "RU", scanLatencyMs: 55,
      tunnelStatus: {
        state: "running", active_backend: "mixed_port_sidecar", tunnel_mode: "smart_ai_tunnel",
        transport_mode: "auto", failover_policy: "manual", channel_status: "primary",
        tun_available: false, signing_gate_reason: null, profile_id: "sub", profile_name: "Sub",
        node_count: 1, integrity_error: null, fail_closed_active: false, active_node: "NL1",
        profiles: [{ id: "sub", name: "Sub", kind: "subscription", has_source_url: true, updated_at: 1, nodes: [{ name: "NL1", display_name: "NL1", protocol: "VLESS", country_code: "NL", exit_ip: null, latency_ms: 55, profile_id: "sub" }] }],
      },
    });
    expect(status.countryCode).toBe("NL");
  });

  it("RouteListSection, ProviderRoutesSection и ConnectV4Showcase сохраняют действия и используют SVG-флаги", () => {
    const r1 = makeRoute({ id: "r-1", label: "Сервер 1" });
    const r2 = makeRoute({ id: "r-2", label: "Сервер 2", is_default: false });
    const routeListHtml = renderToStaticMarkup(
      createElement(RouteListSection, {
        routes: [makeRoute({ id: "zst_gift_1", has_sub_url: true, expires_at: Math.floor(Date.now() / 1000) + 72 * 3600 })],
        upstream: null, currentIp: "185.212.102.40", currentCountry: "NL", hideIpMode: false,
        testingId: null, togglingId: null, deletingId: null, onFocusAddInput: vi.fn(),
        onToggleRoute: vi.fn(), onTestRoute: vi.fn(), onRefreshSubscription: vi.fn(),
        onSetDefaultRoute: vi.fn(), onRemoveRoute: vi.fn(), onLegacyToggle: vi.fn(), onLegacyDisconnect: vi.fn(),
      }),
    );
    expect(routeListHtml).toContain("Мои серверы и прокси");

    const prHtml = renderToStaticMarkup(
      createElement(ProviderRoutesSection, {
        snapshot: { routes: [r1, r2], default_route_id: "r-1", provider_routes: {}, effective: {}, dangling: [] },
        routes: [r1, r2], currentCountry: "NL", hideIpMode: false, onBindProvider: vi.fn(),
      }),
    );
    expect(prHtml).toContain("z5-ai-tile--claude");
    expect(prHtml).toContain('aria-expanded="true"');

    const showcaseHtml = renderToStaticMarkup(createElement(ConnectV4Showcase, { onOpenGuide: vi.fn() }));
    expect(showcaseHtml).toContain('data-country="US"');
    expect(showcaseHtml).toContain('data-country="NL"');
    expect(showcaseHtml).toContain('data-country="JP"');
    expect(showcaseHtml).not.toContain("🇺🇸");
    expect(showcaseHtml).not.toContain("🇳🇱");
    expect(showcaseHtml).not.toContain("🇯🇵");
  });

  it("useConnectScreen: маршрутизирует ZSTV-PRO, ZSTV-XXXX-XXXX, zastava:// и proxy", async () => {
    const onAuditRefresh = vi.fn(async () => {});
    const hook = hookRuntime.run(() =>
      useConnectScreen({
        state: null, propSnapshot: { routes: [], provider_routes: {}, effective: {}, dangling: [] },
        hideIpMode: false, onRefreshState: vi.fn(async () => {}), onRefreshRoutes: vi.fn(async () => {}),
        onAuditRefresh, onToast: vi.fn(),
      }),
    );
    expect((await hook.handleSubmitRouteOrPro("ZSTV-PRO-AB12-CD34", "all")).ok).toBe(true);
    expect(apiMocks.activateProToken).toHaveBeenCalledWith("ZSTV-PRO-AB12-CD34");
    expect((await hook.handleSubmitRouteOrPro("ZSTV-AB29-XY7Z", "all")).ok).toBe(true);
    expect(setupBundleMock.requestSetupBundlePreview).toHaveBeenCalledWith("ZSTV-AB29-XY7Z");
    expect((await hook.handleSubmitRouteOrPro("socks5://user:pass@1.2.3.4:1080", "claude")).ok).toBe(true);
    expect(apiMocks.bindProviderRoute).toHaveBeenCalledWith("anthropic", "r-new");
    expect((await hook.handleSubmitRouteOrPro("zastava://eyJ2IjoxfQ==", "all")).ok).toBe(true);
  });

  it("v5.1.2: ConnectV4Screen никогда не рендерит сырые enum backend (mixed_port_sidecar/tun_gated/pac_compat) и скрывает «Поверх вашего VPN» при RU без VPN", () => {
    const emptySnapshot: RoutesSnapshot = { routes: [], default_route_id: null, provider_routes: {}, effective: {}, dangling: [] };
    const html = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: null,
        routesSnapshot: emptySnapshot,
        initialTunnelStatus: {
          state: "stopped",
          active_backend: "mixed_port_sidecar",
          tunnel_mode: "smart_ai_tunnel",
          transport_mode: "auto",
          failover_policy: "manual",
          channel_status: "inactive",
          tun_available: false,
          signing_gate_reason: null,
          profile_id: null,
          profile_name: null,
          node_count: 0,
          integrity_error: null,
          fail_closed_active: false,
        },
        currentIp: "91.77.12.34",
        currentCountry: "RU",
        onRefreshState: vi.fn(async () => {}),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );
    const visibleHtml = html.replace(/<pre class="zc-support-pre"[^>]*>[\s\S]*?<\/pre>/g, "");
    expect(visibleHtml).not.toContain("mixed_port_sidecar");
    expect(visibleHtml).not.toContain("tun_gated");
    expect(visibleHtml).not.toContain("pac_compat");
    const heroTagsMatch = html.match(/<div class="zc-hero__tags">[\s\S]*?<\/div>/);
    expect(heroTagsMatch?.[0] ?? "").not.toContain("Поверх вашего VPN");
    expect(heroTagsMatch?.[0] ?? "").toContain("Неподдерживаемая страна");
    expect(heroTagsMatch?.[0] ?? "").not.toContain(">Готово<");
    expect(html).not.toContain("Застава следит за IP поверх вашего VPN.");
  });

  it("v5.1.2: UnifiedServerLibrary не дублирует upstream в счётчике при наличии маршрута", () => {
    const route = makeRoute({ id: "zst_gift_1", enabled: true });
    const snapshot: RoutesSnapshot = {
      routes: [route], default_route_id: "zst_gift_1", provider_routes: {},
      effective: { anthropic: "zst_gift_1" }, dangling: [],
    };
    const html = renderToStaticMarkup(
      createElement(ConnectV4Screen, {
        state: {
          upstream_proxy: { host: "1.2.3.4", port: 8080, scheme: "http", enabled: true },
        } as never,
        routesSnapshot: snapshot,
        currentIp: "185.212.102.40",
        currentCountry: "NL",
        onRefreshState: vi.fn(async () => {}),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );
    expect(html).toContain("1 сервер");
    expect(html).not.toContain("2 сервера");
    expect(html).toContain('data-testid="tunnel-mode-proxy-only-banner"');
    expect(html).toContain("Нужен VPN-ключ");
  });
});
