import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { RouteView, RoutesSnapshot } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";

const apiMocks = vi.hoisted(() => ({
  setProviderTunnelNode: vi.fn(async (_provider: string, _node: string | null) =>
    makeTunnelStatus({
      provider_nodes: _node ? { [_provider]: _node } : {},
    }),
  ),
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
  getPostPaymentQuarantineStatus: vi.fn(async () => ({
    active: false,
    remainingHours: 0,
    remainingSecs: 0,
    quarantine: null,
    warning: null,
  })),
  overridePostPaymentQuarantine: vi.fn(async () => ({
    active: false,
    remainingHours: 0,
    remainingSecs: 0,
    quarantine: null,
    warning: null,
  })),
}));

vi.mock("../../utils/api", async () => {
  const actual = await vi.importActual<typeof import("../../utils/api")>("../../utils/api");
  return {
    ...actual,
    setProviderTunnelNode: apiMocks.setProviderTunnelNode,
    bindProviderRoute: apiMocks.bindProviderRoute,
    getRoutesSnapshot: apiMocks.getRoutesSnapshot,
    getPostPaymentQuarantineStatus: apiMocks.getPostPaymentQuarantineStatus,
    overridePostPaymentQuarantine: apiMocks.overridePostPaymentQuarantine,
  };
});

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
    rerender<T>(fn: () => T): T {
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
    useContext: ((ctx: { _currentValue?: unknown }) =>
      hookRuntime.isActive() ? (ctx?._currentValue ?? null) : actual.useContext(ctx as never)) as typeof actual.useContext,
  };
});

import { DEFAULT_MOCK_TUNNEL_STATUS } from "../../utils/api/mocks/tunnel";
import { DIRECT_ROUTE_ID } from "../../utils/api";
import { ConnectV4Screen } from "./ConnectV4Screen";
import { ProviderRoutesSection } from "./ProviderRoutesSection";
import { useConnectScreen } from "./useConnectScreen";

function makeRoute(overrides: Partial<RouteView> = {}): RouteView {
  return {
    id: "r-legacy",
    label: "Франция · Прокси",
    country: "FR",
    exit_ip: "136.244.114.42",
    enabled: true,
    added_at: 1,
    entries: [{ proto: "https", host: "fr.example.com", port: 443, has_password: false }],
    status: "active",
    is_default: true,
    bound_providers: [],
    is_profile_route: false,
    ...overrides,
  };
}

function makeTunnelStatus(overrides: Partial<TunnelStatusDto> = {}): TunnelStatusDto {
  return {
    ...DEFAULT_MOCK_TUNNEL_STATUS,
    state: "running",
    channel_status: "primary",
    profile_id: "tun-1",
    profile_name: "Мульти-профиль",
    node_count: 2,
    active_node: "Великобритания · Лондон",
    available_nodes: ["Великобритания · Лондон", "Нидерланды · Основной"],
    nodes: [
      {
        name: "Великобритания · Лондон",
        protocol: "VLESS",
        country_code: "GB",
        delay_ms: 42,
        alive: true,
        is_backup: false,
      },
      {
        name: "Нидерланды · Основной",
        protocol: "Hysteria2",
        country_code: "NL",
        delay_ms: 58,
        alive: true,
        is_backup: false,
      },
    ],
    source_url_present: true,
    provider_nodes: {},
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

describe("ProviderRoutesSection & ConnectV4Screen unified selector", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("ConnectV4Screen рендерит ProviderRoutesSection, когда есть только профиль Core Tunnel без legacy-маршрутов", () => {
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
        initialTunnelStatus: makeTunnelStatus(),
        currentIp: "185.212.102.40",
        currentCountry: "GB",
        onRefreshState: vi.fn(async () => {}),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );

    expect(html).toContain('data-testid="provider-routes-toggle"');
    expect(html).toContain('aria-expanded="true"');
    expect(html).toContain('value="tunnel:Великобритания · Лондон"');
    expect(html).toContain("🇬🇧 Великобритания · Лондон (42 мс)");
    expect(html).toContain("🇳🇱 Нидерланды · Основной (58 мс)");
    expect(html).not.toContain("Мои серверы и прокси");
  });

  it("ProviderRoutesSection отображает выбранный tunnel:<node>, предупреждает о заблокированной стране и обеспечивает взаимоисключение", () => {
    const legacyRoute = makeRoute();
    const snapshot: RoutesSnapshot = {
      routes: [legacyRoute],
      default_route_id: legacyRoute.id,
      provider_routes: { openai: legacyRoute.id },
      effective: {},
      dangling: [],
    };
    const tunnelStatus = makeTunnelStatus({
      nodes: [
        { name: "Великобритания · Лондон", protocol: "VLESS", country_code: "GB", delay_ms: 42, alive: true, is_backup: false },
        { name: "Гонконг · Тест", protocol: "Trojan", country_code: "HK", delay_ms: 180, alive: true, is_backup: false },
      ],
      available_nodes: ["Великобритания · Лондон", "Гонконг · Тест"],
      provider_nodes: { anthropic: "Гонконг · Тест" },
    });

    const onBindProvider = vi.fn();
    const onBindProviderTunnelNode = vi.fn();

    const tree = hookRuntime.run(() =>
      ProviderRoutesSection({
        snapshot,
        routes: [legacyRoute],
        currentCountry: "NL",
        hideIpMode: false,
        tunnelStatus,
        onBindProvider,
        onBindProviderTunnelNode,
      }),
    );
    const html = renderToStaticMarkup(tree);
    expect(html).toContain("Гонконг (САР) (HK)");
    expect(html).toContain("заблокирована в Claude (Anthropic)");
    expect(html).toContain("sm:w-80");

    const selects = findElements(tree, (el) => typeof el.props["aria-label"] === "string" && typeof el.props.onChange === "function");
    const claudeSelect = selects.find((el) => el.props["aria-label"] === "Claude (Anthropic)")!;
    const openaiSelect = selects.find((el) => el.props["aria-label"] === "ChatGPT (OpenAI)")!;

    expect(claudeSelect.props.value).toBe("tunnel:Гонконг · Тест");
    expect(openaiSelect.props.value).toBe(legacyRoute.id);

    // 1. Выбор tunnel:<node> для OpenAI при наличии legacy provider_routes["openai"] -> строго ОДИН вызов onBindProviderTunnelNode
    (openaiSelect.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: "tunnel:Великобритания · Лондон" },
    });
    expect(onBindProviderTunnelNode).toHaveBeenCalledTimes(1);
    expect(onBindProviderTunnelNode).toHaveBeenCalledWith("openai", "Великобритания · Лондон");
    expect(onBindProvider).not.toHaveBeenCalled();

    onBindProvider.mockClear();
    onBindProviderTunnelNode.mockClear();

    // 2. Выбор direct / default / legacy для Claude при наличии provider_nodes["anthropic"] -> строго ОДИН вызов onBindProvider
    for (const nextTarget of ["direct", "default", legacyRoute.id]) {
      onBindProvider.mockClear();
      onBindProviderTunnelNode.mockClear();
      (claudeSelect.props.onChange as (e: { target: { value: string } }) => void)({
        target: { value: nextTarget },
      });
      expect(onBindProvider).toHaveBeenCalledTimes(1);
      expect(onBindProvider).toHaveBeenCalledWith("anthropic", nextTarget);
      expect(onBindProviderTunnelNode).not.toHaveBeenCalled();
    }

    // Проверяем, что DIRECT_ROUTE_ID также корректно отображается как "direct"
    const directSnapshot: RoutesSnapshot = {
      ...snapshot,
      provider_routes: { gemini: DIRECT_ROUTE_ID },
    };
    const directTree = hookRuntime.run(() =>
      ProviderRoutesSection({
        snapshot: directSnapshot,
        routes: [legacyRoute],
        currentCountry: "NL",
        hideIpMode: false,
        tunnelStatus: makeTunnelStatus({ provider_nodes: {} }),
        onBindProvider: vi.fn(),
        onBindProviderTunnelNode: vi.fn(),
      }),
    );
    const directSelects = findElements(directTree, (el) => typeof el.props["aria-label"] === "string" && typeof el.props.onChange === "function");
    const geminiSelect = directSelects.find((el) => el.props["aria-label"] === "Google Gemini")!;
    expect(geminiSelect.props.value).toBe("direct");
  });

  it("useConnectScreen: handleBindProviderTunnelNode защищён 72ч карантином (для set и null) и обновляет оба снимка после подтверждения", async () => {
    const onRefreshState = vi.fn(async () => {});
    const onRefreshRoutes = vi.fn(async () => {});
    const onAuditRefresh = vi.fn(async () => {});
    const onToast = vi.fn();
    const onTunnelStatus = vi.fn();

    const renderHook = () =>
      useConnectScreen({
        state: null,
        propSnapshot: {
          routes: [],
          default_route_id: null,
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        hideIpMode: false,
        onRefreshState,
        onRefreshRoutes,
        onAuditRefresh,
        onToast,
      });

    let hook = hookRuntime.run(renderHook);

    // Активируем 72ч карантин
    apiMocks.getPostPaymentQuarantineStatus.mockResolvedValueOnce({
      active: true,
      remainingHours: 72,
      remainingSecs: 259200,
      quarantine: null,
      warning: null,
    });
    await hook.quarantine.refreshQuarantine();
    hook = hookRuntime.rerender(renderHook);
    expect(hook.quarantine.quarantineStatus?.active).toBe(true);

    // 1. Установка tunnel node при активном карантине -> отмена не вызывает setProviderTunnelNode
    await hook.handleBindProviderTunnelNode("anthropic", "Великобритания · Лондон", onTunnelStatus);
    hook = hookRuntime.rerender(renderHook);
    expect(hook.quarantine.overrideModalOpen).toBe(true);
    expect(apiMocks.setProviderTunnelNode).not.toHaveBeenCalled();

    hook.quarantine.cancelOverride();
    hook = hookRuntime.rerender(renderHook);
    expect(hook.quarantine.overrideModalOpen).toBe(false);
    expect(apiMocks.setProviderTunnelNode).not.toHaveBeenCalled();
    expect(onTunnelStatus).not.toHaveBeenCalled();
    expect(onRefreshRoutes).not.toHaveBeenCalled();

    // 2. Сброс tunnel node (null) при активном карантине -> также перехватывается и отмена не мутирует состояние
    await hook.handleBindProviderTunnelNode("anthropic", null, onTunnelStatus);
    hook = hookRuntime.rerender(renderHook);
    expect(hook.quarantine.overrideModalOpen).toBe(true);
    expect(apiMocks.setProviderTunnelNode).not.toHaveBeenCalled();

    hook.quarantine.cancelOverride();
    hook = hookRuntime.rerender(renderHook);
    expect(hook.quarantine.overrideModalOpen).toBe(false);
    expect(apiMocks.setProviderTunnelNode).not.toHaveBeenCalled();

    // 3. Подтверждение override запускает setProviderTunnelNode, обновляет tunnelStatus и routes snapshot
    await hook.handleBindProviderTunnelNode("anthropic", "Великобритания · Лондон", onTunnelStatus);
    hook = hookRuntime.rerender(renderHook);
    await hook.quarantine.confirmOverrideAndRun();
    hook = hookRuntime.rerender(renderHook);

    expect(apiMocks.overridePostPaymentQuarantine).toHaveBeenCalledTimes(1);
    expect(apiMocks.setProviderTunnelNode).toHaveBeenCalledWith("anthropic", "Великобритания · Лондон");
    expect(onTunnelStatus).toHaveBeenCalledWith(
      expect.objectContaining({ provider_nodes: { anthropic: "Великобритания · Лондон" } }),
    );
    expect(onRefreshRoutes).toHaveBeenCalledTimes(1);
    expect(onRefreshState).toHaveBeenCalledTimes(1);
    expect(onAuditRefresh).toHaveBeenCalledWith("anthropic");

    // 4. Без карантина сброс (null) также обновляет tunnelStatus и routes snapshot
    vi.clearAllMocks();
    await hook.handleBindProviderTunnelNode("anthropic", null, onTunnelStatus);
    await vi.waitFor(() => {
      expect(onToast).toHaveBeenCalledTimes(1);
    });
    expect(apiMocks.setProviderTunnelNode).toHaveBeenCalledWith("anthropic", null);
    expect(onTunnelStatus).toHaveBeenCalledWith(expect.objectContaining({ provider_nodes: {} }));
    expect(onRefreshRoutes).toHaveBeenCalledTimes(1);
    expect(onRefreshState).toHaveBeenCalledTimes(1);
    expect(onAuditRefresh).toHaveBeenCalledWith("anthropic");
  });

  it("DEFAULT_MOCK_TUNNEL_STATUS имеет failover_policy: manual", () => {
    expect(DEFAULT_MOCK_TUNNEL_STATUS.failover_policy).toBe("manual");
  });

  it("ProviderRoutesSection показывает предупреждение при активном туннеле и выборе «Через ваш VPN» (direct), но скрывает при stopped или не-direct", () => {
    const snapshot: RoutesSnapshot = {
      routes: [],
      default_route_id: null,
      provider_routes: { openai: DIRECT_ROUTE_ID },
      effective: {},
      dangling: [],
    };
    const runningTree = hookRuntime.run(() =>
      ProviderRoutesSection({
        snapshot,
        routes: [],
        currentCountry: "NL",
        hideIpMode: false,
        tunnelStatus: makeTunnelStatus({ state: "running" }),
        onBindProvider: vi.fn(),
        onBindProviderTunnelNode: vi.fn(),
      }),
    );
    const runningHtml = renderToStaticMarkup(runningTree);
    expect(runningHtml).toContain("Работает через ваш VPN");
    expect(runningHtml).toContain("запросы этого сервиса пойдут с домашнего IP");

    const stoppedTree = hookRuntime.run(() =>
      ProviderRoutesSection({
        snapshot,
        routes: [],
        currentCountry: "NL",
        hideIpMode: false,
        tunnelStatus: makeTunnelStatus({ state: "stopped" }),
        onBindProvider: vi.fn(),
        onBindProviderTunnelNode: vi.fn(),
      }),
    );
    const stoppedHtml = renderToStaticMarkup(stoppedTree);
    expect(stoppedHtml).not.toContain("Работает через ваш VPN");

    const defaultOnlyTree = hookRuntime.run(() =>
      ProviderRoutesSection({
        snapshot: { ...snapshot, provider_routes: {} },
        routes: [],
        currentCountry: "NL",
        hideIpMode: false,
        tunnelStatus: makeTunnelStatus({ state: "running" }),
        onBindProvider: vi.fn(),
        onBindProviderTunnelNode: vi.fn(),
      }),
    );
    const defaultOnlyHtml = renderToStaticMarkup(defaultOnlyTree);
    expect(defaultOnlyHtml).not.toContain("Работает через ваш VPN");
  });

  it("useConnectScreen: handleBindProvider передаёт ошибку DIRECT TUN leak guard в onToast без подмены на UNKNOWN_ERROR", async () => {
    const leakGuardMsg =
      "Отключите встроенный туннель или выберите сервер — «Через ваш VPN» без внешнего VPN отправит запросы с домашнего IP";
    apiMocks.bindProviderRoute.mockRejectedValueOnce(new Error(leakGuardMsg));

    const onToast = vi.fn();
    const hook = hookRuntime.run(() =>
      useConnectScreen({
        state: null,
        propSnapshot: {
          routes: [],
          default_route_id: null,
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        hideIpMode: false,
        onRefreshState: vi.fn(async () => {}),
        onRefreshRoutes: vi.fn(async () => {}),
        onAuditRefresh: vi.fn(async () => {}),
        onToast,
      }),
    );

    await hook.handleBindProvider("openai", "direct");
    await vi.waitFor(() => {
      expect(onToast).toHaveBeenCalledTimes(1);
    });
    expect(onToast).toHaveBeenCalledWith("Не удалось изменить привязку", leakGuardMsg, "error");
  });

  it("Wave 3A: ProviderRoutesSection группирует серверы по <optgroup> для каждой подписки и для отдельных серверов/прокси", () => {
    const legacyRoute = makeRoute({ id: "r-proxy", label: "Мой Прокси", country: "FR" });
    const tunnelStatus = makeTunnelStatus({
      profiles: [
        {
          id: "sub_zvip",
          name: "zVIP",
          kind: "subscription",
          has_source_url: true,
          updated_at: 100,
          nodes: [
            { name: "NL (zVIP)", display_name: "Нидерланды", protocol: "VLESS", country_code: "NL", latency_ms: 48, profile_id: "sub_zvip" },
          ],
        },
        {
          id: "solo_us",
          name: "США Соло",
          kind: "standalone",
          has_source_url: false,
          updated_at: 100,
          nodes: [
            { name: "США Соло", display_name: "США Соло", protocol: "Trojan", country_code: "US", latency_ms: 132, profile_id: "solo_us" },
          ],
        },
      ],
    });
    const html = renderToStaticMarkup(
      createElement(ProviderRoutesSection, {
        snapshot: { routes: [legacyRoute], default_route_id: null, provider_routes: {}, effective: {}, dangling: [] },
        routes: [legacyRoute],
        currentCountry: "NL",
        hideIpMode: false,
        tunnelStatus,
        onBindProvider: vi.fn(),
        onBindProviderTunnelNode: vi.fn(),
      }),
    );

    expect(html).toContain('label="Подписка: zVIP"');
    expect(html).toContain('label="Отдельные серверы и прокси"');
    expect(html).toContain("По умолчанию (как в Подключении)");
    expect(html).toContain("Через ваш VPN (напрямую)");
    expect(html).toContain("🇳🇱 Нидерланды (48 мс)");
    expect(html).toContain("🇺🇸 США Соло (132 мс)");
    expect(html).toContain("Мой Прокси");
  });
});
