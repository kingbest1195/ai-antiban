import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { tunnel as copy } from "../../shared/copy/ru";
import type { TunnelNodeDto, TunnelProfileSummaryDto, TunnelStatusDto } from "../../types/tunnel";

const tauriMocks = vi.hoisted(() => ({
  isTauri: false,
  call: vi.fn(),
}));

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "callback"; fn: unknown; deps: unknown[] | undefined }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void }
    | { kind: "id"; value: string };
  let active = false;
  let slots: Slot[] = [];
  let cursor = 0;
  let pendingEffects: Array<() => void> = [];
  let currentRender: (() => void) | null = null;
  const depsChanged = (prev: unknown[] | undefined, next: unknown[] | undefined) =>
    !prev || !next || prev.length !== next.length || prev.some((v, i) => !Object.is(v, next[i]));

  function flushEffects() {
    const q = pendingEffects;
    pendingEffects = [];
    for (const fn of q) fn();
  }

  return {
    isActive: () => active,
    mount(fn: () => void) {
      active = true;
      slots = [];
      cursor = 0;
      pendingEffects = [];
      currentRender = fn;
      fn();
      flushEffects();
    },
    pauseForRender<T>(fn: () => T): T {
      const prev = active;
      active = false;
      try { return fn(); } finally { active = prev; }
    },
    unmount() {
      for (const s of slots) if (s.kind === "effect" && s.cleanup) s.cleanup();
      active = false;
      slots = [];
      cursor = 0;
      pendingEffects = [];
      currentRender = null;
    },
    useRef<T>(init: T): { current: T } {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: init } });
      return (slots[idx] as Extract<Slot, { kind: "ref" }>).value as { current: T };
    },
    useCallback<T extends (...args: never[]) => unknown>(fn: T, deps?: unknown[]): T {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "callback", fn, deps });
        return fn;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "callback" }>;
      if (!deps || depsChanged(slot.deps, deps)) {
        slot.fn = fn;
        slot.deps = deps;
      }
      return slot.fn as T;
    },
    useId(): string {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "id", value: `zt-${idx}` });
      return (slots[idx] as Extract<Slot, { kind: "id" }>).value;
    },
    useState<T>(init: T | (() => T)): [T, (next: T | ((p: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "state", value: typeof init === "function" ? (init as () => T)() : init });
      }
      const slot = slots[idx] as Extract<Slot, { kind: "state" }>;
      return [
        slot.value as T,
        (next) => {
          const val = typeof next === "function" ? (next as (p: T) => T)(slot.value as T) : next;
          if (!Object.is(slot.value, val)) {
            slot.value = val;
            cursor = 0;
            currentRender?.();
            flushEffects();
          }
        },
      ];
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = cursor++;
      if (idx >= slots.length) {
        const slot: Extract<Slot, { kind: "effect" }> = { kind: "effect", deps };
        slots.push(slot);
        pendingEffects.push(() => {
          const res = fn();
          if (typeof res === "function") slot.cleanup = res;
        });
        return;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "effect" }>;
      if (!deps || depsChanged(slot.deps, deps)) {
        slot.deps = deps;
        pendingEffects.push(() => {
          slot.cleanup?.();
          const res = fn();
          slot.cleanup = typeof res === "function" ? res : undefined;
        });
      }
    },
  };
});

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useId: (() => (hookRuntime.isActive() ? hookRuntime.useId() : actual.useId())) as typeof actual.useId,
    useRef: (<T,>(init: T) =>
      hookRuntime.isActive() ? hookRuntime.useRef(init) : actual.useRef(init)) as typeof actual.useRef,
    useCallback: (<T extends (...args: never[]) => unknown>(fn: T, deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useCallback(fn, deps) : actual.useCallback(fn, deps as never)) as typeof actual.useCallback,
    useState: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useState(init) : actual.useState(init)) as typeof actual.useState,
    useEffect: ((fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps)) as typeof actual.useEffect,
  };
});

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: () => tauriMocks.isTauri,
  invoke: (cmd: string, args?: Record<string, unknown>) =>
    args === undefined ? tauriMocks.call(cmd) : tauriMocks.call(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: async () => vi.fn(),
}));

import {
  DEFAULT_MOCK_TUNNEL_STATUS,
  pingTunnelNodes,
  refreshTunnelSubscription,
  resetMockTunnelState,
  selectTunnelNode,
  setProviderTunnelNode,
} from "../../utils/api/tunnel";
import { SubscriptionGroupCard } from "../connect/UnifiedServerGroup";
import { UnifiedServerLibrary } from "../connect/UnifiedServerLibrary";
import { TunnelServersList } from "./TunnelServersList";
import { useCoreTunnelCard } from "./useCoreTunnelCard";

function makeStatus(overrides: Partial<TunnelStatusDto> = {}): TunnelStatusDto {
  return { ...DEFAULT_MOCK_TUNNEL_STATUS, ...overrides };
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

const SAMPLE_NODES: TunnelNodeDto[] = [
  { name: "Великобритания · Лондон", protocol: "VLESS", country_code: "GB", delay_ms: 42, alive: true, is_backup: false },
  { name: "Нидерланды · Основной", protocol: "Hysteria2", country_code: "NL", delay_ms: 58, alive: true, is_backup: false },
  { name: "Германия · Франкфурт", protocol: "Trojan", country_code: "DE", delay_ms: null, alive: false, is_backup: false },
  { name: "Финляндия · Резерв", protocol: "VLESS", country_code: "FI", delay_ms: null, alive: null, is_backup: true },
];

const SAMPLE_PROFILES: TunnelProfileSummaryDto[] = [
  {
    id: "sub_1",
    name: "zVIP Подписка",
    kind: "subscription",
    has_source_url: true,
    updated_at: 1_760_000_000,
    nodes: [
      { name: "NL · Амстердам", display_name: "Амстердам", protocol: "VLESS", country_code: "NL", exit_ip: "45.142.212.61", latency_ms: 54, profile_id: "sub_1" },
      { name: "DE · Франкфурт", display_name: "Франкфурт", protocol: "Trojan", country_code: "DE", exit_ip: "194.36.88.14", latency_ms: 68, profile_id: "sub_1" },
    ],
  },
  {
    id: "solo_1",
    name: "Личный VLESS США",
    kind: "standalone",
    has_source_url: false,
    updated_at: 1_760_000_000,
    nodes: [
      { name: "Личный VLESS США", display_name: "Личный VLESS США", protocol: "VLESS", country_code: "US", exit_ip: "104.244.72.19", latency_ms: 132, profile_id: "solo_1" },
    ],
  },
];

async function flushAsync() {
  await new Promise((resolve) => setTimeout(resolve, 0));
}

describe("TunnelServersList & UnifiedServerLibrary UX", () => {
  beforeEach(() => {
    vi.stubGlobal("window", {});
    tauriMocks.isTauri = false;
    tauriMocks.call.mockReset();
    resetMockTunnelState();
  });

  afterEach(() => {
    hookRuntime.unmount();
    vi.unstubAllGlobals();
  });

  it("UnifiedServerLibrary группирует подписки и отдельные серверы, без старых «Заменить ключ»", () => {
    let ctrl!: ReturnType<typeof useCoreTunnelCard>;
    const initialStatus = makeStatus({
      state: "running",
      profile_id: "sub_1",
      profile_name: "zVIP Подписка",
      active_node: "NL · Амстердам",
      node_count: 3,
      profiles: SAMPLE_PROFILES,
    });
    hookRuntime.mount(() => {
      ctrl = useCoreTunnelCard({ initialStatus });
    });

    const html = hookRuntime.pauseForRender(() =>
      renderToStaticMarkup(
        createElement(UnifiedServerLibrary, {
          c: ctrl,
          routes: [],
          upstream: null,
          hideIpMode: false,
          isUsingExternalVpn: false,
          switchingToUserVpn: false,
          testingId: null,
          refreshingId: null,
          togglingId: null,
          deletingId: null,
          onSwitchToUserVpn: vi.fn(),
          onSelectLegacyRoute: vi.fn(),
          onTestRoute: vi.fn(),
          onRefreshSubscription: vi.fn(),
          onRemoveRoute: vi.fn(),
          onLegacyToggle: vi.fn(),
          onLegacyDisconnect: vi.fn(),
        }),
      ),
    );

    expect(html).toContain("Мои серверы и подписки");
    expect(html).toContain("Подписки");
    expect(html).toContain("zVIP Подписка");
    expect(html).toContain("2 сервера");
    expect(html).toContain("Отдельные серверы и прокси");
    expect(html).toContain("Личный VLESS США");
    expect(html).toContain("54 мс");
    expect(html).toContain("132 мс");
    expect(html).toContain("Работаю через свой VPN (Happ / Amnezia / v2box)");
    expect(html).not.toContain("Заменить ключ");
  });

  it("TunnelServersList сохраняет рендер флагов, протоколов, задержек и ограничение высоты >5 узлов", () => {
    const multiHtml = renderToStaticMarkup(
      createElement(TunnelServersList, {
        hasProfile: true,
        profileName: "QA",
        nodes: SAMPLE_NODES,
        activeNode: SAMPLE_NODES[0].name,
        failoverPolicy: "auto_fallback",
        isRunning: true,
        sourceUrlPresent: true,
        busyNode: false,
        busyPing: false,
        busyRefresh: false,
        onSelectNode: vi.fn(),
        onPingNodes: vi.fn(),
        onRefreshSubscription: vi.fn(),
      }),
    );

    expect(multiHtml).toContain('data-country="GB"');
    expect(multiHtml).toContain('data-country="NL"');
    expect(multiHtml).not.toContain("🇬🇧");
    expect(multiHtml).not.toContain("🇳🇱");
    expect(multiHtml).toContain("42 мс");
    expect(multiHtml).toContain("недоступен");
    expect(multiHtml).toContain(copy.servers.pingBtn);

    const flaggedHtml = renderToStaticMarkup(
      createElement(TunnelServersList, {
        hasProfile: true,
        profileName: "Flags",
        nodes: [
          { name: "🇺🇸 Застава | США", protocol: "VLESS", country_code: "US", delay_ms: 95, alive: true, is_backup: false },
        ],
        activeNode: "🇺🇸 Застава | США",
        failoverPolicy: "manual",
        isRunning: true,
        sourceUrlPresent: false,
        busyNode: false,
        busyPing: false,
        busyRefresh: false,
        onSelectNode: vi.fn(),
        onPingNodes: vi.fn(),
        onRefreshSubscription: vi.fn(),
      }),
    );
    expect(flaggedHtml).toContain('data-country="US"');
    expect(flaggedHtml).toContain('<span class="zt-server__name">Застава | США</span>');
    expect(flaggedHtml).not.toContain('<span class="zt-server__name">🇺🇸');

    const sixNodes: TunnelNodeDto[] = Array.from({ length: 6 }, (_, i) => ({
      name: `Сервер ${i + 1}`,
      protocol: "VLESS",
      country_code: "NL",
      delay_ms: 30 + i,
      alive: true,
      is_backup: false,
    }));
    const cappedHtml = renderToStaticMarkup(
      createElement(TunnelServersList, {
        hasProfile: true,
        profileName: "Big sub",
        nodes: sixNodes,
        activeNode: sixNodes[0].name,
        failoverPolicy: "manual",
        isRunning: false,
        sourceUrlPresent: false,
        busyNode: false,
        busyPing: false,
        busyRefresh: false,
        onSelectNode: vi.fn(),
        onPingNodes: vi.fn(),
        onRefreshSubscription: vi.fn(),
      }),
    );
    expect(cappedHtml).toContain("zt-servers__list--capped");
  });

  it("UnifiedServerLibrary: клик по серверу, Пинг, Обновить и Удалить вызывают новые profile-IPC", async () => {
    tauriMocks.isTauri = true;
    const base = makeStatus({
      state: "running",
      failover_policy: "auto_fallback",
      profile_id: "sub_1",
      profile_name: "zVIP Подписка",
      active_node: "NL · Амстердам",
      node_count: 3,
      profiles: SAMPLE_PROFILES,
    });
    tauriMocks.call.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "set_tunnel_failover_policy") return { ...base, failover_policy: args?.policy };
      if (cmd === "select_tunnel_node_in_profile") return { ...base, active_node: args?.nodeName, failover_policy: "manual" };
      if (cmd === "ping_tunnel_profile") {
        return [{ name: "NL · Амстердам", delay_ms: 21, alive: true, error: null }];
      }
      if (cmd === "refresh_tunnel_profile") return base;
      if (cmd === "delete_tunnel_profile") {
        return { ...base, profiles: SAMPLE_PROFILES.filter((p) => p.id !== args?.profileId), node_count: 1 };
      }
      return base;
    });

    let ctrl!: ReturnType<typeof useCoreTunnelCard>;
    let libTree: ReactElement | null = null;
    hookRuntime.mount(() => {
      ctrl = useCoreTunnelCard({ initialStatus: base });
      libTree = UnifiedServerLibrary({
        c: ctrl,
        routes: [],
        upstream: null,
        hideIpMode: false,
        isUsingExternalVpn: false,
        switchingToUserVpn: false,
        testingId: null,
        refreshingId: null,
        togglingId: null,
        deletingId: null,
        onSwitchToUserVpn: vi.fn(),
        onSelectLegacyRoute: vi.fn(),
        onTestRoute: vi.fn(),
        onRefreshSubscription: vi.fn(),
        onRemoveRoute: vi.fn(),
        onLegacyToggle: vi.fn(),
        onLegacyDisconnect: vi.fn(),
      });
    });

    const renderLib = () => {
      const subCards = findElements(libTree, (el) => el.type === SubscriptionGroupCard).map((el) =>
        hookRuntime.pauseForRender(() => {
          const props = el.props as unknown as Parameters<typeof SubscriptionGroupCard>[0];
          const html = renderToStaticMarkup(createElement(SubscriptionGroupCard, props));
          expect(html).toContain("Проверить");
          return el;
        }),
      );
      return [libTree, ...subCards];
    };

    const getSubCardProps = () =>
      findElements(libTree, (el) => el.type === SubscriptionGroupCard)[0]
        .props as unknown as Parameters<typeof SubscriptionGroupCard>[0];

    const renderSubCardTree = () => {
      let cardTree: ReactElement | null = null;
      hookRuntime.pauseForRender(() => {
        const prev = renderToStaticMarkup(createElement(SubscriptionGroupCard, getSubCardProps()));
        expect(prev.length).toBeGreaterThan(0);
      });
      const subProps = getSubCardProps();
      // Отрисовываем SubscriptionGroupCard с реальным armedDelete из UnifiedServerLibrary.
      const subState = new Map<string, unknown>();
      let subCursor = 0;
      const runWithSub = (fn: () => ReactElement) => {
        const origUseState = hookRuntime.useState;
        const origUseRef = hookRuntime.useRef;
        const origUseCallback = hookRuntime.useCallback;
        const origUseEffect = hookRuntime.useEffect;
        const origIsActive = hookRuntime.isActive;
        subCursor = 0;
        hookRuntime.isActive = () => true;
        hookRuntime.useState = (<T,>(init: T | (() => T)) => {
          const k = `s:${subCursor++}`;
          if (!subState.has(k)) subState.set(k, typeof init === "function" ? (init as () => T)() : init);
          return [subState.get(k) as T, (n: T | ((p: T) => T)) => subState.set(k, typeof n === "function" ? (n as (p: T) => T)(subState.get(k) as T) : n)];
        }) as typeof hookRuntime.useState;
        hookRuntime.useRef = (<T,>(init: T) => {
          const k = `r:${subCursor++}`;
          if (!subState.has(k)) subState.set(k, { current: init });
          return subState.get(k) as { current: T };
        }) as typeof hookRuntime.useRef;
        hookRuntime.useCallback = ((fn2: (...args: never[]) => unknown) => fn2) as typeof hookRuntime.useCallback;
        hookRuntime.useEffect = (() => {}) as typeof hookRuntime.useEffect;
        try {
          return fn();
        } finally {
          hookRuntime.useState = origUseState;
          hookRuntime.useRef = origUseRef;
          hookRuntime.useCallback = origUseCallback;
          hookRuntime.useEffect = origUseEffect;
          hookRuntime.isActive = origIsActive;
        }
      };
      cardTree = runWithSub(() => SubscriptionGroupCard(subProps));
      return cardTree;
    };

    const rows = findElements(renderSubCardTree(), (el) => el.props["data-testid"] === "tunnel-server-row");
    expect(rows.length).toBeGreaterThanOrEqual(2);
    (rows[1].props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("select_tunnel_node_in_profile", {
      profileId: "sub_1",
      nodeName: "DE · Франкфурт",
      allowRepin: false,
    });

    const pingBtn = findElements(renderSubCardTree(), (el) => el.props["data-testid"] === "subscription-ping-sub_1")[0];
    (pingBtn.props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("ping_tunnel_profile", { profileId: "sub_1" });

    const refreshBtn = findElements(renderSubCardTree(), (el) => el.props["data-testid"] === "subscription-refresh-sub_1")[0];
    (refreshBtn.props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("refresh_tunnel_profile", { profileId: "sub_1" });

    // 2-клик удаление: 1-й клик «вооружает» («Удалить?»), НЕ вызывая IPC; 2-й клик удаляет.
    const deleteBtn1 = findElements(renderSubCardTree(), (el) => el.props.testId === "subscription-delete-sub_1")[0];
    expect(deleteBtn1.props.armed).toBe(false);
    (deleteBtn1.props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).not.toHaveBeenCalledWith("delete_tunnel_profile", expect.anything());

    const deleteBtn2 = findElements(renderSubCardTree(), (el) => el.props.testId === "subscription-delete-sub_1")[0];
    expect(deleteBtn2.props.armed).toBe(true);
    (deleteBtn2.props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("delete_tunnel_profile", { profileId: "sub_1" });
    void renderLib;
  });

  it("браузерные моки поддерживают pingTunnelNodes, refreshTunnelSubscription, setProviderTunnelNode и selectTunnelNode в stopped", async () => {
    tauriMocks.isTauri = false;
    resetMockTunnelState();
    const refreshed = await refreshTunnelSubscription();
    expect(refreshed.nodes?.length).toBe(4);
    expect(refreshed.source_url_present).toBe(true);

    const pings = await pingTunnelNodes();
    expect(pings.length).toBe(4);
    expect(pings[0].alive).toBe(true);

    const selectedStopped = await selectTunnelNode("Нидерланды · Основной");
    expect(selectedStopped.active_node).toBe("Нидерланды · Основной");

    const bound = await setProviderTunnelNode("anthropic", "Великобритания · Лондон");
    expect(bound.provider_nodes?.anthropic).toBe("Великобритания · Лондон");
    const cleared = await setProviderTunnelNode("anthropic", null);
    expect(cleared.provider_nodes?.anthropic).toBeUndefined();
  });

  it("useCoreTunnelCard передаёт dedupKey во все error onToast вызовы", async () => {
    tauriMocks.isTauri = true;
    const onToast = vi.fn();
    const base = makeStatus({ state: "running", active_node: "NL1", profile_id: "p1", node_count: 1 });
    tauriMocks.call.mockRejectedValue(new Error("strict IP pinning excluded all available tunnel nodes"));

    let ctrl!: ReturnType<typeof useCoreTunnelCard>;
    hookRuntime.mount(() => {
      ctrl = useCoreTunnelCard({ initialStatus: base, onToast });
    });

    await ctrl.handlePingNodes();
    await ctrl.handlePingNodes();
    expect(onToast).toHaveBeenCalledTimes(2);
    const call1 = onToast.mock.calls[0];
    const call2 = onToast.mock.calls[1];
    expect(call1[2]).toBe("error");
    expect(typeof call1[4]).toBe("string");
    expect(call1[4]).toContain("tunnel-error:");
    expect(call1[4]).toBe(call2[4]);
  });
});
