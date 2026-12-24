import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { tunnel as copy } from "../../shared/copy/ru";
import type { TunnelNodeDto, TunnelStatusDto } from "../../types/tunnel";

const tauriMocks = vi.hoisted(() => ({
  isTauri: false,
  call: vi.fn(),
}));

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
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
    const queue = pendingEffects;
    pendingEffects = [];
    for (const fn of queue) fn();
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
      try {
        return fn();
      } finally {
        active = prev;
      }
    },
    unmount() {
      for (const s of slots) {
        if (s.kind === "effect" && s.cleanup) s.cleanup();
      }
      active = false;
      slots = [];
      cursor = 0;
      pendingEffects = [];
      currentRender = null;
    },
    useId(): string {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "id", value: `zts-${idx}` });
      return (slots[idx] as Extract<Slot, { kind: "id" }>).value;
    },
    useState<T>(init: T | (() => T)): [T, (next: T | ((p: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({
          kind: "state",
          value: typeof init === "function" ? (init as () => T)() : init,
        });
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
  listen: async () => () => {},
}));

import {
  DEFAULT_MOCK_TUNNEL_STATUS,
  pingTunnelNodes,
  refreshTunnelSubscription,
  resetMockTunnelState,
  selectTunnelNode,
  setProviderTunnelNode,
} from "../../utils/api/tunnel";
import { CoreTunnelCard, type CoreTunnelCardProps } from "./CoreTunnelCard";
import { TunnelServersList } from "./TunnelServersList";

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
  if (el.props?.action) findElements(el.props.action, predicate, out);
  if (el.props?.children) findElements(el.props.children, predicate, out);
  return out;
}

function mountCard(props: CoreTunnelCardProps) {
  let tree: ReactElement | null = null;
  hookRuntime.mount(() => { tree = CoreTunnelCard(props); });
  return {
    getTree: () => tree,
    html: () => (tree ? hookRuntime.pauseForRender(() => renderToStaticMarkup(tree)) : ""),
  };
}

async function flushAsync() {
  await new Promise((resolve) => setTimeout(resolve, 0));
}

const SAMPLE_NODES: TunnelNodeDto[] = [
  { name: "Великобритания · Лондон", protocol: "VLESS", country_code: "GB", delay_ms: 42, alive: true, is_backup: false },
  { name: "Нидерланды · Основной", protocol: "Hysteria2", country_code: "NL", delay_ms: 58, alive: true, is_backup: false },
  { name: "Германия · Франкфурт", protocol: "Trojan", country_code: "DE", delay_ms: null, alive: false, is_backup: false },
  { name: "Финляндия · Резерв", protocol: "VLESS", country_code: "FI", delay_ms: null, alive: null, is_backup: true },
];

describe("TunnelServersList & CoreTunnelCard server UX", () => {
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

  it("рендерит список даже для 1 сервера с флагом, протоколом, пингом и галочкой, без дубля select в TunnelRouteControls", () => {
    const html = renderToStaticMarkup(
      createElement(CoreTunnelCard, {
        initialStatus: makeStatus({
          state: "stopped",
          profile_id: "p-single",
          profile_name: "Мой сервер",
          node_count: 1,
          active_node: "Нидерланды · VLESS",
          available_nodes: ["Нидерланды · VLESS"],
          nodes: [
            { name: "Нидерланды · VLESS", protocol: "VLESS", country_code: "NL", delay_ms: 39, alive: true, is_backup: false },
          ],
          source_url_present: false,
        }),
      }),
    );

    expect(html).toContain('data-testid="core-tunnel-servers-list"');
    expect(html).toContain(copy.servers.title);
    expect(html).toContain("🇳🇱");
    expect(html).toContain("Нидерланды · VLESS");
    expect(html).toContain("VLESS");
    expect(html).toContain("39 мс");
    expect(html).toContain('aria-selected="true"');
    expect(html).toContain('data-testid="core-tunnel-ping-btn"');
    expect(html).not.toContain('data-testid="core-tunnel-refresh-sub-btn"');
    expect(html).not.toContain('data-testid="core-tunnel-node-select"');
  });

  it("рендерит мульти-список серверов (VLESS/Hysteria2/Trojan, флаги, 42 мс / недоступен / —) и ограничивает высоту >5 узлов", () => {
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

    expect(multiHtml).toContain("🇬🇧");
    expect(multiHtml).toContain("🇳🇱");
    expect(multiHtml).toContain("🇩🇪");
    expect(multiHtml).toContain("🇫🇮");
    expect(multiHtml).toContain("42 мс");
    expect(multiHtml).toContain("58 мс");
    expect(multiHtml).toContain("недоступен");
    expect(multiHtml).toContain("—");
    expect(multiHtml).toContain('data-testid="core-tunnel-refresh-sub-btn"');
    expect(multiHtml).toContain('data-testid="tunnel-servers-auto-hint"');
    expect(multiHtml).not.toContain("zt-servers__list--capped");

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

  it("клик по строке работает и при остановленном, и при запущенном туннеле; «Проверить пинг» и «Обновить подписку» вызывают IPC", async () => {
    tauriMocks.isTauri = true;
    const stoppedStatus = makeStatus({
      state: "stopped",
      failover_policy: "auto_fallback",
      profile_id: "p-multi",
      profile_name: "Мульти",
      node_count: 4,
      active_node: SAMPLE_NODES[0].name,
      available_nodes: SAMPLE_NODES.map((n) => n.name),
      nodes: SAMPLE_NODES,
      source_url_present: true,
    });

    const refreshedNodes: TunnelNodeDto[] = [
      ...SAMPLE_NODES,
      { name: "США · Нью-Йорк", protocol: "VLESS", country_code: "US", delay_ms: 112, alive: true, is_backup: false },
    ];

    tauriMocks.call.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "select_tunnel_node") {
        return { ...stoppedStatus, active_node: String(args?.node ?? "") };
      }
      if (cmd === "set_tunnel_failover_policy") {
        return { ...stoppedStatus, state: "running", failover_policy: args?.policy };
      }
      if (cmd === "ping_tunnel_nodes") {
        return [
          { name: SAMPLE_NODES[0].name, delay_ms: 21, alive: true, error: null },
          { name: SAMPLE_NODES[1].name, delay_ms: 35, alive: true, error: null },
          { name: SAMPLE_NODES[2].name, delay_ms: 64, alive: true, error: null },
          { name: SAMPLE_NODES[3].name, delay_ms: null, alive: false, error: "timeout" },
        ];
      }
      if (cmd === "refresh_tunnel_subscription") {
        return {
          ...stoppedStatus,
          node_count: refreshedNodes.length,
          available_nodes: refreshedNodes.map((n) => n.name),
          nodes: refreshedNodes,
        };
      }
      return stoppedStatus;
    });

    const mounted = mountCard({ initialStatus: stoppedStatus });
    const renderServersSubtree = () => {
      const listEl = findElements(
        mounted.getTree(),
        (el) => el.type === TunnelServersList,
      )[0];
      expect(listEl).toBeDefined();
      return hookRuntime.pauseForRender(() =>
        TunnelServersList(listEl.props as unknown as Parameters<typeof TunnelServersList>[0]),
      );
    };

    const rowsStopped = findElements(
      renderServersSubtree(),
      (el) => el.props["data-testid"] === "tunnel-server-row",
    );
    expect(rowsStopped).toHaveLength(4);

    // 1. Клик по второму серверу, когда туннель остановлен
    (rowsStopped[1].props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("select_tunnel_node", {
      node: SAMPLE_NODES[1].name,
    });
    expect(mounted.html()).toContain(`data-server-name="${SAMPLE_NODES[1].name}"`);

    // 2. Проверить пинг обновляет задержки в списке
    const pingBtn = findElements(
      renderServersSubtree(),
      (el) => el.props["data-testid"] === "core-tunnel-ping-btn",
    )[0];
    (pingBtn.props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("ping_tunnel_nodes");
    const afterPingHtml = mounted.html();
    expect(afterPingHtml).toContain("21 мс");
    expect(afterPingHtml).toContain("35 мс");
    expect(afterPingHtml).toContain("64 мс");

    // 3. Обновить подписку добавляет 5-й узел
    const refreshBtn = findElements(
      renderServersSubtree(),
      (el) => el.props["data-testid"] === "core-tunnel-refresh-sub-btn",
    )[0];
    (refreshBtn.props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("refresh_tunnel_subscription");
    const afterRefreshHtml = mounted.html();
    expect(afterRefreshHtml).toContain("США · Нью-Йорк");
    expect(afterRefreshHtml).toContain("5 серверов");

    // 4. При running + auto_fallback клик по строке переключает политику в manual и выбирает узел
    hookRuntime.unmount();
    tauriMocks.call.mockReset();
    const runningAuto = { ...stoppedStatus, state: "running" as const, failover_policy: "auto_fallback" as const };
    tauriMocks.call.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "set_tunnel_failover_policy") {
        return { ...runningAuto, failover_policy: args?.policy };
      }
      if (cmd === "select_tunnel_node") {
        return { ...runningAuto, failover_policy: "manual", channel_status: "manual", active_node: args?.node };
      }
      return runningAuto;
    });
    const mountedRunning = mountCard({ initialStatus: runningAuto });
    const listRunningEl = findElements(
      mountedRunning.getTree(),
      (el) => el.type === TunnelServersList,
    )[0];
    const runningSubtree = hookRuntime.pauseForRender(() =>
      TunnelServersList(listRunningEl.props as unknown as Parameters<typeof TunnelServersList>[0]),
    );
    const rowsRunning = findElements(
      runningSubtree,
      (el) => el.props["data-testid"] === "tunnel-server-row",
    );
    (rowsRunning[2].props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("set_tunnel_failover_policy", { policy: "manual" });
    expect(tauriMocks.call).toHaveBeenCalledWith("select_tunnel_node", { node: SAMPLE_NODES[2].name });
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
});
