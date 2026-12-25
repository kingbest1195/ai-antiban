import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { TunnelStatusDto } from "../../types/tunnel";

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
    rerender() {
      cursor = 0;
      currentRender?.();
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
      for (const s of slots) if (s.kind === "effect" && s.cleanup) s.cleanup();
      active = false;
      slots = [];
      cursor = 0;
      pendingEffects = [];
      currentRender = null;
    },
    useId(): string {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "id", value: `rc4-${idx}` });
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

import { openOsNetworkSettings } from "../../utils/api/sysproxy";
import { DEFAULT_MOCK_TUNNEL_STATUS } from "../../utils/api/tunnel";
import { CoreTunnelCard } from "./CoreTunnelCard";
import { TunnelStatusBanners } from "./TunnelStatusBanners";
import { humanizeTunnelError } from "./tunnelHelpers";
import { useCoreTunnelCard } from "./useCoreTunnelCard";
import { TUNNEL_CONFLICT_POLL_MS, useTunnelLiveStatus } from "./useTunnelLiveStatus";

function makeFullDegraded(over: Partial<TunnelStatusDto> = {}): TunnelStatusDto {
  return {
    ...DEFAULT_MOCK_TUNNEL_STATUS,
    state: "running",
    active_backend: "mixed_port_sidecar",
    tunnel_mode: "full_vpn_except_ru",
    tun_available: true,
    tun_elevated: false,
    profile_id: "p1",
    profile_name: "zVIP",
    active_node: "NL",
    ...over,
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
  if (el.props?.action) findElements(el.props.action, predicate, out);
  if (el.props?.children) findElements(el.props.children, predicate, out);
  return out;
}

async function flushAsync() {
  await Promise.resolve();
  await Promise.resolve();
}

describe("rc.4 Wave 1b UI/UX fixes", () => {
  const winListeners = new Map<string, Set<() => void>>();
  const docListeners = new Map<string, Set<() => void>>();
  let docVisibilityState: "visible" | "hidden" = "visible";

  beforeEach(() => {
    vi.useFakeTimers();
    winListeners.clear();
    docListeners.clear();
    docVisibilityState = "visible";
    vi.stubGlobal("window", {
      addEventListener: (ev: string, cb: () => void) => {
        if (!winListeners.has(ev)) winListeners.set(ev, new Set());
        winListeners.get(ev)!.add(cb);
      },
      removeEventListener: (ev: string, cb: () => void) => {
        winListeners.get(ev)?.delete(cb);
      },
    });
    vi.stubGlobal("document", {
      body: {},
      get visibilityState() {
        return docVisibilityState;
      },
      addEventListener: (ev: string, cb: () => void) => {
        if (!docListeners.has(ev)) docListeners.set(ev, new Set());
        docListeners.get(ev)!.add(cb);
      },
      removeEventListener: (ev: string, cb: () => void) => {
        docListeners.get(ev)?.delete(cb);
      },
    });
    tauriMocks.isTauri = true;
    tauriMocks.call.mockReset();
  });

  afterEach(() => {
    hookRuntime.unmount();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("1a: openOsNetworkSettings поддерживает опциональный pane и сохраняет zero-arg совместимость", async () => {
    tauriMocks.call.mockResolvedValue(undefined);
    await openOsNetworkSettings();
    expect(tauriMocks.call).toHaveBeenLastCalledWith("open_os_network_settings_cmd");

    await openOsNetworkSettings("extensions");
    expect(tauriMocks.call).toHaveBeenLastCalledWith("open_os_network_settings_cmd", { pane: "extensions" });

    await openOsNetworkSettings("vpn");
    expect(tauriMocks.call).toHaveBeenLastCalledWith("open_os_network_settings_cmd", { pane: "vpn" });
  });

  it("1b: баннеры вызывают extensions/vpn pane, скрыты на Windows, и ошибки invoke показываются inline + toast", async () => {
    tauriMocks.call.mockResolvedValue(undefined);
    const onToast = vi.fn();
    let tree: ReactElement | null = null;
    hookRuntime.mount(() => {
      tree = TunnelStatusBanners({
        status: makeFullDegraded({ third_party_vpn_conflict: "V2BOX Pro" }),
        osPlatform: "macos",
        retrying: false,
        onRetryTunnel: vi.fn(),
        onToast,
      });
    });

    const extBtn = findElements(tree, (el) => el.props["data-testid"] === "core-tunnel-open-os-settings-btn")[0];
    const vpnBtn = findElements(tree, (el) => el.props["data-testid"] === "core-tunnel-open-vpn-settings-btn")[0];
    expect(extBtn).toBeDefined();
    expect(vpnBtn).toBeDefined();

    (extBtn.props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("open_os_network_settings_cmd", { pane: "extensions" });

    (vpnBtn.props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("open_os_network_settings_cmd", { pane: "vpn" });

    tauriMocks.call.mockRejectedValueOnce(new Error("settings open failed"));
    (vpnBtn.props.onClick as () => void)();
    await flushAsync();
    expect(onToast).toHaveBeenCalledWith("Настройки macOS", "settings open failed", "error");
    const errHtml = hookRuntime.pauseForRender(() => renderToStaticMarkup(tree!));
    expect(errHtml).toContain('data-testid="core-tunnel-os-settings-error"');
    expect(errHtml).toContain("settings open failed");

    const winHtml = renderToStaticMarkup(
      createElement(TunnelStatusBanners, {
        status: makeFullDegraded({ third_party_vpn_conflict: "V2BOX Pro" }),
        osPlatform: "windows",
        retrying: false,
        onRetryTunnel: vi.fn(),
      }),
    );
    expect(winHtml).not.toContain("core-tunnel-open-os-settings-btn");
    expect(winHtml).toContain("core-tunnel-open-vpn-settings-btn");
    expect(winHtml).toContain("Открыть VPN в Windows");
    expect(winHtml).toContain("Повторить (с правами)");
    expect(winHtml).not.toContain("macOS");
  });

  it("1c: humanizeTunnelError и CoreTunnelCard гуманизируют и не дублируют sysext / NetworkExtension ошибки", () => {
    const sysextErrors = [
      "sysext_activation_failed: extension category returned error 9",
      "Error Domain=NetworkExtensionErrorDomain Code=1 NEMachServiceName missing",
      "OSSystemExtensionError: extension failed to validate signature",
    ];
    for (const raw of sysextErrors) {
      const msg = humanizeTunnelError(raw);
      expect(msg).not.toContain("extension category returned error");
      expect(msg).not.toContain("sysext_activation_failed");
      expect(msg).not.toContain("NetworkExtensionErrorDomain");
      expect(msg).not.toContain("NEMachServiceName");
      expect(msg).toContain("Настройки macOS");

      const html = renderToStaticMarkup(
        createElement(CoreTunnelCard, {
          initialStatus: makeFullDegraded({ last_error: raw }),
          osPlatform: "macos",
        }),
      );
      expect(html).toContain('data-testid="core-tunnel-degraded-banner"');
      expect(html).not.toContain('data-testid="core-tunnel-last-error"');
      expect(html).not.toContain("extension category returned error");
      expect(html).not.toContain("NEMachServiceName");
    }
  });

  it("3: useCoreTunnelCard и useTunnelLiveStatus обновляют getTunnelStatus при переключении вкладки, фокусе, visibilitychange и 5с-поллинге", async () => {
    let liveStatus = makeFullDegraded({ third_party_vpn_conflict: null });
    tauriMocks.call.mockImplementation(async (cmd: string) => {
      if (cmd === "get_tunnel_status") return liveStatus;
      return liveStatus;
    });

    let visible = false;
    let ctrl!: ReturnType<typeof useCoreTunnelCard>;
    hookRuntime.mount(() => {
      ctrl = useCoreTunnelCard({ visible, paused: false });
    });
    await flushAsync();
    expect(tauriMocks.call).not.toHaveBeenCalledWith("get_tunnel_status");

    // Переключение на вкладку Connect (visible = true) сразу вызывает getTunnelStatus и подхватывает V2BOX Pro
    liveStatus = makeFullDegraded({ third_party_vpn_conflict: "V2BOX Pro" });
    visible = true;
    hookRuntime.rerender();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("get_tunnel_status");
    expect(ctrl.status.third_party_vpn_conflict).toBe("V2BOX Pro");

    // Через 5000ms поллинг подхватывает отключение V2BOX Pro
    liveStatus = makeFullDegraded({ third_party_vpn_conflict: null });
    vi.advanceTimersByTime(TUNNEL_CONFLICT_POLL_MS);
    await flushAsync();
    expect(ctrl.status.third_party_vpn_conflict).toBeNull();

    // При скрытии окна (hidden) поллинг останавливается, при возвращении (visible) — сразу обновляется
    const callsBeforeHide = tauriMocks.call.mock.calls.length;
    docVisibilityState = "hidden";
    for (const cb of docListeners.get("visibilitychange") ?? []) cb();
    vi.advanceTimersByTime(TUNNEL_CONFLICT_POLL_MS * 2);
    await flushAsync();
    expect(tauriMocks.call.mock.calls.length).toBe(callsBeforeHide);

    liveStatus = makeFullDegraded({ third_party_vpn_conflict: "V2BOX Pro" });
    docVisibilityState = "visible";
    for (const cb of docListeners.get("visibilitychange") ?? []) cb();
    await flushAsync();
    expect(ctrl.status.third_party_vpn_conflict).toBe("V2BOX Pro");

    // focus окна также обновляет статус
    const callsBeforeFocus = tauriMocks.call.mock.calls.length;
    for (const cb of winListeners.get("focus") ?? []) cb();
    await flushAsync();
    expect(tauriMocks.call.mock.calls.length).toBeGreaterThan(callsBeforeFocus);

    // useTunnelLiveStatus реагирует на смену refreshKey (смена section) и чистит интервал при unmount
    hookRuntime.unmount();
    tauriMocks.call.mockClear();
    let section = "overview";
    let shellTunnel: TunnelStatusDto | null = null;
    hookRuntime.mount(() => {
      shellTunnel = useTunnelLiveStatus({ refreshKey: section });
    });
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledTimes(1);

    section = "connect";
    hookRuntime.rerender();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledTimes(2);
    expect((shellTunnel as TunnelStatusDto | null)?.third_party_vpn_conflict).toBe("V2BOX Pro");

    const callsBeforeUnmount = tauriMocks.call.mock.calls.length;
    hookRuntime.unmount();
    vi.advanceTimersByTime(TUNNEL_CONFLICT_POLL_MS * 2);
    await flushAsync();
    expect(tauriMocks.call.mock.calls.length).toBe(callsBeforeUnmount);
  });
});
