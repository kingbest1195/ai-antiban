import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ImportedTunnelProfileDto, TunnelStatusDto } from "../../types/tunnel";
import { KeyInputSmartHint } from "../connect/KeyInputSmartHint";
import { classifyConnectInput, detectTunnelSmartInput } from "../connect/keyInputDetection";

const tauriMocks = vi.hoisted(() => ({
  isTauri: false,
  call: vi.fn(),
  listeners: new Map<string, Set<(event: { payload: unknown }) => void>>(),
  unlistenSpies: [] as Array<ReturnType<typeof vi.fn>>,
}));

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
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
    useRef<T>(init: T): { current: T } {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: init } });
      return (slots[idx] as Extract<Slot, { kind: "ref" }>).value as { current: T };
    },
    useCallback<T extends (...args: never[]) => unknown>(fn: T): T {
      return fn;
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
      hookRuntime.isActive() ? hookRuntime.useCallback(fn) : actual.useCallback(fn, deps as never)) as typeof actual.useCallback,
    useState: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useState(init) : actual.useState(init)) as typeof actual.useState,
    useEffect: ((fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps)) as typeof actual.useEffect,
  };
});

vi.mock("react-dom", async () => {
  const actual = await vi.importActual<typeof import("react-dom")>("react-dom");
  return {
    ...actual,
    createPortal: ((node: unknown) => node) as typeof actual.createPortal,
  };
});

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: () => tauriMocks.isTauri,
  invoke: (cmd: string, args?: Record<string, unknown>) =>
    args === undefined ? tauriMocks.call(cmd) : tauriMocks.call(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: async (event: string, cb: (ev: { payload: unknown }) => void) => {
    let set = tauriMocks.listeners.get(event);
    if (!set) { set = new Set(); tauriMocks.listeners.set(event, set); }
    set.add(cb);
    const unlisten = vi.fn(() => { set?.delete(cb); });
    tauriMocks.unlistenSpies.push(unlisten);
    return unlisten;
  },
}));

import {
  DEFAULT_MOCK_TUNNEL_STATUS, getTunnelStatus, importTunnelProfile, parseStrictPinConflict,
  resetAiTunnelConnections, resetMockTunnelState, setMockTunnelStatus, setTunnelMode,
  setTunnelTransportMode, startTunnel, stopTunnel,
} from "../../utils/api/tunnel";
import { StrictPinConflictModal } from "../connect/StrictPinConflictModal";
import { UnifiedServerLibrary } from "../connect/UnifiedServerLibrary";
import { CoreTunnelCard, CoreTunnelHero, type CoreTunnelCardProps } from "./CoreTunnelCard";
import { TunnelModeSelector } from "./TunnelModeSelector";
import { TunnelQuarantineSurface } from "./TunnelQuarantineSurface";
import { TunnelRouteControls } from "./TunnelRouteControls";
import { TunnelTransportBox } from "./TunnelTransportBox";
import { humanizeTunnelError } from "./tunnelHelpers";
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
  if (el.props?.action) findElements(el.props.action, predicate, out);
  if (el.props?.footer) findElements(el.props.footer, predicate, out);
  if (el.props?.children) findElements(el.props.children, predicate, out);
  return out;
}

function mountUnified(props: CoreTunnelCardProps = {}) {
  let ctrl!: ReturnType<typeof useCoreTunnelCard>;
  let heroTree: ReactElement | null = null;
  let libTree: ReactElement | null = null;
  hookRuntime.mount(() => {
    ctrl = useCoreTunnelCard(props);
    heroTree = CoreTunnelHero({
      c: ctrl,
      routes: props.routes,
      upstream: props.upstream,
      hideIpMode: props.hideIpMode,
      onTogglePrimaryRoute: props.onTogglePrimaryRoute,
      isUsingExternalVpn: props.isUsingExternalVpn,
      osPlatform: props.osPlatform,
    });
    libTree = UnifiedServerLibrary({
      c: ctrl,
      routes: props.routes ?? [],
      upstream: props.upstream ?? null,
      hideIpMode: Boolean(props.hideIpMode),
      isUsingExternalVpn: Boolean(props.isUsingExternalVpn),
      switchingToUserVpn: false,
      testingId: null,
      refreshingId: null,
      togglingId: null,
      deletingId: null,
      hasTargetSupport: Boolean(props.onSubmitRouteOrPro),
      onSwitchToUserVpn: props.onSwitchToUserVpn ?? vi.fn(),
      onSelectLegacyRoute: vi.fn(),
      onTestRoute: vi.fn(),
      onRefreshSubscription: vi.fn(),
      onRemoveRoute: vi.fn(),
      onLegacyToggle: vi.fn(),
      onLegacyDisconnect: vi.fn(),
    });
  });
  return {
    getCtrl: () => ctrl,
    getHeroTree: () => heroTree,
    getLibTree: () => libTree,
    heroHtml: () => (heroTree ? hookRuntime.pauseForRender(() => renderToStaticMarkup(heroTree)) : ""),
    libHtml: () => (libTree ? hookRuntime.pauseForRender(() => renderToStaticMarkup(libTree)) : ""),
  };
}

async function flushAsync() { await new Promise((resolve) => setTimeout(resolve, 0)); }

const FORBIDDEN_JARGON = [/\bReality\b/i, /\bXHTTP\b/i, /\bWintun\b/i, /\bUTUN\b/i, /\bmihomo\b/i, /\bSidecar\b/i, /\bJSON\b/i, /\bYAML\b/i, /\bFakeIP\b/i];

describe("CoreTunnelCard, StrictPinConflict & tunnel API", () => {
  beforeEach(() => {
    vi.stubGlobal("window", {});
    vi.stubGlobal("document", { body: {} });
    tauriMocks.isTauri = false;
    tauriMocks.call.mockReset();
    tauriMocks.listeners.clear();
    tauriMocks.unlistenSpies = [];
    resetMockTunnelState();
  });

  afterEach(() => { hookRuntime.unmount(); vi.unstubAllGlobals(); });

  it("переключатель режима вызывает set_tunnel_mode и рендерит простые подписи с бейджем «Рекомендуем»", async () => {
    tauriMocks.isTauri = true;
    const base = makeStatus({ state: "running", channel_status: "primary", tunnel_mode: "smart_ai_tunnel", active_node: "NL · Амстердам", available_nodes: ["NL · Амстердам"] });
    tauriMocks.call.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_tunnel_status") return base;
      if (cmd === "set_tunnel_mode") return { ...base, tunnel_mode: args?.mode };
      return base;
    });

    const onStatusChange = vi.fn();
    const mounted = mountUnified({ initialStatus: base, onStatusChange });
    const html = mounted.heroHtml();
    expect(html).toContain("Что пускать через подключение");
    expect(html).toContain("Покрыть только ИИ");
    expect(html).toContain("Рекомендуем");
    expect(html).toContain("Покрыть весь интернет");
    expect(html).toContain("Подключено");
    expect(html).toContain("Отключить");

    const modeSelector = findElements(mounted.getHeroTree(), (el) => el.type === TunnelModeSelector)[0];
    (modeSelector.props.onSelect as (m: string) => void)("full_vpn_except_ru");
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("set_tunnel_mode", { mode: "full_vpn_except_ru" });
    expect(onStatusChange).toHaveBeenLastCalledWith(expect.objectContaining({ tunnel_mode: "full_vpn_except_ru" }));
  });

  it("Hero работает и для legacy-маршрутов Заставы (1 главная кнопка «Подключить»/«Отключить»)", async () => {
    const onTogglePrimaryRoute = vi.fn();
    const legacyRoute = {
      id: "zst_1", label: "Швеция · VPN Заставы", country: "SE", exit_ip: "70.34.208.239",
      enabled: false, added_at: 1, entries: [], status: "active" as const,
      is_default: true, bound_providers: [], is_profile_route: false,
      health: { reachable: true, latency_ms: 95, checked_at: 1 },
    };
    const mounted = mountUnified({ initialStatus: makeStatus(), routes: [legacyRoute], onTogglePrimaryRoute });
    const html = mounted.heroHtml();
    expect(html).toContain("Швеция · VPN Заставы");
    expect(html).toContain("VPN Заставы");
    expect(html).toContain("95 мс");
    expect(html).toContain("Готово");
    expect(html).toContain("Подключить");

    const btn = findElements(mounted.getHeroTree(), (el) => el.props["data-testid"] === "core-tunnel-toggle-btn")[0];
    (btn.props.onClick as () => void)();
    await flushAsync();
    expect(onTogglePrimaryRoute).toHaveBeenCalledWith("zst_1", true);
  });

  it("единое окно импорта в UnifiedServerLibrary: happ://crypt*, https://, route_or_pro и буфер обмена", async () => {
    tauriMocks.isTauri = true;
    const importedDto: ImportedTunnelProfileDto = {
      id: "prof-1", name: "Мой ИИ-профиль", source_kind: "clash_yaml",
      node_count: 3, has_outline_prefix: true, protocols_summary: "VLESS", error_code: null,
    };
    const runningAfterImport = makeStatus({
      state: "running", channel_status: "primary", profile_id: "prof-1",
      profile_name: "Мой ИИ-профиль", node_count: 3, available_nodes: ["Сервер 1", "Сервер 2", "Сервер 3"],
    });
    tauriMocks.call.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_tunnel_status") return runningAfterImport;
      if (cmd === "import_tunnel_profile") {
        if (String(args?.raw ?? "").startsWith("happ://crypt")) throw new Error("PROPRIETARY_HAPP: locked");
        return importedDto;
      }
      return runningAfterImport;
    });

    const onSwitchToUserVpn = vi.fn();
    const onSubmitRouteOrPro = vi.fn(async () => ({ ok: true }));
    const mounted = mountUnified({ initialStatus: makeStatus(), onSwitchToUserVpn, onSubmitRouteOrPro });

    const setInput = (val: string) => {
      const input = findElements(mounted.getLibTree(), (el) => el.type === "input")[0];
      (input.props.onChange as (e: { target: { value: string } }) => void)({ target: { value: val } });
    };
    const clickAdd = async () => {
      const btn = findElements(mounted.getLibTree(), (el) => el.props["data-testid"] === "core-tunnel-import-btn")[0];
      (btn.props.onClick as () => void)();
      await flushAsync();
    };

    // 1. Live happ://crypt5
    setInput("happ://crypt5/opaque");
    expect(mounted.libHtml()).toContain('data-testid="core-tunnel-happ-hint"');
    const switchBtn = findElements(mounted.getLibTree(), (el) => el.props["data-testid"] === "core-tunnel-happ-switch-btn")[0];
    (switchBtn.props.onClick as () => void)();
    expect(onSwitchToUserVpn).toHaveBeenCalledTimes(1);

    // 2. https:// subscription
    setInput("https://example.com/sub");
    expect(mounted.libHtml()).toContain('data-testid="core-tunnel-micro-hint"');
    await clickAdd();
    expect(tauriMocks.call).toHaveBeenCalledWith("import_tunnel_profile", { raw: "https://example.com/sub" });
    expect(mounted.heroHtml()).toContain("Маскировка от блокировок");

    // 3. route_or_pro target selector
    setInput("1.2.3.4:1080:user:pass");
    const claudeBtn = findElements(mounted.getLibTree(), (el) => el.type === "button" && el.props.role === "radio" && el.props.children === "Claude")[0];
    (claudeBtn.props.onClick as () => void)();
    await clickAdd();
    expect(onSubmitRouteOrPro).toHaveBeenCalledWith("1.2.3.4:1080:user:pass", "anthropic");

    // 4. Paste button clipboard fallback
    vi.stubGlobal("navigator", { clipboard: { readText: vi.fn(async () => { throw new Error("denied"); }) } });
    const pasteBtn = findElements(mounted.getLibTree(), (el) => el.props["data-testid"] === "core-tunnel-paste-btn")[0];
    (pasteBtn.props.onClick as () => void)();
    await flushAsync();
    expect(mounted.libHtml()).toContain('data-testid="core-tunnel-clipboard-hint"');
  });

  it("Decision A2: STRICT_PIN_CONFLICT открывает модалку 1-клик обновления IP и никогда не показывает raw English ошибку", async () => {
    const conflictJson = JSON.stringify({
      pinned_ip: "70.34.208.239",
      pinned_country: "SE",
      target_name: "Личный VLESS США",
      target_exit_ip: "104.244.72.19",
    });
    expect(parseStrictPinConflict(new Error(`STRICT_PIN_CONFLICT:${conflictJson}`))).toEqual({
      pinned_ip: "70.34.208.239",
      pinned_country: "SE",
      target_name: "Личный VLESS США",
      target_exit_ip: "104.244.72.19",
    });
    expect(humanizeTunnelError("fail-closed guard active for SE")).not.toContain("fail-closed guard active");

    tauriMocks.isTauri = true;
    const base = makeStatus({
      state: "stopped", profile_id: "p1", profile_name: "США",
      active_node: "Личный VLESS США", available_nodes: ["Личный VLESS США"],
    });
    tauriMocks.call.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "start_tunnel") {
        if (!args?.allowRepin) throw new Error(`STRICT_PIN_CONFLICT:${conflictJson}`);
        return { ...base, state: "running", channel_status: "manual" };
      }
      return base;
    });

    const onToast = vi.fn();
    const mounted = mountUnified({ initialStatus: base, onToast });
    const startBtn = findElements(mounted.getHeroTree(), (el) => el.props["data-testid"] === "core-tunnel-toggle-btn")[0];
    (startBtn.props.onClick as () => void)();
    await flushAsync();

    expect(mounted.getCtrl().pinConflict?.pinned_ip).toBe("70.34.208.239");
    expect(mounted.heroHtml()).not.toContain("STRICT_PIN_CONFLICT");

    const modalEl = findElements(mounted.getHeroTree(), (el) => el.type === StrictPinConflictModal)[0];
    const modalHtml = hookRuntime.pauseForRender(() => renderToStaticMarkup(modalEl));
    expect(modalHtml).toContain("Обновить закреплённый IP для защиты аккаунта?");
    expect(modalHtml).toContain("70.34.208.239");
    expect(modalHtml).toContain("Швеция (SE)");
    expect(modalHtml).toContain("Личный VLESS США");
    expect(modalHtml).toContain("Обновить и подключить");
    expect(modalHtml).toContain("Отмена");

    (modalEl.props.onConfirm as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("start_tunnel", { allowRepin: true });
    expect(mounted.getCtrl().pinConflict).toBeNull();
    expect(mounted.getCtrl().status.state).toBe("running");
  });

  it("state === quarantined показывает карантин, TunnelChannelPill и No-Jargon UX Gate проходят", async () => {
    tauriMocks.isTauri = true;
    const quarantined = makeStatus({ state: "quarantined", integrity_error: "mihomo missing", fail_closed_active: true });
    const compat = makeStatus({ state: "stopped", active_backend: "pac_compat", transport_mode: "pac_compat" });
    tauriMocks.call.mockImplementation(async (cmd: string) =>
      cmd === "set_tunnel_transport_mode" ? compat : quarantined,
    );
    const mounted = mountUnified({ initialStatus: quarantined });
    expect(mounted.heroHtml()).toContain('data-testid="core-tunnel-quarantine-card"');
    const qEl = findElements(mounted.getHeroTree(), (el) => el.type === TunnelQuarantineSurface)[0];
    (qEl.props.onFallbackCompat as () => void)();
    await flushAsync();
    expect(mounted.heroHtml()).toContain('data-testid="core-tunnel-card"');

    for (const [channel_status, expected] of [
      ["primary", "Основной сервер"],
      ["backup_stable", "Запасной сервер"],
      ["manual", "Выбран вручную"],
    ] as const) {
      const html = renderToStaticMarkup(
        createElement(CoreTunnelCard, { initialStatus: makeStatus({ state: "running", channel_status }) }),
      );
      expect(html).toContain(expected);
      for (const re of FORBIDDEN_JARGON) expect(html).not.toMatch(re);
      expect(html).toContain('aria-expanded="false"');
      expect(html).toContain("Для опытных");
    }
  });

  it("распознавание форматов, TunnelRouteControls, TunnelTransportBox, macOS UI-гейт и mock API", async () => {
    expect(detectTunnelSmartInput("happ://crypt5/abc").kind).toBe("happ_encrypted");
    expect(classifyConnectInput("happ://crypt123456")).toBe("full_vpn_sub");
    expect(detectTunnelSmartInput("happ://add/https://ex.com/sub").kind).toBe("happ_open");
    expect(detectTunnelSmartInput("vless://uuid@1.2.3.4:443#test").handler).toBe("tunnel");
    const smartHintHtml = renderToStaticMarkup(
      createElement(KeyInputSmartHint, { inputKind: "full_vpn_sub", onSwitchToUserVpn: vi.fn() }),
    );
    expect(smartHintHtml).not.toContain("из Варианта 1");

    const singleHtml = renderToStaticMarkup(createElement(TunnelRouteControls, {
      hasProfile: true, profileName: "Нидерланды", failoverPolicy: "manual",
      availableNodes: ["Нидерланды · NL"], activeNode: "Нидерланды · NL",
      isRunning: true, busyFailover: false, busyNode: false, onChangeFailover: vi.fn(),
    }));
    expect(singleHtml).toContain("Сервер: Нидерланды · NL · фиксированный IP без прыжков");

    const macBox = renderToStaticMarkup(createElement(TunnelTransportBox, {
      transportMode: "auto", tunAvailable: true, tunElevated: false, platform: "macos",
      resetting: false, onChangeTransport: vi.fn(), onResetConnections: vi.fn(), supportDisclosure: null,
    }));
    expect(macBox).toContain("Системный режим macOS доступен");

    const gatedTree = TunnelModeSelector({
      value: "smart_ai_tunnel", disabled: false, tunAvailable: false, osPlatform: "macos", signingGateReason: null, onSelect: vi.fn(),
    });
    expect(renderToStaticMarkup(gatedTree)).toContain("Скоро");

    const onSelectProxyOnly = vi.fn();
    const proxyOnlyTree = TunnelModeSelector({
      value: "full_vpn_except_ru",
      disabled: false,
      tunAvailable: true,
      proxyOnlyGated: true,
      osPlatform: "windows",
      signingGateReason: null,
      onSelect: onSelectProxyOnly,
    });
    const proxyOnlyHtml = renderToStaticMarkup(proxyOnlyTree);
    expect(proxyOnlyHtml).toContain("Нужен VPN-ключ");
    expect(proxyOnlyHtml).toContain('data-testid="tunnel-mode-proxy-only-banner"');
    expect(proxyOnlyHtml).toContain("2ip");
    expect(proxyOnlyHtml).toContain("Codex Desktop");
    expect(proxyOnlyHtml).toContain("VLESS");
    const fullBtn = findElements(proxyOnlyTree, (el) => el.props["data-tunnel-mode"] === "full_vpn_except_ru")[0];
    expect(fullBtn.props.disabled).toBe(true);
    expect(fullBtn.props["aria-disabled"]).toBe("true");
    (fullBtn.props.onClick as () => void)();
    expect(onSelectProxyOnly).not.toHaveBeenCalled();

    tauriMocks.isTauri = false;
    resetMockTunnelState();
    const imported = await importTunnelProfile("ss://Y2hhY2hh@1.2.3.4:443?prefix=%16%03#Outline");
    expect(imported.has_outline_prefix).toBe(true);
    expect((await getTunnelStatus()).node_count).toBe(1);
    expect((await setTunnelMode("full_vpn_except_ru")).tunnel_mode).toBe("full_vpn_except_ru");
    expect((await setTunnelTransportMode("pac_compat")).active_backend).toBe("pac_compat");
    setMockTunnelStatus({ state: "running", available_nodes: ["A", "B"] });
    expect(await resetAiTunnelConnections()).toBe(2);
    expect((await stopTunnel()).state).toBe("stopped");
    expect((await startTunnel()).state).toBe("running");
  });

  it("Wave 3B: handleModeSelect/handleTransportChange используют humanizeTunnelError, а useTunnelLiveSync сбрасывает actionError при здоровом статусе", async () => {
    tauriMocks.isTauri = true;
    let statusReply = makeStatus({
      state: "stopped",
      tunnel_mode: "smart_ai_tunnel",
      profile_id: "p1",
      profile_name: "NL",
      active_node: "NL-1",
      available_nodes: ["NL-1"],
    });
    tauriMocks.call.mockImplementation(async (cmd: string) => {
      if (cmd === "get_tunnel_status") return statusReply;
      if (cmd === "set_tunnel_mode") throw new Error("timed out waiting for tunnel");
      if (cmd === "set_tunnel_transport_mode") throw new Error("UAC elevation declined");
      if (cmd === "start_tunnel") throw new Error("STRICT_PIN_CONFLICT: bad");
      return statusReply;
    });

    const onToast = vi.fn();
    const mounted = mountUnified({ initialStatus: statusReply, onToast });
    await flushAsync();

    // 1. Mode select error must NOT say "Не удалось распознать профиль"
    await mounted.getCtrl().handleModeSelect("full_vpn_except_ru");
    expect(onToast).toHaveBeenLastCalledWith(
      expect.any(String),
      expect.not.stringContaining("Не удалось распознать профиль"),
      "error",
      undefined,
      expect.stringMatching(/^tunnel-error:/),
    );
    expect(onToast.mock.calls[onToast.mock.calls.length - 1]?.[1]).toContain("дождаться ответа системного туннеля");

    // 2. Transport change error must NOT say "Не удалось распознать профиль"
    await mounted.getCtrl().handleTransportChange("pac_compat");
    expect(onToast).toHaveBeenLastCalledWith(
      expect.any(String),
      expect.not.stringContaining("Не удалось распознать профиль"),
      "error",
      undefined,
      expect.stringMatching(/^tunnel-error:/),
    );
    expect(onToast.mock.calls[onToast.mock.calls.length - 1]?.[1]).toContain("UAC");

    // 3. Set actionError, then trigger healthy status refresh via window focus event
    const focusHandlers: Array<() => void> = [];
    vi.stubGlobal("window", {
      addEventListener: (ev: string, fn: () => void) => {
        if (ev === "focus") focusHandlers.push(fn);
      },
      removeEventListener: () => {},
    });
    const mounted2 = mountUnified({
      initialStatus: makeStatus({
        state: "running",
        active_backend: "mixed_port_sidecar",
        tun_elevated: false,
        tunnel_mode: "full_vpn_except_ru",
        last_error: "timed out",
      }),
      onToast,
    });
    await flushAsync();
    await mounted2.getCtrl().handleRetryTunnel();
    expect(mounted2.getCtrl().actionError).toBeTruthy();

    statusReply = makeStatus({
      state: "running",
      active_backend: "tun_gated",
      tun_elevated: true,
      tunnel_mode: "full_vpn_except_ru",
      last_error: null,
      profile_id: "p1",
      profile_name: "NL",
      active_node: "NL-1",
      available_nodes: ["NL-1"],
    });
    expect(focusHandlers.length).toBeGreaterThan(0);
    focusHandlers[focusHandlers.length - 1]();
    await flushAsync();
    expect(mounted2.getCtrl().actionError).toBeNull();
  });

  it("L1B: humanizeTunnelError переводит code signature invalid, а DEGRADED_BANNER_COVERED_ERROR_RE матчит эту ошибку", async () => {
    const { humanizeTunnelError } = await import("./tunnelHelpers");
    const { DEGRADED_BANNER_COVERED_ERROR_RE } = await import("./CoreTunnelCard");
    const msg = humanizeTunnelError("OSSystemExtensionError: code signature invalid");
    expect(msg).toContain("Системное расширение macOS не прошло проверку подписи");
    expect(msg).toContain("локальный шлюз для ИИ");
    expect(DEGRADED_BANNER_COVERED_ERROR_RE.test("code signature invalid")).toBe(true);
    expect(DEGRADED_BANNER_COVERED_ERROR_RE.test("signature invalid")).toBe(true);
    expect(DEGRADED_BANNER_COVERED_ERROR_RE.test(msg)).toBe(true);
  });

  it("RC1B: humanizeTunnelError локализует fail-closed ошибки cooldown/guard и strict IP pinning", () => {
    expect(humanizeTunnelError("ip-change cooldown or network guard block is active")).toBe(
      "Активна пауза безопасности после смены сети. Повторите подключение или снимите паузу на Обзоре.",
    );
    expect(humanizeTunnelError("strict IP pinning constraint blocks tunnel activation")).toBe(
      "Строгое закрепление IP заблокировало запуск. Выберите закреплённый сервер или подтвердите смену IP.",
    );
  });
});
