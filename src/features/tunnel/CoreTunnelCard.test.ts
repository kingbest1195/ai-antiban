import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { tunnel as tunnelCopy } from "../../shared/copy/ru";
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
      if (idx >= slots.length) slots.push({ kind: "id", value: `zt-${idx}` });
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
  DEFAULT_MOCK_TUNNEL_STATUS, getTunnelStatus, importTunnelProfile, resetAiTunnelConnections,
  resetMockTunnelState, setMockTunnelStatus, setTunnelMode, setTunnelTransportMode,
  startTunnel, stopTunnel,
} from "../../utils/api/tunnel";
import { CoreTunnelCard, type CoreTunnelCardProps } from "./CoreTunnelCard";
import { TunnelModeSelector } from "./TunnelModeSelector";
import { TunnelQuarantineSurface } from "./TunnelQuarantineSurface";
import { TunnelRouteControls } from "./TunnelRouteControls";
import { TunnelTransportBox } from "./TunnelTransportBox";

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

async function flushAsync() { await new Promise((resolve) => setTimeout(resolve, 0)); }

function serializeStrings(val: unknown): string {
  if (typeof val === "string") return val;
  if (typeof val === "function") return String(val);
  if (Array.isArray(val)) return val.map(serializeStrings).join("\n");
  if (val && typeof val === "object") return Object.values(val).map(serializeStrings).join("\n");
  return "";
}

const FORBIDDEN_JARGON = [/\bReality\b/i, /\bXHTTP\b/i, /\bWintun\b/i, /\bUTUN\b/i, /\bmihomo\b/i, /\bSidecar\b/i, /\bJSON\b/i, /\bYAML\b/i, /\bFakeIP\b/i];

describe("CoreTunnelCard & tunnel API", () => {
  beforeEach(() => {
    vi.stubGlobal("window", {});
    tauriMocks.isTauri = false;
    tauriMocks.call.mockReset();
    tauriMocks.listeners.clear();
    tauriMocks.unlistenSpies = [];
    resetMockTunnelState();
  });

  afterEach(() => { hookRuntime.unmount(); vi.unstubAllGlobals(); });

  it("переключатель режима вызывает set_tunnel_mode и рендерит простые подписи с бейджем «Рекомендуем»", async () => {
    tauriMocks.isTauri = true;
    const base = makeStatus({ state: "running", channel_status: "primary", tunnel_mode: "smart_ai_tunnel" });
    tauriMocks.call.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_tunnel_status") return base;
      if (cmd === "set_tunnel_mode") return { ...base, tunnel_mode: args?.mode };
      return base;
    });

    const onStatusChange = vi.fn();
    const mounted = mountCard({ initialStatus: base, onStatusChange });
    const html = mounted.html();
    expect(html).toContain("Что пускать через подключение");
    expect(html).toContain("Покрыть только ИИ");
    expect(html).toContain("Рекомендуем");
    expect(html).toContain("Покрыть весь интернет");

    const modeSelector = findElements(mounted.getTree(), (el) => el.type === TunnelModeSelector)[0];
    (modeSelector.props.onSelect as (m: string) => void)("full_vpn_except_ru");
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("set_tunnel_mode", { mode: "full_vpn_except_ru" });
    expect(onStatusChange).toHaveBeenLastCalledWith(expect.objectContaining({ tunnel_mode: "full_vpn_except_ru" }));

    const updatedSelector = findElements(mounted.getTree(), (el) => el.type === TunnelModeSelector)[0];
    (updatedSelector.props.onSelect as (m: string) => void)("smart_ai_tunnel");
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("set_tunnel_mode", { mode: "smart_ai_tunnel" });
  });

  it("пустой профиль скрывает TunnelChannelPill и верхнюю кнопку «Подключить», а клик «Подключить ключ» показывает мягкую подсказку без красной ошибки", async () => {
    const onSwitchToUserVpn = vi.fn();
    const mounted = mountCard({ initialStatus: makeStatus(), onSwitchToUserVpn });
    const initialHtml = mounted.html();

    expect(initialHtml).toContain("Подключение");
    expect(initialHtml).toContain("Подключить ключ");
    expect(initialHtml).not.toContain("Канал не активен");
    expect(initialHtml).not.toContain('data-testid="core-tunnel-channel-badge"');
    expect(initialHtml).not.toContain('data-testid="core-tunnel-toggle-btn"');
    expect(initialHtml).not.toContain('data-testid="core-tunnel-route-controls"');
    expect(initialHtml).not.toContain('data-testid="core-tunnel-single-server"');

    const pasteBtn = findElements(mounted.getTree(), (el) => el.props["data-testid"] === "core-tunnel-paste-btn")[0];
    expect(pasteBtn.props.size).toBeUndefined();

    const importBtn = findElements(mounted.getTree(), (el) => el.props["data-testid"] === "core-tunnel-import-btn")[0];
    expect(importBtn.props.variant).toBe("primary");
    (importBtn.props.onClick as () => void)();
    await flushAsync();

    const afterHtml = mounted.html();
    expect(afterHtml).toContain('data-testid="core-tunnel-soft-prompt"');
    expect(afterHtml).toContain(tunnelCopy.import.emptyPrompt);
    expect(afterHtml).not.toContain("в поле ниже");
    expect(afterHtml).not.toContain('data-testid="core-tunnel-last-error"');
    expect(afterHtml).not.toContain('data-testid="core-tunnel-import-error"');
  });

  it("единое окно импорта: happ://crypt* (live и PROPRIETARY_HAPP:), буфер обмена, https:// и Заменить ключ", async () => {
    tauriMocks.isTauri = true;
    const importedDto: ImportedTunnelProfileDto = {
      id: "prof-1",
      name: "Мой ИИ-профиль",
      source_kind: "clash_yaml",
      node_count: 3,
      has_outline_prefix: true,
      protocols_summary: "VLESS+Reality+XHTTP",
      error_code: null,
    };
    const runningAfterImport = makeStatus({
      state: "running",
      channel_status: "primary",
      profile_id: "prof-1",
      profile_name: "Мой ИИ-профиль",
      node_count: 3,
      available_nodes: ["Сервер 1", "Сервер 2", "Сервер 3"],
    });

    tauriMocks.call.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_tunnel_status") return runningAfterImport;
      if (cmd === "import_tunnel_profile") {
        const raw = String(args?.raw ?? "");
        if (raw.startsWith("happ://crypt")) {
          throw new Error("PROPRIETARY_HAPP: encrypted blob");
        }
        return importedDto;
      }
      return runningAfterImport;
    });

    const onToast = vi.fn();
    const onSwitchToUserVpn = vi.fn();
    const mounted = mountCard({ initialStatus: makeStatus(), onToast, onSwitchToUserVpn });

    const setInputValue = (val: string) => {
      const input = findElements(mounted.getTree(), (el) => el.type === "input")[0];
      (input.props.onChange as (e: { target: { value: string } }) => void)({ target: { value: val } });
    };
    const clickImport = async () => {
      const btn = findElements(
        mounted.getTree(),
        (el) => el.props["data-testid"] === "core-tunnel-import-btn",
      )[0];
      (btn.props.onClick as () => void)();
      await flushAsync();
    };

    // 1. Live happ://crypt5 -> спокойная 2-строчная подсказка + кнопка «Работать поверх моего VPN»
    setInputValue("happ://crypt5/opaque");
    const happHtml = mounted.html();
    expect(happHtml).toContain('data-testid="core-tunnel-happ-hint"');
    expect(happHtml).toContain(tunnelCopy.import.happEncryptedTitle);
    expect(happHtml).toContain(tunnelCopy.import.happSwitchBtn);
    const switchBtn = findElements(
      mounted.getTree(),
      (el) => el.props["data-testid"] === "core-tunnel-happ-switch-btn",
    )[0];
    (switchBtn.props.onClick as () => void)();
    await flushAsync();
    expect(onSwitchToUserVpn).toHaveBeenCalledTimes(1);

    // 2. Успешный импорт -> имя профиля, «3 сервера», «Маскировка от блокировок» и «Заменить ключ»
    setInputValue("https://example.com/sub");
    expect(mounted.html()).toContain('data-testid="core-tunnel-micro-hint"');
    await clickImport();
    const html = mounted.html();
    expect(tauriMocks.call).toHaveBeenCalledWith("import_tunnel_profile", { raw: "https://example.com/sub" });
    expect(html).toContain("Мой ИИ-профиль");
    expect(html).toContain("3 сервера");
    expect(html).toContain("Маскировка от блокировок");
    expect(html).toContain("Заменить ключ");
    expect(html).not.toContain('data-testid="core-tunnel-import-box"');

    // Раскрытие поля по «Заменить ключ» и проверка ответа PROPRIETARY_HAPP из бэкенда
    const replaceBtn = findElements(
      mounted.getTree(),
      (el) => el.props["data-testid"] === "core-tunnel-replace-btn",
    )[0];
    (replaceBtn.props.onClick as () => void)();
    expect(mounted.html()).toContain('data-testid="core-tunnel-import-box"');

    tauriMocks.call.mockResolvedValueOnce({ ...importedDto, error_code: "PROPRIETARY_HAPP: locked" });
    setInputValue("happ://crypto/abc");
    await clickImport();
    expect(mounted.html()).toContain(tunnelCopy.import.happEncryptedTitle);
  });

  it("route_or_pro коллбэк, выбор цели ИИ и распознавание всех форматов в keyInputDetection + KeyInputSmartHint", async () => {
    const encodeB64Url = (obj: unknown) =>
      btoa(JSON.stringify(obj)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const subZastava = "zastava://" + encodeB64Url({ v: 2, sub_url: "https://ex.com/sub", entry: [{ proto: "https", host: "1.1.1.1", port: 443 }] });
    const routeZastava = "zastava://" + encodeB64Url({ v: 2, entry: [{ proto: "https", host: "1.1.1.1", port: 443 }] });

    expect(detectTunnelSmartInput("happ://crypt5/abc").kind).toBe("happ_encrypted");
    expect(detectTunnelSmartInput("happ://crypt3/abc").kind).toBe("happ_encrypted");
    expect(detectTunnelSmartInput("happ://crypt4/xyz").kind).toBe("happ_encrypted");
    expect(detectTunnelSmartInput("happ://crypt123456").kind).toBe("happ_encrypted");
    expect(detectTunnelSmartInput("happ://add/happ://crypto/abc").kind).toBe("happ_encrypted");
    expect(detectTunnelSmartInput("happ://add/happ://crypt3/abc").kind).toBe("happ_encrypted");
    expect(detectTunnelSmartInput("happ://add/happ://crypt123456").kind).toBe("happ_encrypted");
    expect(classifyConnectInput("happ://crypt3/abc")).toBe("full_vpn_sub");
    expect(classifyConnectInput("happ://crypt123456")).toBe("full_vpn_sub");
    expect(classifyConnectInput("happ://add/happ://crypt3/abc")).toBe("full_vpn_sub");
    expect(detectTunnelSmartInput("happ://add/https://ex.com/sub").kind).toBe("happ_open");
    expect(detectTunnelSmartInput("vless://uuid@1.2.3.4:443#test").handler).toBe("tunnel");
    expect(detectTunnelSmartInput("ZSTV-PRO-AB12-CD34").handler).toBe("route_or_pro");
    expect(detectTunnelSmartInput("ZSTV-ABCD-2345").supportsTarget).toBe(false);
    expect(detectTunnelSmartInput("1.2.3.4:1080:user:pass").handler).toBe("route_or_pro");
    expect(detectTunnelSmartInput("1.2.3.4:1080:user:pass#My Proxy").kind).toBe("proxy_route");
    expect(detectTunnelSmartInput("1.2.3.4:1080:user:pass#My Proxy").handler).toBe("route_or_pro");
    expect(detectTunnelSmartInput("socks5://user:pass@1.2.3.4:1080").supportsTarget).toBe(true);
    expect(detectTunnelSmartInput("http://user:pass@1.2.3.4:8080").handler).toBe("route_or_pro");
    expect(detectTunnelSmartInput(subZastava).handler).toBe("tunnel");
    expect(detectTunnelSmartInput(routeZastava).handler).toBe("route_or_pro");

    // KeyInputSmartHint не содержит старый артефакт «из Варианта 1»
    const smartHintHtml = renderToStaticMarkup(
      createElement(KeyInputSmartHint, { inputKind: "full_vpn_sub", onSwitchToUserVpn: vi.fn() }),
    );
    expect(smartHintHtml).not.toContain("из Варианта 1");
    expect(smartHintHtml).toContain("Застава подключает такие ссылки и ключи сама");

    // Выбор цели и передача в onSubmitRouteOrPro
    const onSubmitRouteOrPro = vi.fn(async () => ({ ok: true }));
    const mounted = mountCard({ initialStatus: makeStatus(), onSubmitRouteOrPro });
    const input = findElements(mounted.getTree(), (el) => el.type === "input")[0];
    (input.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: "1.2.3.4:1080:user:pass" },
    });

    expect(mounted.html()).toContain('data-testid="core-tunnel-target-selector"');
    const claudeBtn = findElements(
      mounted.getTree(),
      (el) => el.type === "button" && el.props.role === "radio" && el.props.children === "Claude",
    )[0];
    (claudeBtn.props.onClick as () => void)();

    const importBtn = findElements(
      mounted.getTree(),
      (el) => el.props["data-testid"] === "core-tunnel-import-btn",
    )[0];
    (importBtn.props.onClick as () => void)();
    await flushAsync();
    expect(onSubmitRouteOrPro).toHaveBeenCalledWith("1.2.3.4:1080:user:pass", "anthropic");
  });

  it("кнопка «Вставить» читает буфер обмена и мягко показывает подсказку при отказе", async () => {
    vi.stubGlobal("navigator", {
      clipboard: { readText: vi.fn(async () => "vless://uuid@1.2.3.4:443#my") },
    });
    const mounted = mountCard({ initialStatus: makeStatus() });
    const pasteBtn = findElements(
      mounted.getTree(),
      (el) => el.props["data-testid"] === "core-tunnel-paste-btn",
    )[0];
    (pasteBtn.props.onClick as () => void)();
    await flushAsync();
    expect(mounted.html()).toContain("vless://uuid@1.2.3.4:443#my");

    vi.stubGlobal("navigator", {
      clipboard: { readText: vi.fn(async () => { throw new Error("denied"); }) },
    });
    const pasteBtn2 = findElements(
      mounted.getTree(),
      (el) => el.props["data-testid"] === "core-tunnel-paste-btn",
    )[0];
    (pasteBtn2.props.onClick as () => void)();
    await flushAsync();
    expect(mounted.html()).toContain('data-testid="core-tunnel-clipboard-hint"');
  });

  it("state === quarantined показывает понятный русский карантин с кнопкой «Перейти в режим совместимости»", async () => {
    tauriMocks.isTauri = true;
    const quarantined = makeStatus({
      state: "quarantined",
      integrity_error: "mihomo sidecar missing from disk",
      fail_closed_active: true,
    });
    const compatStatus = makeStatus({
      state: "stopped",
      active_backend: "pac_compat",
      transport_mode: "pac_compat",
      integrity_error: null,
      fail_closed_active: false,
    });

    tauriMocks.call.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "set_tunnel_transport_mode" && args?.transport === "pac_compat") return compatStatus;
      return quarantined;
    });

    const mounted = mountCard({ initialStatus: quarantined });
    const html = mounted.html();
    expect(html).toContain('data-testid="core-tunnel-quarantine-card"');
    expect(html).toContain("Компонент подключения заблокирован системой");
    expect(html).toContain("Доступ к ИИ на паузе, чтобы не выдать ваш реальный IP");
    expect(html).toContain("Перейти в режим совместимости");
    expect(html).not.toContain('data-testid="core-tunnel-card"');

    const quarantineEl = findElements(mounted.getTree(), (el) => el.type === TunnelQuarantineSurface)[0];
    (quarantineEl.props.onFallbackCompat as () => void)();
    await flushAsync();
    expect(mounted.html()).toContain('data-testid="core-tunnel-card"');
  });

  it("TunnelChannelPill показывает «Основной сервер», «Запасной сервер», «Выбран вручную»", () => {
    for (const [channel_status, expected] of [
      ["primary", "Основной сервер"],
      ["backup_stable", "Запасной сервер"],
      ["manual", "Выбран вручную"],
    ] as const) {
      const html = renderToStaticMarkup(
        createElement(CoreTunnelCard, {
          initialStatus: makeStatus({ state: "running", channel_status }),
        }),
      );
      expect(html).toContain(expected);
    }
  });

  it("No-Jargon UX Gate: словарь tunnel.ts и основной UI не содержат техжаргон и слова «Авто-переключение»/цифровую подпись на главном виде", () => {
    const dictionaryText = serializeStrings(tunnelCopy);
    for (const re of FORBIDDEN_JARGON) {
      expect(dictionaryText, `src/shared/copy/ru/tunnel.ts matched ${re}`).not.toMatch(re);
    }

    const html = renderToStaticMarkup(
      createElement(CoreTunnelCard, {
        initialStatus: makeStatus({
          state: "running",
          active_backend: "mixed_port_sidecar",
          channel_status: "backup_stable",
          tun_available: false,
          signing_gate_reason: "Wintun/UTUN gated until Apple notarization",
          profile_id: "p1",
          profile_name: "Рабочий профиль",
          node_count: 2,
          available_nodes: ["Сервер 1", "Сервер 2"],
        }),
        initialImported: {
          id: "p1",
          name: "Рабочий профиль",
          source_kind: "clash_yaml",
          node_count: 2,
          has_outline_prefix: true,
          protocols_summary: "VLESS+Reality+XHTTP+FakeIP",
        },
      }),
    );

    for (const re of FORBIDDEN_JARGON) {
      expect(html, `Primary UI leaked jargon ${re}`).not.toMatch(re);
    }
    expect(html).not.toContain("цифровой подписи");
    expect(html).not.toContain("Авто-переключение");
    expect(html).not.toContain("Авто (лучший)");
    expect(html).toContain('aria-expanded="false"');
    expect(html).toContain("Для опытных");
  });

  it("TunnelRouteControls: 1 сервер -> 1-строчная плашка; >1 серверов -> «Только один сервер» / «Резерв при обрыве»; платформенная подсказка macOS vs Windows", async () => {
    const singleHtml = renderToStaticMarkup(createElement(TunnelRouteControls, {
      hasProfile: true, profileName: "Нидерланды", failoverPolicy: "manual",
      availableNodes: ["Нидерланды · NL"], activeNode: "Нидерланды · NL",
      isRunning: true, busyFailover: false, busyNode: false,
      onChangeFailover: vi.fn(), onSelectNode: vi.fn(),
    }));
    expect(singleHtml).toContain("Сервер: Нидерланды · NL · фиксированный IP без прыжков");
    expect(singleHtml).not.toContain('data-testid="core-tunnel-route-controls"');

    const macBox = renderToStaticMarkup(createElement(TunnelTransportBox, {
      transportMode: "auto", tunAvailable: true, tunElevated: false, platform: "macos",
      resetting: false, onChangeTransport: vi.fn(), onResetConnections: vi.fn(), supportDisclosure: null,
    }));
    expect(macBox).not.toContain("Windows");
    expect(macBox).toContain("Системный режим macOS доступен");
    expect(macBox).toContain("Системных настройках → Конфиденциальность и безопасность");

    const winBox = renderToStaticMarkup(createElement(TunnelTransportBox, {
      transportMode: "auto", tunAvailable: true, tunElevated: false, platform: "windows",
      resetting: false, onChangeTransport: vi.fn(), onResetConnections: vi.fn(), supportDisclosure: null,
    }));
    expect(winBox).toContain("Windows");

    // 3. >1 серверов: переключение failover + выбор узла
    tauriMocks.isTauri = true;
    const nodes = ["Нидерланды · Основной", "Германия · Резерв", "Финляндия · Резерв"];
    const running = makeStatus({
      state: "running",
      channel_status: "primary",
      profile_id: "p1",
      profile_name: "QA",
      node_count: 3,
      available_nodes: nodes,
      active_node: nodes[0],
      failover_policy: "auto_fallback",
    });
    tauriMocks.call.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "set_tunnel_failover_policy") {
        return { ...running, failover_policy: args?.policy, channel_status: args?.policy === "manual" ? "manual" : "primary" };
      }
      if (cmd === "select_tunnel_node") return { ...running, failover_policy: "manual", active_node: args?.node, channel_status: "manual" };
      return running;
    });

    const mounted = mountCard({ initialStatus: running });
    const reserveHtml = mounted.html();
    expect(reserveHtml).toContain("Только один сервер");
    expect(reserveHtml).toContain("Резерв при обрыве");
    expect(reserveHtml).toContain(tunnelCopy.failover.descriptions.auto_fallback);

    const autoControls = findElements(mounted.getTree(), (el) => el.type === TunnelRouteControls)[0];
    (autoControls.props.onChangeFailover as (p: string) => void)("manual");
    await flushAsync();
    expect(mounted.html()).toContain(tunnelCopy.failover.descriptions.manual);

    const manualControls = findElements(mounted.getTree(), (el) => el.type === TunnelRouteControls)[0];
    (manualControls.props.onSelectNode as (n: string) => void)(nodes[1]);
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("select_tunnel_node", { node: nodes[1] });
    expect(mounted.html()).toContain("Выбран вручную");
    expect(mounted.html()).toContain(nodes[1]);

    hookRuntime.unmount();
    for (const spy of tauriMocks.unlistenSpies) expect(spy).toHaveBeenCalled();

    // 4. Browser mock API regression check
    tauriMocks.isTauri = false;
    resetMockTunnelState();
    const imported = await importTunnelProfile("ss://Y2hhY2hh@1.2.3.4:443?prefix=%16%03#Outline");
    expect(imported.has_outline_prefix).toBe(true);
    expect((await getTunnelStatus()).node_count).toBe(1);
    expect((await setTunnelMode("full_vpn_except_ru")).tunnel_mode).toBe("full_vpn_except_ru");
    expect((await setTunnelTransportMode("pac_compat")).active_backend).toBe("pac_compat");
    setMockTunnelStatus({ state: "running", available_nodes: nodes });
    expect(await resetAiTunnelConnections()).toBe(2);
    expect((await stopTunnel()).state).toBe("stopped");
    expect((await startTunnel()).state).toBe("running");
  });

  it("показывает «Подключённый профиль» и кнопку замены ключа, когда hasProfile=true и profile_name пустое", () => {
    const mounted = mountCard({
      initialStatus: makeStatus({
        profile_id: "tun-unnamed", profile_name: "", node_count: 1, available_nodes: ["185.10.10.1:443"],
      }),
    });
    const html = mounted.html();
    expect(html).toContain('data-testid="core-tunnel-profile-summary"');
    expect(html).toContain("Подключённый профиль");
    expect(html).toContain('data-testid="core-tunnel-replace-btn"');
    expect(html).not.toContain('data-testid="core-tunnel-import-box"');

    const replaceBtn = findElements(mounted.getTree(), (el) => el.props["data-testid"] === "core-tunnel-replace-btn")[0];
    (replaceBtn.props.onClick as () => void)();
    expect(mounted.html()).toContain('data-testid="core-tunnel-import-box"');
  });

  it("macOS UI-гейт: блокирует «Покрыть весь интернет» до подписи, подсказывает про /Applications и авто-разблокирует при tun_available=true", () => {
    const onSelect = vi.fn();
    const gatedTree = TunnelModeSelector({
      value: "smart_ai_tunnel", disabled: false, tunAvailable: false, osPlatform: "macos", signingGateReason: null, onSelect,
    });
    const gatedHtml = renderToStaticMarkup(gatedTree);
    expect(gatedHtml).toContain("Скоро");
    expect(gatedHtml).toContain("На macOS откроется автоматически после получения сертификата Apple");
    const smartBtn = findElements(gatedTree, (el) => el.props["data-tunnel-mode"] === "smart_ai_tunnel")[0];
    const fullBtn = findElements(gatedTree, (el) => el.props["data-tunnel-mode"] === "full_vpn_except_ru")[0];
    expect(smartBtn.props.disabled).toBe(false);
    expect(smartBtn.props["aria-checked"]).toBe(true);
    expect(fullBtn.props.disabled).toBe(true);
    expect(fullBtn.props["aria-disabled"]).toBe("true");
    (fullBtn.props.onClick as () => void)();
    expect(onSelect).not.toHaveBeenCalled();

    const appsHtml = renderToStaticMarkup(createElement(CoreTunnelCard, {
      osPlatform: "macos",
      initialStatus: makeStatus({ tun_available: false, signing_gate_reason: "Move app to /Applications" }),
    }));
    expect(appsHtml).toContain("Нужна папка «Программы»");
    expect(appsHtml).toContain("Переместите Заставу в папку «Программы» (/Applications), чтобы разблокировать режим");

    const integrityHtml = renderToStaticMarkup(createElement(CoreTunnelCard, {
      osPlatform: "macos",
      initialStatus: makeStatus({
        tun_available: false,
        signing_gate_reason: "macOS: sidecar mihomo отсутствует (/Applications/Zastava.app/Contents/Resources/mihomo)",
      }),
    }));
    expect(integrityHtml).not.toContain("Нужна папка «Программы»");
    expect(integrityHtml).toContain("Скоро");

    const appsBox = renderToStaticMarkup(createElement(TunnelTransportBox, {
      transportMode: "auto", tunAvailable: false, signingGateReason: "Need /Applications", platform: "macos",
      resetting: false, onChangeTransport: vi.fn(), onResetConnections: vi.fn(), supportDisclosure: null,
    }));
    expect(appsBox).toContain("Переместите Заставу в папку «Программы», чтобы включить системный режим macOS.");
    const sigBox = renderToStaticMarkup(createElement(TunnelTransportBox, {
      transportMode: "auto", tunAvailable: false, signingGateReason: null, platform: "macos",
      resetting: false, onChangeTransport: vi.fn(), onResetConnections: vi.fn(), supportDisclosure: null,
    }));
    expect(sigBox).toContain("Системный режим macOS откроется автоматически после подписи Apple Developer.");

    const unlockedTree = TunnelModeSelector({
      value: "smart_ai_tunnel", disabled: false, tunAvailable: true, osPlatform: "macos", signingGateReason: null, onSelect,
    });
    const unlockedHtml = renderToStaticMarkup(unlockedTree);
    expect(unlockedHtml).not.toContain("Скоро");
    const unlockedFullBtn = findElements(unlockedTree, (el) => el.props["data-tunnel-mode"] === "full_vpn_except_ru")[0];
    expect(unlockedFullBtn.props.disabled).toBe(false);
    (unlockedFullBtn.props.onClick as () => void)();
    expect(onSelect).toHaveBeenCalledWith("full_vpn_except_ru");

    const activeBox = renderToStaticMarkup(createElement(TunnelTransportBox, {
      transportMode: "auto", tunAvailable: true, tunElevated: true, platform: "macos",
      resetting: false, onChangeTransport: vi.fn(), onResetConnections: vi.fn(), supportDisclosure: null,
    }));
    expect(activeBox).toContain("Системный режим macOS активен");
  });
});
