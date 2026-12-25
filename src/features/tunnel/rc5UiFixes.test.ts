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
      if (idx >= slots.length) slots.push({ kind: "id", value: `rc5-${idx}` });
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

import { DEFAULT_MOCK_TUNNEL_STATUS } from "../../utils/api/tunnel";
import { DEFAULT_TRAY_STATE, resolveTrayConnectionMeta } from "../popups/trayPopoverModel";
import { TrayConnectionCard } from "../popups/TrayConnectionCard";
import { CoreTunnelCard } from "./CoreTunnelCard";
import { TunnelStatusBanners } from "./TunnelStatusBanners";
import {
  formatThirdPartyVpnBlockingMessage,
  humanizeTunnelError,
  parseThirdPartyVpnBlockingError,
} from "./tunnelHelpers";
import { useCoreTunnelCard } from "./useCoreTunnelCard";
import { SYSEXT_APPROVAL_POLL_MS } from "./useTunnelLiveStatus";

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

async function flushAsync() {
  for (let i = 0; i < 8; i++) {
    await Promise.resolve();
  }
}

describe("rc.5 Wave 1b Tunnel UX: 3-step sysext guide, auto-connect & blocking VPN errors", () => {
  const docListeners = new Map<string, Set<() => void>>();
  let docVisibilityState: "visible" | "hidden" = "visible";

  beforeEach(() => {
    vi.useFakeTimers();
    docListeners.clear();
    docVisibilityState = "visible";
    vi.stubGlobal("window", {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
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

  it("честно объясняет деградацию MixedPortSidecar и показывает 3-шаговый гайд для approval_required", () => {
    const html = renderToStaticMarkup(
      createElement(TunnelStatusBanners, {
        status: makeFullDegraded({
          last_error: "System Extension approval required",
          macos_sysext_enabled: false,
        }),
        osPlatform: "macos",
        retrying: false,
        onRetryTunnel: vi.fn(),
      }) as ReactElement,
    );

    expect(html).toContain(
      "ИИ-приложения защищены через локальный шлюз, но обычные сайты и проверка IP в браузере идут напрямую, пока системный туннель не активен.",
    );
    expect(html).toContain('data-testid="core-tunnel-sysext-steps"');
    expect(html).toContain("Открыть настройки macOS");
    expect(html).toContain("Сетевые расширения");
    expect(html).toContain("ⓘ");
    expect(html).toContain("Zastava");
    expect(html).toContain('data-testid="core-tunnel-sysext-waiting"');
    expect(html).toContain("Ждём включения тумблера в Настройках macOS…");
  });

  it("гуманизирует THIRD_PARTY_VPN_BLOCKING:<name> и Packet tunnel status=1 без утечки сырого текста", () => {
    expect(parseThirdPartyVpnBlockingError("THIRD_PARTY_VPN_BLOCKING:V2BOX Pro")).toBe("V2BOX Pro");

    const blockingMsg = humanizeTunnelError("THIRD_PARTY_VPN_BLOCKING:V2BOX Pro");
    expect(blockingMsg).toBe(
      "Сначала отключите V2BOX Pro (и его kill-switch / постоянный туннель), иначе macOS не даст поднять системный туннель Заставы.",
    );

    const status1Msg = humanizeTunnelError("Packet tunnel failed to reach connected state (status=1)");
    expect(status1Msg).toContain("Сначала отключите сторонний VPN (и его kill-switch / постоянный туннель)");

    const cardHtml = renderToStaticMarkup(
      createElement(CoreTunnelCard, {
        initialStatus: makeFullDegraded({
          last_error: "THIRD_PARTY_VPN_BLOCKING:V2BOX Pro",
        }),
        osPlatform: "macos",
      }),
    );
    expect(cardHtml).toContain('data-testid="core-tunnel-vpn-conflict-banner"');
    expect(cardHtml).toContain(
      "Сначала отключите V2BOX Pro (и его kill-switch / постоянный туннель), иначе macOS не даст поднять системный туннель Заставы.",
    );
    expect(cardHtml).not.toContain("THIRD_PARTY_VPN_BLOCKING");
    expect(cardHtml).not.toContain('data-testid="core-tunnel-last-error"');
  });

  it("поллит getTunnelStatus() каждые 2500ms при approval_required + macos_sysext_enabled=false и вызывает startTunnel() ровно ОДИН раз при false -> true", async () => {
    let liveStatus = makeFullDegraded({
      last_error: "approval_required",
      macos_sysext_enabled: false,
    });
    const upgradedStatus = makeFullDegraded({
      active_backend: "tun_gated",
      tun_elevated: true,
      macos_sysext_enabled: null,
      last_error: null,
    });
    let startCalls = 0;

    tauriMocks.call.mockImplementation(async (cmd: string) => {
      if (cmd === "get_tunnel_status") return liveStatus;
      if (cmd === "start_tunnel") {
        startCalls += 1;
        liveStatus = upgradedStatus;
        return upgradedStatus;
      }
      return liveStatus;
    });

    let ctrl!: ReturnType<typeof useCoreTunnelCard>;
    hookRuntime.mount(() => {
      ctrl = useCoreTunnelCard({ visible: true, paused: false });
    });
    await flushAsync();
    expect(ctrl.status.macos_sysext_enabled).toBe(false);
    expect(startCalls).toBe(0);

    // Через 2500ms происходит поллинг, пока false — start_tunnel не вызывается
    const getCallsAfterMount = tauriMocks.call.mock.calls.filter((c) => c[0] === "get_tunnel_status").length;
    vi.advanceTimersByTime(SYSEXT_APPROVAL_POLL_MS);
    await flushAsync();
    expect(tauriMocks.call.mock.calls.filter((c) => c[0] === "get_tunnel_status").length).toBe(
      getCallsAfterMount + 1,
    );
    expect(startCalls).toBe(0);

    // При сворачивании вкладки поллинг замолкает
    const callsBeforeHidden = tauriMocks.call.mock.calls.filter((c) => c[0] === "get_tunnel_status").length;
    docVisibilityState = "hidden";
    for (const cb of docListeners.get("visibilitychange") ?? []) cb();
    vi.advanceTimersByTime(SYSEXT_APPROVAL_POLL_MS * 2);
    await flushAsync();
    expect(tauriMocks.call.mock.calls.filter((c) => c[0] === "get_tunnel_status").length).toBe(callsBeforeHidden);

    // Возврат вкладки -> getTunnelStatus возвращает macos_sysext_enabled=true -> start_tunnel ровно ОДИН раз
    liveStatus = makeFullDegraded({
      last_error: "approval_required",
      macos_sysext_enabled: true,
    });
    docVisibilityState = "visible";
    for (const cb of docListeners.get("visibilitychange") ?? []) cb();
    await flushAsync();

    expect(startCalls).toBe(1);
    expect(ctrl.status.tun_elevated).toBe(true);

    // Даже при дальнейшем поллинге start_tunnel больше не вызывается
    vi.advanceTimersByTime(10_000);
    await flushAsync();
    expect(startCalls).toBe(1);
  });

  it("не зацикливает startTunnel(), если при false -> true автоподключение завершилось ошибкой", async () => {
    let liveStatus = makeFullDegraded({
      last_error: "needsApproval",
      macos_sysext_enabled: false,
    });
    let startCalls = 0;

    tauriMocks.call.mockImplementation(async (cmd: string) => {
      if (cmd === "get_tunnel_status") return liveStatus;
      if (cmd === "start_tunnel") {
        startCalls += 1;
        throw new Error("THIRD_PARTY_VPN_BLOCKING:V2BOX Pro");
      }
      return liveStatus;
    });

    hookRuntime.mount(() => {
      useCoreTunnelCard({ visible: true, paused: false });
    });
    await flushAsync();
    expect(startCalls).toBe(0);

    liveStatus = makeFullDegraded({
      last_error: "needsApproval",
      macos_sysext_enabled: true,
    });
    vi.advanceTimersByTime(SYSEXT_APPROVAL_POLL_MS);
    await flushAsync();
    expect(startCalls).toBe(1);

    // Повторные тики поллинга с macos_sysext_enabled=true не вызывают start_tunnel повторно
    vi.advanceTimersByTime(SYSEXT_APPROVAL_POLL_MS * 3);
    await flushAsync();
    expect(startCalls).toBe(1);
  });

  it("P0-4 Windows: ZERO macOS строк в баннерах, ошибках и трее + кнопки «Открыть VPN в Windows» и «Повторить (с правами)»", async () => {
    expect(formatThirdPartyVpnBlockingMessage("V2BOX Pro", "macos")).toContain("иначе macOS не даст");
    expect(formatThirdPartyVpnBlockingMessage("V2BOX Pro", "windows")).toBe(
      "Сначала отключите V2BOX Pro (и его kill-switch / постоянный туннель), иначе Windows не даст поднять системный туннель Заставы.",
    );
    expect(formatThirdPartyVpnBlockingMessage("V2BOX Pro", "other")).toContain("иначе система не даст");

    const winErrors = [
      "THIRD_PARTY_VPN_BLOCKING:V2BOX Pro",
      "Packet tunnel failed to reach connected state (status=1)",
      "UAC elevation declined by user: cancelled",
      "Пользователь отклонил запрос UAC для запуска TUN-адаптера",
      "elevated tunnel helper exited early with code 1",
      "wintun.dll missing",
      "System Extension approval required",
      "sysext_activation_failed",
    ];
    for (const raw of winErrors) {
      const msg = humanizeTunnelError(raw, "windows");
      expect(msg).not.toContain("macOS");
      expect(msg).not.toContain("Системных настройках");
    }
    expect(humanizeTunnelError("UAC elevation declined by user", "windows")).toBe(
      "Нужно подтвердить запрос прав администратора (UAC), чтобы включить системный туннель WinTun.",
    );
    expect(humanizeTunnelError("THIRD_PARTY_VPN_BLOCKING:V2BOX Pro", "windows")).toBe(
      "Сначала отключите V2BOX Pro (и его kill-switch / постоянный туннель), иначе Windows не даст поднять системный туннель Заставы.",
    );

    const winDegraded = makeFullDegraded({
      last_error: "Пользователь отклонил запрос UAC для запуска TUN-адаптера",
      third_party_vpn_conflict: "V2BOX Pro",
      macos_sysext_enabled: null,
    });
    const bannersHtml = renderToStaticMarkup(
      createElement(TunnelStatusBanners, {
        status: winDegraded,
        osPlatform: "windows",
        retrying: false,
        onRetryTunnel: vi.fn(),
      }) as ReactElement,
    );
    expect(bannersHtml).not.toContain("macOS");
    expect(bannersHtml).not.toContain("Разрешить в Настройках macOS");
    expect(bannersHtml).toContain("Повторить (с правами)");
    expect(bannersHtml).toContain("Открыть VPN в Windows");
    expect(bannersHtml).toContain('data-testid="core-tunnel-open-vpn-settings-btn"');

    const cardHtml = renderToStaticMarkup(
      createElement(CoreTunnelCard, {
        initialStatus: winDegraded,
        osPlatform: "windows",
      }),
    );
    expect(cardHtml).not.toContain("macOS");
    expect(cardHtml).not.toContain("Пользователь отклонил запрос UAC");
    expect(cardHtml).not.toContain('data-testid="core-tunnel-last-error"');

    const connMeta = resolveTrayConnectionMeta(winDegraded, DEFAULT_TRAY_STATE);
    const trayHtml = renderToStaticMarkup(
      createElement(TrayConnectionCard, {
        meta: connMeta,
        tunnelStatus: makeFullDegraded({
          last_error: "THIRD_PARTY_VPN_BLOCKING:V2BOX Pro",
        }),
        osPlatform: "windows",
        busy: false,
        onToggleTunnel: vi.fn(),
        onSetTunnelMode: vi.fn(),
        onOpenConnect: vi.fn(),
      }),
    );
    expect(trayHtml).toContain("иначе Windows не даст поднять системный туннель Заставы.");
    expect(trayHtml).not.toContain("macOS");

    tauriMocks.call.mockResolvedValueOnce(undefined);
    const onToast = vi.fn();
    let bannerTree: ReactElement | null = null;
    hookRuntime.mount(() => {
      bannerTree = TunnelStatusBanners({
        status: makeFullDegraded({ third_party_vpn_conflict: "V2BOX Pro" }),
        osPlatform: "windows",
        retrying: false,
        onRetryTunnel: vi.fn(),
        onToast,
      });
    });
    const findVpnBtn = (node: unknown): ReactElement<Record<string, unknown>> | null => {
      if (!node || typeof node !== "object") return null;
      if (Array.isArray(node)) {
        for (const item of node) {
          const hit = findVpnBtn(item);
          if (hit) return hit;
        }
        return null;
      }
      const el = node as ReactElement<Record<string, unknown>>;
      if (el.props?.["data-testid"] === "core-tunnel-open-vpn-settings-btn") return el;
      if (el.props) {
        for (const val of Object.values(el.props)) {
          const hit = findVpnBtn(val);
          if (hit) return hit;
        }
      }
      return null;
    };
    const vpnBtn = findVpnBtn(bannerTree);
    expect(vpnBtn).not.toBeNull();
    (vpnBtn!.props.onClick as () => void)();
    await flushAsync();
    expect(tauriMocks.call).toHaveBeenCalledWith("open_os_network_settings_cmd", { pane: "vpn" });

    tauriMocks.call.mockRejectedValueOnce(new Error("settings failed"));
    (vpnBtn!.props.onClick as () => void)();
    await flushAsync();
    expect(onToast).toHaveBeenCalledWith("Настройки Windows", "settings failed", "error");
  });
});
