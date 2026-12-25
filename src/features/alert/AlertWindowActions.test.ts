import { beforeEach, describe, expect, it, vi } from "vitest";
import type { GuardPauseStatus, RiskInterceptPayload } from "../../types";

const listeners = vi.hoisted(() => new Map<string, Array<(event: { payload: unknown }) => void>>());

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "reducer"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "memo"; deps: unknown[] | undefined; value: unknown }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };

  let slots: Slot[] = [];
  let cursor = 0;
  let pending: Array<{ idx: number; fn: () => void | (() => void); deps: unknown[] | undefined }> = [];
  let renderFn: (() => void) | null = null;

  function depsChanged(prev: unknown[] | undefined, next: unknown[] | undefined): boolean {
    if (!prev || !next) return true;
    if (prev.length !== next.length) return true;
    for (let i = 0; i < prev.length; i++) {
      if (!Object.is(prev[i], next[i])) return true;
    }
    return false;
  }

  return {
    reset(fn: () => void) {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      slots = [];
      cursor = 0;
      pending = [];
      renderFn = fn;
    },
    beginRender() {
      cursor = 0;
    },
    flush() {
      const q = pending;
      pending = [];
      for (const item of q) {
        const slot = slots[item.idx] as Extract<Slot, { kind: "effect" }>;
        slot.cleanup?.();
        slot.deps = item.deps;
        const c = item.fn();
        slot.cleanup = typeof c === "function" ? c : undefined;
      }
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        const val = typeof initial === "function" ? (initial as () => T)() : initial;
        slots.push({ kind: "state", value: val });
      }
      const slot = slots[idx] as Extract<Slot, { kind: "state" }>;
      const setState = (next: T | ((prev: T) => T)) => {
        const resolved = typeof next === "function" ? (next as (prev: T) => T)(slot.value as T) : next;
        if (!Object.is(slot.value, resolved)) {
          slot.value = resolved;
          if (renderFn) {
            renderFn();
            this.flush();
          }
        }
      };
      return [slot.value as T, setState];
    },
    useReducer<S, A>(reducer: (s: S, a: A) => S, initialArg: unknown, init?: (arg: unknown) => S): [S, (a: A) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        const val = init ? init(initialArg) : (initialArg as S);
        slots.push({ kind: "reducer", value: val });
      }
      const slot = slots[idx] as Extract<Slot, { kind: "reducer" }>;
      const dispatch = (action: A) => {
        const next = reducer(slot.value as S, action);
        if (!Object.is(slot.value, next)) {
          slot.value = next;
          if (renderFn) {
            renderFn();
            this.flush();
          }
        }
      };
      return [slot.value as S, dispatch];
    },
    useRef<T>(initial: T): { current: T } {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: initial } });
      return (slots[idx] as Extract<Slot, { kind: "ref" }>).value as { current: T };
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "effect", deps: undefined });
        pending.push({ idx, fn, deps });
      } else {
        const slot = slots[idx] as Extract<Slot, { kind: "effect" }>;
        if (depsChanged(slot.deps, deps)) pending.push({ idx, fn, deps });
      }
    },
    useCallback<T extends (...args: never[]) => unknown>(fn: T, deps?: unknown[]): T {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "memo", deps, value: fn });
        return fn;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "memo" }>;
      if (depsChanged(slot.deps, deps)) {
        slot.deps = deps;
        slot.value = fn;
      }
      return slot.value as T;
    },
    getReducerState<S>(): S {
      const slot = slots.find((s) => s.kind === "reducer") as Extract<Slot, { kind: "reducer" }>;
      return slot.value as S;
    },
  };
});

const apiMocks = vi.hoisted(() => ({
  getGuardPauseStatus: vi.fn(async (): Promise<GuardPauseStatus> => ({
    paused: true,
    mode: "until_network_change",
    gate: "blocked",
    manual_killswitch: false,
  })),
  getHideIpMode: vi.fn(async () => true),
  hideAlertPopup: vi.fn(async () => {}),
  resolveInterception: vi.fn(async () => true),
  takePendingAlert: vi.fn(async (): Promise<RiskInterceptPayload | null> => null),
}));

vi.mock("react", () => ({
  useState: hookRuntime.useState.bind(hookRuntime),
  useReducer: hookRuntime.useReducer.bind(hookRuntime),
  useRef: hookRuntime.useRef.bind(hookRuntime),
  useEffect: hookRuntime.useEffect.bind(hookRuntime),
  useCallback: hookRuntime.useCallback.bind(hookRuntime),
}));

const renderJsx = vi.hoisted(() => (type: unknown, props: Record<string, unknown>) => {
  if (typeof type === "function") type(props);
  return null;
});

vi.mock("react/jsx-runtime", () => ({
  jsx: renderJsx,
  jsxs: renderJsx,
  Fragment: "Fragment",
}));

vi.mock("react/jsx-dev-runtime", () => ({
  jsxDEV: renderJsx,
  Fragment: "Fragment",
}));

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: () => true,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (event: string, cb: (e: { payload: unknown }) => void) => {
    const arr = listeners.get(event) ?? [];
    arr.push(cb);
    listeners.set(event, arr);
    return () => {
      const next = (listeners.get(event) ?? []).filter((f) => f !== cb);
      listeners.set(event, next);
    };
  }),
}));

vi.mock("../../utils/api", () => ({
  MOCK_ALERT_DETECTED_EVENT: "mock-alert-detected",
  MOCK_ALERT_ENRICHED_EVENT: "mock-alert-enriched",
  getGuardPauseStatus: apiMocks.getGuardPauseStatus,
  getHideIpMode: apiMocks.getHideIpMode,
  hideAlertPopup: apiMocks.hideAlertPopup,
  resolveInterception: apiMocks.resolveInterception,
  takePendingAlert: apiMocks.takePendingAlert,
}));

const lastDialogProps = vi.hoisted(() => ({ current: null as Record<string, unknown> | null }));
const lastBannerProps = vi.hoisted(() => ({ current: null as Record<string, unknown> | null }));

vi.mock("../../ui", () => ({
  Banner: (props: Record<string, unknown>) => {
    lastBannerProps.current = props;
    return null;
  },
  Button: () => null,
  Dialog: (props: Record<string, unknown>) => {
    lastDialogProps.current = props;
    return null;
  },
  Skeleton: () => null,
}));

vi.mock("./CheckoutAlertView", () => ({
  CheckoutAlertView: () => null,
}));

vi.mock("./alert.css", () => ({}));

import { AlertWindow } from "./AlertWindow";
import type { AlertState } from "./alertState";

function emitEvent(name: string, payload: unknown) {
  for (const cb of listeners.get(name) ?? []) {
    cb({ payload });
  }
}

describe("AlertWindow actions and confirmForce focus guard", () => {
  beforeEach(() => {
    listeners.clear();
    lastDialogProps.current = null;
    lastBannerProps.current = null;
    vi.clearAllMocks();
    (globalThis as unknown as { window: Record<string, unknown> }).window = {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    };
  });

  it("AllowSession при успехе очищает алерт и вызывает onResolved", async () => {
    const onResolved = vi.fn();
    const initial: RiskInterceptPayload = {
      id: "allow-ok-1",
      provider: "anthropic",
      host: "claude.ai",
      report: {
        provider: "anthropic",
        overall_status: "green",
        trust_score: 95,
        telemetry: { ip: "1.2.3.4", country_code: "NL", resolved_at: 1 },
        geo_result: { status: "ok", code: "OK", message: "ok" },
        pinning_result: { status: "ok", code: "OK", message: "ok" },
        travel_result: { status: "ok", code: "OK", message: "ok" },
        dnsbl_result: { status: "ok", code: "OK", message: "ok" },
        dnsbl_clean_count: "",
        asn_result: { status: "ok", code: "OK", message: "ok" },
        ipv6_result: { status: "ok", code: "OK", message: "ok" },
        timezone_result: { status: "ok", code: "OK", message: "ok" },
        checks: [],
      },
      ttl_seconds: 60,
      scope: "network",
      detected_at_ms: 1,
      phase: "ready",
    };

    const render = () => {
      hookRuntime.beginRender();
      AlertWindow({ initialPayload: initial, hideIpMode: true, onResolved });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flush();

    apiMocks.resolveInterception.mockResolvedValueOnce(true);
    const actions = lastDialogProps.current?.actions as Array<{ onSelect: () => Promise<void> }>;
    await actions[1].onSelect();

    expect(apiMocks.resolveInterception).toHaveBeenCalledWith("allow-ok-1", "AllowSession", "anthropic", "network", false);
    expect(hookRuntime.getReducerState<AlertState>().payload).toBeNull();
    expect(onResolved).toHaveBeenCalledWith("AllowSession");
  });

  it("AllowSession при ошибке показывает Banner с tone='danger', не сбрасывает alert и не вызывает onResolved", async () => {
    apiMocks.getGuardPauseStatus.mockResolvedValueOnce({
      paused: false,
      mode: "none",
      gate: "open",
      manual_killswitch: false,
    });
    const onResolved = vi.fn();
    const initial: RiskInterceptPayload = {
      id: "allow-err-1",
      provider: "anthropic",
      host: "claude.ai",
      report: {
        provider: "anthropic",
        overall_status: "green",
        trust_score: 95,
        telemetry: { ip: "1.2.3.4", country_code: "NL", resolved_at: 1 },
        geo_result: { status: "ok", code: "OK", message: "ok" },
        pinning_result: { status: "ok", code: "OK", message: "ok" },
        travel_result: { status: "ok", code: "OK", message: "ok" },
        dnsbl_result: { status: "ok", code: "OK", message: "ok" },
        dnsbl_clean_count: "",
        asn_result: { status: "ok", code: "OK", message: "ok" },
        ipv6_result: { status: "ok", code: "OK", message: "ok" },
        timezone_result: { status: "ok", code: "OK", message: "ok" },
        checks: [],
      },
      ttl_seconds: 60,
      scope: "network",
      detected_at_ms: 1,
      phase: "ready",
    };

    const render = () => {
      hookRuntime.beginRender();
      AlertWindow({ initialPayload: initial, hideIpMode: true, onResolved });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flush();

    apiMocks.resolveInterception.mockRejectedValueOnce({ code: "alert_stale", message: "stale" });
    const actions = lastDialogProps.current?.actions as Array<{ onSelect: () => Promise<void> }>;
    await actions[1].onSelect();

    expect(hookRuntime.getReducerState<AlertState>().payload?.id).toBe("allow-err-1");
    expect(onResolved).not.toHaveBeenCalled();
    expect(lastBannerProps.current?.tone).toBe("danger");
    expect(lastBannerProps.current?.role).toBe("alert");
    expect(lastBannerProps.current?.children).toContain("Сеть уже изменилась");
  });

  it("BlockUntilNetworkChange при scope='provider' ставит guardPausedRef=true, сбрасывает alert и вызывает onResolved", async () => {
    const onResolved = vi.fn();
    const initial: RiskInterceptPayload = {
      id: "prov-block-1",
      provider: "openai",
      host: "chatgpt.com",
      report: null,
      ttl_seconds: 60,
      scope: "provider",
      detected_at_ms: 1,
      phase: "ready",
    };

    const render = () => {
      hookRuntime.beginRender();
      AlertWindow({ initialPayload: initial, hideIpMode: true, onResolved });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flush();

    apiMocks.resolveInterception.mockResolvedValueOnce(true);
    const actions = lastDialogProps.current?.actions as Array<{ onSelect: () => Promise<void> }>;
    await actions[0].onSelect();

    expect(hookRuntime.getReducerState<AlertState>().payload).toBeNull();
    expect(onResolved).toHaveBeenCalledWith("BlockUntilNetworkChange");

    // guardPausedRef=true: посторонний enriched не должен применяться
    emitEvent("interceptor://enriched", {
      id: "other-alert",
      epoch: 1,
      phase: "ready",
    });
    expect(hookRuntime.getReducerState<AlertState>().payload).toBeNull();
  });

  it("focus/visibilitychange не сбрасывает inlineConfirm, пока confirmForce === true", async () => {
    apiMocks.getGuardPauseStatus.mockResolvedValueOnce({
      paused: false,
      mode: "none",
      gate: "open",
      manual_killswitch: false,
    });
    const winListeners = new Map<string, Array<() => void>>();
    (globalThis as unknown as { window: Record<string, unknown> }).window = {
      addEventListener: vi.fn((ev: string, cb: () => void) => {
        const list = winListeners.get(ev) ?? [];
        list.push(cb);
        winListeners.set(ev, list);
      }),
      removeEventListener: vi.fn(),
    };

    const highRiskPayload: RiskInterceptPayload = {
      id: "high-risk-1",
      provider: "anthropic",
      host: "claude.ai",
      report: {
        provider: "anthropic",
        overall_status: "red",
        trust_score: 20,
        telemetry: { ip: "1.2.3.4", country_code: "RU", resolved_at: 1 },
        geo_result: { status: "critical", code: "GEO_RU", message: "RU" },
        pinning_result: { status: "ok", code: "OK", message: "ok" },
        travel_result: { status: "ok", code: "OK", message: "ok" },
        dnsbl_result: { status: "ok", code: "OK", message: "ok" },
        dnsbl_clean_count: "",
        asn_result: { status: "ok", code: "OK", message: "ok" },
        ipv6_result: { status: "ok", code: "OK", message: "ok" },
        timezone_result: { status: "ok", code: "OK", message: "ok" },
        checks: [],
      },
      ttl_seconds: 60,
      scope: "network",
      detected_at_ms: 1,
      phase: "ready",
    };

    const render = () => {
      hookRuntime.beginRender();
      AlertWindow({ initialPayload: highRiskPayload, hideIpMode: true });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flush();
    await Promise.resolve();

    expect(lastDialogProps.current?.hotkeys).toBe(true);
    // Открываем confirmForce нажатием на кнопку "Разрешить принудительно"
    const actions = lastDialogProps.current?.actions as Array<{ onSelect: () => void }>;
    actions[1].onSelect();
    expect(lastDialogProps.current?.hotkeys).toBe(false);

    const callsBeforeFocus = apiMocks.getGuardPauseStatus.mock.calls.length;
    const takeBeforeFocus = apiMocks.takePendingAlert.mock.calls.length;

    // Фокусировка окна не должна дёргать syncPauseAndPendingAlert и сбрасывать confirmForce
    for (const cb of winListeners.get("focus") ?? []) cb();
    await Promise.resolve();

    expect(apiMocks.getGuardPauseStatus.mock.calls.length).toBe(callsBeforeFocus);
    expect(apiMocks.takePendingAlert.mock.calls.length).toBe(takeBeforeFocus);
    expect(lastDialogProps.current?.hotkeys).toBe(false);
    expect(hookRuntime.getReducerState<AlertState>().payload?.id).toBe("high-risk-1");
  });

  it("AllowSession при COOLDOWN_OVERRIDE_REQUIRED показывает подтверждение cooldown и повторяет с confirmCooldownOverride=true", async () => {
    apiMocks.getGuardPauseStatus.mockResolvedValueOnce({
      paused: false,
      mode: "none",
      gate: "open",
      manual_killswitch: false,
    });
    const onResolved = vi.fn();
    const initial: RiskInterceptPayload = {
      id: "allow-cd-1",
      provider: "anthropic",
      host: "claude.ai",
      report: {
        provider: "anthropic",
        overall_status: "green",
        trust_score: 95,
        telemetry: { ip: "1.2.3.4", country_code: "NL", resolved_at: 1 },
        geo_result: { status: "ok", code: "OK", message: "ok" },
        pinning_result: { status: "ok", code: "OK", message: "ok" },
        travel_result: { status: "ok", code: "OK", message: "ok" },
        dnsbl_result: { status: "ok", code: "OK", message: "ok" },
        dnsbl_clean_count: "",
        asn_result: { status: "ok", code: "OK", message: "ok" },
        ipv6_result: { status: "ok", code: "OK", message: "ok" },
        timezone_result: { status: "ok", code: "OK", message: "ok" },
        checks: [],
      },
      ttl_seconds: 60,
      scope: "network",
      detected_at_ms: 1,
      phase: "ready",
    };

    const render = () => {
      hookRuntime.beginRender();
      AlertWindow({ initialPayload: initial, hideIpMode: true, onResolved });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flush();

    apiMocks.resolveInterception.mockRejectedValueOnce(
      'COOLDOWN_OVERRIDE_REQUIRED:{"remaining_secs":13320,"reason":"unexpected_ip_change"}',
    );
    const actions = lastDialogProps.current?.actions as Array<{ onSelect: () => Promise<void> }>;
    await actions[1].onSelect();

    expect(lastDialogProps.current?.title).toBe("IP сменился недавно — высокий риск бана Claude");
    expect(lastDialogProps.current?.text).toContain("~3 ч 42 мин");
    expect(onResolved).not.toHaveBeenCalled();

    apiMocks.resolveInterception.mockResolvedValueOnce(true);
    const cdActions = lastDialogProps.current?.actions as Array<{
      label: string;
      variant?: string;
      onSelect: () => Promise<void>;
    }>;
    expect(cdActions[0].label).toBe("Подождать (безопасно)");
    expect(cdActions[1].label).toBe("Всё равно разрешить на свой риск");
    expect(cdActions[1].variant).toBe("danger");
    await cdActions[1].onSelect();

    expect(apiMocks.resolveInterception).toHaveBeenLastCalledWith(
      "allow-cd-1",
      "AllowSession",
      "anthropic",
      "network",
      false,
      true,
    );
    expect(onResolved).toHaveBeenCalledWith("AllowSession");
  });
});
