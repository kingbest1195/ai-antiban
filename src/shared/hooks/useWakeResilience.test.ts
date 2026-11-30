import { afterEach, describe, expect, it, vi } from "vitest";
import type { GuardPauseStatus, ProviderId } from "../../types";

const hookRt = vi.hoisted(() => {
  type Slot = { kind: string; value?: unknown; deps?: unknown[]; cleanup?: () => void };
  let active = false;
  let cursor = 0;
  let slots: Slot[] = [];
  let pending: Array<{ idx: number; fn: () => void | (() => void); deps?: unknown[] }> = [];
  let renderFn: (() => void) | null = null;
  const changed = (a?: unknown[], b?: unknown[]) =>
    !a || !b || a.length !== b.length || a.some((v, i) => !Object.is(v, b[i]));

  return {
    isActive: () => active,
    mount(fn: () => void) {
      active = true;
      slots = [];
      cursor = 0;
      pending = [];
      renderFn = fn;
      fn();
      this.flush();
    },
    unmount() {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      active = false;
      slots = [];
      pending = [];
      renderFn = null;
    },
    flush() {
      for (const item of pending.splice(0)) {
        const s = slots[item.idx];
        s.cleanup?.();
        s.deps = item.deps;
        const c = item.fn();
        s.cleanup = typeof c === "function" ? c : undefined;
      }
    },
    beginRender() {
      cursor = 0;
    },
    useState<T>(init: T | (() => T)): [T, (next: T | ((p: T) => T)) => void] {
      const i = cursor++;
      if (i >= slots.length) {
        slots.push({ kind: "state", value: typeof init === "function" ? (init as () => T)() : init });
      }
      const s = slots[i];
      return [
        s.value as T,
        (next) => {
          const val = typeof next === "function" ? (next as (p: T) => T)(s.value as T) : next;
          if (!Object.is(s.value, val)) {
            s.value = val;
            if (renderFn) {
              renderFn();
              this.flush();
            }
          }
        },
      ];
    },
    useRef<T>(init: T) {
      const i = cursor++;
      if (i >= slots.length) slots.push({ kind: "ref", value: { current: init } });
      return slots[i].value as { current: T };
    },
    useCallback<T>(fn: T) {
      const i = cursor++;
      if (i >= slots.length) slots.push({ kind: "cb", value: fn });
      return slots[i].value as T;
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const i = cursor++;
      if (i >= slots.length) {
        slots.push({ kind: "effect" });
        pending.push({ idx: i, fn, deps });
      } else if (changed(slots[i].deps, deps)) {
        pending.push({ idx: i, fn, deps });
      }
    },
  };
});

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: ((i: unknown) => (hookRt.isActive() ? hookRt.useState(i) : actual.useState(i))) as typeof actual.useState,
    useRef: ((i: unknown) => (hookRt.isActive() ? hookRt.useRef(i) : actual.useRef(i))) as typeof actual.useRef,
    useCallback: ((f: unknown, d: unknown[]) =>
      hookRt.isActive() ? hookRt.useCallback(f) : actual.useCallback(f as never, d)) as typeof actual.useCallback,
    useEffect: ((f: () => void | (() => void), d?: unknown[]) =>
      hookRt.isActive() ? hookRt.useEffect(f, d) : actual.useEffect(f, d)) as typeof actual.useEffect,
  };
});

const mocks = vi.hoisted(() => ({
  wakeCb: null as (() => void) | null,
  getSysproxyStatus: vi.fn(async () => true),
  getGuardPauseStatus: vi.fn(async (): Promise<GuardPauseStatus> => ({
    paused: false,
    mode: "none",
    gate: "open",
    manual_killswitch: false,
  })),
  getGatewayStats: vi.fn(async () => ({
    protected_ai_requests: 5,
    intercepted_leaks: 0,
    direct_bypassed_requests: 1,
    active_ai_tunnels: 0,
    uptime_seconds: 10,
    last_protected_host: null,
    recent_events: [],
  })),
  refreshSharedOsTzStatus: vi.fn(async () => null),
  notifyQuarantineUpdated: vi.fn(),
}));

vi.mock("../../utils/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api")>();
  return {
    ...actual,
    onSystemWake: vi.fn(async (cb: () => void) => {
      mocks.wakeCb = cb;
      return () => {
        mocks.wakeCb = null;
      };
    }),
    getSysproxyStatus: mocks.getSysproxyStatus,
    getGuardPauseStatus: mocks.getGuardPauseStatus,
    getGatewayStats: mocks.getGatewayStats,
  };
});

vi.mock("./useTimezoneSync", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./useTimezoneSync")>();
  return {
    ...actual,
    refreshSharedOsTzStatus: mocks.refreshSharedOsTzStatus,
  };
});

vi.mock("../../features/subscription/useQuarantineGuard", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../features/subscription/useQuarantineGuard")>();
  return {
    ...actual,
    notifyQuarantineUpdated: mocks.notifyQuarantineUpdated,
  };
});

import { useGatewayStats } from "./useGatewayStats";
import { WAKE_INFLIGHT_TIMEOUT_MS, isInFlightStuck, useWakeResilience } from "./useWakeResilience";

describe("useWakeResilience & useGatewayStats visibility resilience", () => {
  afterEach(() => {
    hookRt.unmount();
    vi.useRealTimers();
    vi.clearAllMocks();
    mocks.wakeCb = null;
  });

  it("isInFlightStuck проверяет порог 25 секунд", () => {
    expect(isInFlightStuck(0, 1000, 30_000)).toBe(false);
    expect(isInFlightStuck(1, null, 30_000)).toBe(false);
    expect(isInFlightStuck(1, 1000, 1000 + WAKE_INFLIGHT_TIMEOUT_MS - 1)).toBe(false);
    expect(isInFlightStuck(1, 1000, 1000 + WAKE_INFLIGHT_TIMEOUT_MS)).toBe(true);
  });

  it("по system://wake сбрасывает залипший inFlight, обновляет все состояния и обходит 3-минутный FOCUS_REFRESH_MS", async () => {
    vi.useFakeTimers();
    const now = new Date("2026-11-29T12:00:00Z").getTime();
    vi.setSystemTime(now);

    const prevWindow = (globalThis as { window?: unknown }).window;
    const prevDoc = (globalThis as { document?: unknown }).document;
    const docListeners = new Map<string, Array<() => void>>();
    const dispatched: string[] = [];

    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: {
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: (e: { type?: string }) => {
          if (e?.type) dispatched.push(e.type);
          return true;
        },
      },
    });
    Object.defineProperty(globalThis, "document", {
      configurable: true,
      value: {
        visibilityState: "visible",
        addEventListener: (ev: string, cb: () => void) => {
          const arr = docListeners.get(ev) ?? [];
          arr.push(cb);
          docListeners.set(ev, arr);
        },
        removeEventListener: vi.fn(),
      },
    });

    try {
      const inFlightRef = { current: 1 };
      const inFlightSinceRef: { current: number | null } = { current: now - 5_000 };
      const forceResetInFlight = vi.fn(() => {
        inFlightRef.current = 0;
        inFlightSinceRef.current = null;
      });
      const reportAtRef = { current: now - 10_000 }; // 10s ago (< 3 min FOCUS_REFRESH_MS!)
      const missingProvidersRef = { current: [] as ProviderId[] };
      const runFullAudit = vi.fn(async () => {});
      const refreshMissingProviders = vi.fn(async () => {});
      const refreshState = vi.fn(async () => ({}));
      const refreshRoutes = vi.fn(async () => null);
      const refreshQuarantine = vi.fn(async () => null);
      const setSysproxyActive = vi.fn();
      const setGuardPauseStatus = vi.fn();
      const onTickNow = vi.fn();
      const targetTzRef = { current: "Europe/Amsterdam" };

      hookRt.mount(() => {
        hookRt.beginRender();
        useWakeResilience({
          inFlightRef,
          inFlightSinceRef,
          forceResetInFlight,
          reportAtRef,
          missingProvidersRef,
          runFullAudit,
          refreshMissingProviders,
          refreshState,
          refreshRoutes,
          refreshQuarantine,
          setSysproxyActive,
          setGuardPauseStatus,
          onTickNow,
          targetTzRef,
        });
      });

      await Promise.resolve();
      expect(mocks.wakeCb).not.toBeNull();

      mocks.wakeCb!();
      await Promise.resolve();
      await Promise.resolve();

      expect(forceResetInFlight).toHaveBeenCalledTimes(1);
      expect(inFlightRef.current).toBe(0);
      expect(refreshState).toHaveBeenCalledTimes(1);
      expect(mocks.getSysproxyStatus).toHaveBeenCalledTimes(1);
      expect(mocks.getGuardPauseStatus).toHaveBeenCalledTimes(1);
      expect(refreshRoutes).toHaveBeenCalledTimes(1);
      expect(refreshQuarantine).toHaveBeenCalledTimes(1);
      expect(mocks.notifyQuarantineUpdated).toHaveBeenCalledTimes(1);
      expect(mocks.refreshSharedOsTzStatus).toHaveBeenCalledWith("Europe/Amsterdam");
      expect(runFullAudit).toHaveBeenCalledWith(true, true);
      expect(dispatched).toContain("zastava:system-wake");
    } finally {
      hookRt.unmount();
      Object.defineProperty(globalThis, "window", { configurable: true, value: prevWindow });
      Object.defineProperty(globalThis, "document", { configurable: true, value: prevDoc });
    }
  });

  it("useGatewayStats ставит 2-секундный поллинг на паузу при hidden и делает немедленный тик при visible", async () => {
    vi.useFakeTimers();
    const prevDoc = (globalThis as { document?: unknown }).document;
    const docListeners = new Map<string, Array<() => void>>();
    const docObj = {
      visibilityState: "visible",
      addEventListener: (ev: string, cb: () => void) => {
        const arr = docListeners.get(ev) ?? [];
        arr.push(cb);
        docListeners.set(ev, arr);
      },
      removeEventListener: (ev: string, cb: () => void) => {
        docListeners.set(
          ev,
          (docListeners.get(ev) ?? []).filter((f) => f !== cb),
        );
      },
    };
    Object.defineProperty(globalThis, "document", { configurable: true, value: docObj });

    try {
      hookRt.mount(() => {
        hookRt.beginRender();
        useGatewayStats(true);
      });
      await Promise.resolve();
      expect(mocks.getGatewayStats).toHaveBeenCalledTimes(1);

      vi.advanceTimersByTime(2000);
      expect(mocks.getGatewayStats).toHaveBeenCalledTimes(2);

      // Уходим в hidden: поллинг должен остановиться полностью.
      docObj.visibilityState = "hidden";
      for (const cb of docListeners.get("visibilitychange") ?? []) cb();
      vi.advanceTimersByTime(10_000);
      expect(mocks.getGatewayStats).toHaveBeenCalledTimes(2);

      // Возвращаемся в visible: немедленный тик + возобновление 2с интервала.
      docObj.visibilityState = "visible";
      for (const cb of docListeners.get("visibilitychange") ?? []) cb();
      expect(mocks.getGatewayStats).toHaveBeenCalledTimes(3);

      vi.advanceTimersByTime(2000);
      expect(mocks.getGatewayStats).toHaveBeenCalledTimes(4);
    } finally {
      hookRt.unmount();
      Object.defineProperty(globalThis, "document", { configurable: true, value: prevDoc });
    }
  });
});
