import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RouteUnavailablePayload } from "../types";

const hookRuntime = vi.hoisted(() => {
  type HookSlot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "memo"; deps: unknown[] | undefined; value: unknown }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };

  let slots: HookSlot[] = [];
  let cursor = 0;
  let pendingEffects: Array<{ slotIdx: number; fn: () => void | (() => void); deps: unknown[] | undefined }> = [];

  function depsChanged(prev: unknown[] | undefined, next: unknown[] | undefined): boolean {
    if (!prev || !next) return true;
    if (prev.length !== next.length) return true;
    for (let i = 0; i < prev.length; i++) {
      if (!Object.is(prev[i], next[i])) return true;
    }
    return false;
  }

  return {
    reset() {
      for (const s of slots) {
        if (s.kind === "effect") s.cleanup?.();
      }
      slots = [];
      cursor = 0;
      pendingEffects = [];
    },
    beginRender() {
      cursor = 0;
    },
    flushEffects() {
      const queue = pendingEffects;
      pendingEffects = [];
      for (const item of queue) {
        const slot = slots[item.slotIdx] as Extract<HookSlot, { kind: "effect" }>;
        slot.cleanup?.();
        slot.deps = item.deps;
        const cleanup = item.fn();
        slot.cleanup = typeof cleanup === "function" ? cleanup : undefined;
      }
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        const val = typeof initial === "function" ? (initial as () => T)() : initial;
        slots.push({ kind: "state", value: val });
      }
      const slot = slots[idx] as Extract<HookSlot, { kind: "state" }>;
      const setState = (next: T | ((prev: T) => T)) => {
        slot.value = typeof next === "function" ? (next as (prev: T) => T)(slot.value as T) : next;
      };
      return [slot.value as T, setState];
    },
    useRef<T>(initial: T): { current: T } {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "ref", value: { current: initial } });
      }
      return (slots[idx] as Extract<HookSlot, { kind: "ref" }>).value as { current: T };
    },
    useMemo<T>(factory: () => T, deps: unknown[]): T {
      const idx = cursor++;
      if (idx >= slots.length) {
        const value = factory();
        slots.push({ kind: "memo", deps, value });
        return value;
      }
      const slot = slots[idx] as Extract<HookSlot, { kind: "memo" }>;
      if (depsChanged(slot.deps, deps)) {
        slot.deps = deps;
        slot.value = factory();
      }
      return slot.value as T;
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "effect", deps: undefined });
        pendingEffects.push({ slotIdx: idx, fn, deps });
        return;
      }
      const slot = slots[idx] as Extract<HookSlot, { kind: "effect" }>;
      if (depsChanged(slot.deps, deps)) {
        pendingEffects.push({ slotIdx: idx, fn, deps });
      }
    },
  };
});

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: hookRuntime.useState.bind(hookRuntime),
    useRef: hookRuntime.useRef.bind(hookRuntime),
    useMemo: hookRuntime.useMemo.bind(hookRuntime),
    useEffect: hookRuntime.useEffect.bind(hookRuntime),
  };
});

const spies = vi.hoisted(() => ({
  showToast: vi.fn(),
  dismissByPrefix: vi.fn(),
  refreshRoutes: vi.fn(async () => {}),
  routeUnavailableCb: null as ((info: RouteUnavailablePayload) => void) | null,
  gwState: {
    activeReport: null as Record<string, unknown> | null,
    refreshing: false,
    auditError: null as string | null,
  },
}));

vi.mock("../utils/api/client", () => ({
  isTauri: () => true,
}));

vi.mock("../utils/api", () => ({
  bindUpstreamToClaudeProfile: vi.fn(),
  dismissHint: vi.fn(),
  getHideIpMode: vi.fn(async () => false),
  getPersonaRiskReport: vi.fn(async () => null),
  markWhatsNewV3Seen: vi.fn(),
  onDeepLink: vi.fn(async () => () => {}),
  onGuardRecoveredToTrusted: vi.fn(async () => () => {}),
  onOpenPaymentCheck: vi.fn(async () => () => {}),
  onRouteRecovered: vi.fn(async () => () => {}),
  onRouteUnavailable: vi.fn(async (cb: (info: RouteUnavailablePayload) => void) => {
    spies.routeUnavailableCb = cb;
    return () => {};
  }),
  onShutdownProgress: vi.fn(async () => () => {}),
  setHideIpMode: vi.fn(),
  takePendingDeepLink: vi.fn(async () => null),
  upsertRoute: vi.fn(),
}));

vi.mock("../shared/hooks", () => ({
  useNavigation: () => ({
    currentRoute: { page: "home" },
    push: vi.fn(),
    reset: vi.fn(),
    goHome: vi.fn(),
    goTab: vi.fn(),
    openGuide: vi.fn(),
    openSubscription: vi.fn(),
  }),
  useToasts: () => ({ toasts: [], showToast: spies.showToast, dismissToast: vi.fn(), dismissByPrefix: spies.dismissByPrefix }),
  useGatewayStats: () => ({ gatewayStats: null, refreshGatewayStats: vi.fn() }),
  useGatewayState: () => ({
    reports: {},
    activeReport: spies.gwState.activeReport,
    state: null,
    refreshing: spies.gwState.refreshing,
    auditError: spies.gwState.auditError,
    startupPending: false,
    currentIp: "--",
    sysproxyActive: true,
    setSysproxyActive: vi.fn(),
    autoUpdateEnabled: true,
    setAutoUpdateEnabled: vi.fn(),
    runFullAudit: vi.fn(),
    refreshState: vi.fn(async () => {}),
    refreshRoutes: spies.refreshRoutes,
    guardPauseStatus: null,
    invalidateReports: vi.fn(),
  }),
  useProtectionToggles: () => ({
    setKillswitchFrozen: vi.fn(),
    protection: undefined,
    syncProtectionStatus: vi.fn(),
  }),
  usePinning: () => ({}),
  useTimezoneSync: () => ({ handleSyncTz: vi.fn(), openOsClock: vi.fn() }),
  useUpdater: () => ({
    updateInfo: null,
    checkingUpdate: false,
    updaterStatus: null,
    setShowUpdateModal: vi.fn(),
    handleCheckUpdates: vi.fn(),
    applyUpdateProgress: vi.fn(),
    applyUpdateAvailable: vi.fn(),
    applyUpdateStatus: vi.fn(),
  }),
  useInterception: () => ({ setInterceptPayload: vi.fn() }),
  useClaudeBackup: () => ({ claudeSummary: null, loadClaudeSummary: vi.fn(), handleExportClaude: vi.fn() }),
  useMockScenario: () => ({ scenario: "clean", handleSwitchScenario: vi.fn() }),
  useTrayEvents: vi.fn(),
}));

vi.mock("../shared/hooks/useCoworkGuardWatcher", () => ({
  useCoworkGuardWatcher: () => ({ status: null, needsRepair: false }),
}));

vi.mock("../features/onboarding", () => ({
  useOnboarding: () => ({ open: false, start: vi.fn(), finish: vi.fn() }),
}));

vi.mock("../features/supporter", () => ({
  useV33ShellController: () => ({
    handleIncomingDeepLink: vi.fn(),
    setAiRhythmOpen: vi.fn(),
    setSupporterOpen: vi.fn(),
  }),
}));

import { processRouteUnavailableEvent, ROUTE_UNAVAILABLE_TOAST_COOLDOWN_MS } from "./routeUnavailableToast";
import { useAppShellController } from "./useAppShellController";

const payload = (overrides: Partial<RouteUnavailablePayload> = {}): RouteUnavailablePayload => ({
  route_id: "r-us-1",
  provider: "anthropic",
  reason: "unreachable",
  message: "timed out",
  vpn_conflict: null,
  ...overrides,
});

describe("F5: route://unavailable toast 30s deduplication", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-03T12:00:00Z"));
    vi.clearAllMocks();
    spies.routeUnavailableCb = null;
    hookRuntime.reset();
  });

  afterEach(() => {
    hookRuntime.reset();
    vi.useRealTimers();
  });

  it("processRouteUnavailableEvent deduplicates per route_id:provider:reason within 30s and expires after 30s", () => {
    const map = new Map<string, number>();

    const first = processRouteUnavailableEvent(payload(), map, 1_000);
    expect(first.toast).not.toBeNull();

    // Same key 5s later -> suppressed
    const dup5s = processRouteUnavailableEvent(payload({ message: "timed out again" }), map, 6_000);
    expect(dup5s.toast).toBeNull();

    // Different reason or provider -> allowed
    const diffReason = processRouteUnavailableEvent(payload({ reason: "expired" }), map, 6_000);
    expect(diffReason.toast).not.toBeNull();
    const diffProvider = processRouteUnavailableEvent(payload({ provider: "openai" }), map, 6_000);
    expect(diffProvider.toast).not.toBeNull();

    // After 30s cooldown -> allowed again
    const afterCooldown = processRouteUnavailableEvent(
      payload(),
      map,
      1_000 + ROUTE_UNAVAILABLE_TOAST_COOLDOWN_MS,
    );
    expect(afterCooldown.toast).not.toBeNull();
  });

  it("useAppShellController onRouteUnavailable suppresses repeated toasts for 30s", async () => {
    hookRuntime.beginRender();
    useAppShellController();
    hookRuntime.flushEffects();
    await Promise.resolve();

    expect(spies.routeUnavailableCb).toBeTypeOf("function");

    spies.routeUnavailableCb!(payload());
    spies.routeUnavailableCb!(payload());
    vi.advanceTimersByTime(5_000);
    spies.routeUnavailableCb!(payload());
    expect(spies.showToast).toHaveBeenCalledTimes(1);
    expect(spies.refreshRoutes).toHaveBeenCalledTimes(3);

    // Different provider emits immediately
    spies.routeUnavailableCb!(payload({ provider: "gemini" }));
    expect(spies.showToast).toHaveBeenCalledTimes(2);

    // Past 30s cooldown emits again
    vi.advanceTimersByTime(ROUTE_UNAVAILABLE_TOAST_COOLDOWN_MS);
    spies.routeUnavailableCb!(payload());
    expect(spies.showToast).toHaveBeenCalledTimes(3);
  });

  it("useAppShellController очищает routeUnavailableBanner и route-unavailable: тосты после успешного аудита (refreshing true -> false)", async () => {
    spies.gwState = { activeReport: null, refreshing: false, auditError: null };
    let ctrl!: ReturnType<typeof useAppShellController>;
    const rerender = () => {
      hookRuntime.beginRender();
      ctrl = useAppShellController();
      hookRuntime.flushEffects();
    };

    rerender();
    await Promise.resolve();

    spies.routeUnavailableCb!(payload());
    rerender();
    expect(ctrl.routeUnavailableBanner).not.toBeNull();

    // Начался аудит (refreshing: true)
    spies.gwState = { activeReport: null, refreshing: true, auditError: null };
    rerender();
    expect(ctrl.routeUnavailableBanner).not.toBeNull();

    // Аудит завершился с ошибкой -> баннер остаётся
    spies.gwState = { activeReport: null, refreshing: false, auditError: "network error" };
    rerender();
    expect(ctrl.routeUnavailableBanner).not.toBeNull();
    expect(spies.dismissByPrefix).not.toHaveBeenCalledWith("route-unavailable:");

    // Повторный аудит (refreshing: true -> false) с валидным отчётом и auditError=null -> баннер и тосты сбрасываются
    spies.gwState = { activeReport: null, refreshing: true, auditError: null };
    rerender();
    spies.gwState = { activeReport: { provider: "anthropic" }, refreshing: false, auditError: null };
    rerender();
    rerender();

    expect(ctrl.routeUnavailableBanner).toBeNull();
    expect(spies.dismissByPrefix).toHaveBeenCalledWith("route-unavailable:");
  });
});
