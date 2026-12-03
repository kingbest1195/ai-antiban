import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const hookRuntime = vi.hoisted(() => {
  type HookSlot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "memo"; deps: unknown[] | undefined; value: unknown }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };

  let slots: HookSlot[] = [];
  let cursor = 0;
  let pendingEffects: Array<{ slotIdx: number; fn: () => void | (() => void); deps: unknown[] | undefined }> = [];
  let currentRender: (() => void) | null = null;
  let scheduled = false;

  function depsChanged(prev: unknown[] | undefined, next: unknown[] | undefined): boolean {
    if (!prev || !next) return true;
    if (prev.length !== next.length) return true;
    for (let i = 0; i < prev.length; i++) {
      if (!Object.is(prev[i], next[i])) return true;
    }
    return false;
  }

  function flushEffects() {
    const queue = pendingEffects;
    pendingEffects = [];
    for (const item of queue) {
      const slot = slots[item.slotIdx] as Extract<HookSlot, { kind: "effect" }>;
      slot.cleanup?.();
      slot.deps = item.deps;
      const cleanup = item.fn();
      slot.cleanup = typeof cleanup === "function" ? cleanup : undefined;
    }
  }

  function triggerRerender() {
    if (scheduled || !currentRender) return;
    scheduled = true;
    queueMicrotask(() => {
      scheduled = false;
      if (currentRender) {
        currentRender();
        flushEffects();
      }
    });
  }

  return {
    reset(renderFn: () => void) {
      for (const s of slots) {
        if (s.kind === "effect") s.cleanup?.();
      }
      slots = [];
      cursor = 0;
      pendingEffects = [];
      currentRender = renderFn;
    },
    beginRender() {
      cursor = 0;
    },
    flushEffects,
    unmount() {
      currentRender = null;
      for (const s of slots) {
        if (s.kind === "effect") s.cleanup?.();
      }
      slots = [];
      pendingEffects = [];
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        const val = typeof initial === "function" ? (initial as () => T)() : initial;
        slots.push({ kind: "state", value: val });
      }
      const slot = slots[idx] as Extract<HookSlot, { kind: "state" }>;
      const setState = (next: T | ((prev: T) => T)) => {
        const resolved = typeof next === "function" ? (next as (prev: T) => T)(slot.value as T) : next;
        if (!Object.is(slot.value, resolved)) {
          slot.value = resolved;
          triggerRerender();
        }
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
    useCallback<T extends (...args: never[]) => unknown>(fn: T, deps: unknown[]): T {
      return this.useMemo(() => fn, deps);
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
    useCallback: hookRuntime.useCallback.bind(hookRuntime),
    useMemo: hookRuntime.useMemo.bind(hookRuntime),
    useEffect: hookRuntime.useEffect.bind(hookRuntime),
  };
});

const apiMocks = vi.hoisted(() => ({
  fetchAppState: vi.fn(),
  getInterceptionBehavior: vi.fn(),
  getPopupPosition: vi.fn(),
  getCustomAiDomains: vi.fn(),
  getCliSettings: vi.fn(),
  getSplitTunnelMode: vi.fn(),
  getKeepSystemTzOnExit: vi.fn(),
  getOsTimezoneSyncStatus: vi.fn(),
  getAutostartStatus: vi.fn(),
  getCoworkGuardStatus: vi.fn(),
  onCoworkGuardStatus: vi.fn(),
  previewProtectionChanges: vi.fn(),
  forceCleanOsProxy: vi.fn(),
}));

vi.mock("../../utils/api", () => ({
  addCustomAiDomain: vi.fn(async () => []),
  clearTrustedExceptions: vi.fn(async () => ({})),
  exportDiagnosticBundle: vi.fn(async () => "{}"),
  fetchAppState: apiMocks.fetchAppState,
  forceCleanOsProxy: apiMocks.forceCleanOsProxy,
  getAutostartStatus: apiMocks.getAutostartStatus,
  getCliSettings: apiMocks.getCliSettings,
  getCoworkGuardStatus: apiMocks.getCoworkGuardStatus,
  getCustomAiDomains: apiMocks.getCustomAiDomains,
  getInterceptionBehavior: apiMocks.getInterceptionBehavior,
  getKeepSystemTzOnExit: apiMocks.getKeepSystemTzOnExit,
  getOsTimezoneSyncStatus: apiMocks.getOsTimezoneSyncStatus,
  getPopupPosition: apiMocks.getPopupPosition,
  getSplitTunnelMode: apiMocks.getSplitTunnelMode,
  installOrRepairCoworkGuard: vi.fn(),
  onCoworkGuardStatus: apiMocks.onCoworkGuardStatus,
  openOsDatetimeSettings: vi.fn(),
  previewProtectionChanges: apiMocks.previewProtectionChanges,
  removeCustomAiDomain: vi.fn(async () => []),
  removeTrustedException: vi.fn(async () => ({})),
  resetDismissedHints: vi.fn(async () => {}),
  restoreOsTimezone: vi.fn(),
  setAutostartEnabled: vi.fn(),
  setCliMode: vi.fn(),
  setInterceptionBehavior: vi.fn(),
  setKeepSystemTzOnExit: vi.fn(),
  setPopupPosition: vi.fn(),
  setProviderMonitoring: vi.fn(),
  setProxyGithubOauth: vi.fn(),
  setProxyXOauth: vi.fn(),
  setSplitTunnelMode: vi.fn(),
  setSyncAiTzEnabled: vi.fn(),
  syncAiAgentsTimezone: vi.fn(),
  syncOsTimezone: vi.fn(),
  toggleStrictPinning: vi.fn(),
}));

import { useSettingsController, type UseSettingsControllerParams } from "./useSettingsController";

const flushMicrotasks = async () => {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
  }
};

describe("F4: useSettingsController stability against background prop reference churn", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMocks.fetchAppState.mockResolvedValue({
      disabled_providers: ["gemini"],
      trusted_exceptions: { anthropic: ["1.2.3.4"] },
      proxy_github_oauth: false,
      proxy_x_oauth: false,
    });
    apiMocks.getInterceptionBehavior.mockResolvedValue("ask_popup");
    apiMocks.getPopupPosition.mockResolvedValue("top_right");
    apiMocks.getCustomAiDomains.mockResolvedValue(["example.ai"]);
    apiMocks.getCliSettings.mockResolvedValue({ cli_mode: "ai_only", sync_ai_tz_enabled: false });
    apiMocks.getSplitTunnelMode.mockResolvedValue(false);
    apiMocks.getKeepSystemTzOnExit.mockResolvedValue(false);
    apiMocks.getOsTimezoneSyncStatus.mockResolvedValue(null);
    apiMocks.getAutostartStatus.mockResolvedValue({ enabled: false, active_in_os: false });
    apiMocks.getCoworkGuardStatus.mockResolvedValue(null);
    apiMocks.onCoworkGuardStatus.mockResolvedValue(() => {});
    apiMocks.previewProtectionChanges.mockResolvedValue([
      {
        category: "proxy",
        action: "Системный прокси",
        target: "127.0.0.1:8899",
        description: "Временное правило",
        reversible: true,
      },
    ]);
    apiMocks.forceCleanOsProxy.mockResolvedValue(["Системный прокси очищен"]);
  });

  afterEach(() => {
    hookRuntime.unmount();
  });

  it("does not trigger previewLoading collapse, IPC refetch, or wipe proxyResult when prop array/object references change", async () => {
    let props: UseSettingsControllerParams = {
      open: true,
      autoUpdateEnabled: true,
      onToggleAutoUpdate: vi.fn(async () => {}),
      propBehavior: "ask_popup",
      propPosition: "top_right",
      propCustomDomains: ["example.ai"],
      propDisabledProviders: ["gemini"],
      propTrustedExceptions: { anthropic: ["1.2.3.4"] },
    };

    const previewLoadingTrace: boolean[] = [];
    let latest!: ReturnType<typeof useSettingsController>;

    const render = () => {
      hookRuntime.beginRender();
      latest = useSettingsController(props);
      previewLoadingTrace.push(latest.previewLoading);
    };

    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await flushMicrotasks();

    expect(apiMocks.previewProtectionChanges).toHaveBeenCalledTimes(1);
    expect(apiMocks.fetchAppState).toHaveBeenCalledTimes(1);
    expect(latest.previewItems).toHaveLength(1);
    expect(latest.previewLoading).toBe(false);

    // User runs proxy cleanup -> proxyResult is populated
    await latest.handleCleanOsProxy();
    await flushMicrotasks();
    expect(latest.proxyResult).toEqual({ ok: true, text: "Системный прокси очищен" });

    previewLoadingTrace.length = 0;

    // Simulate background gw.state polling producing fresh array/object references
    for (let i = 0; i < 3; i++) {
      props = {
        ...props,
        propCustomDomains: ["example.ai"],
        propDisabledProviders: ["gemini"],
        propTrustedExceptions: { anthropic: ["1.2.3.4"] },
      };
      render();
      hookRuntime.flushEffects();
      await flushMicrotasks();
    }

    expect(apiMocks.previewProtectionChanges).toHaveBeenCalledTimes(1);
    expect(apiMocks.fetchAppState).toHaveBeenCalledTimes(1);
    expect(previewLoadingTrace.every((v) => v === false)).toBe(true);
    expect(latest.previewLoading).toBe(false);
    expect(latest.previewItems).toHaveLength(1);
    expect(latest.proxyResult).toEqual({ ok: true, text: "Системный прокси очищен" });

    // Re-opening when previewItems are already loaded refreshes silently without previewLoading=true
    let resolveSecondPreview!: (items: typeof latest.previewItems) => void;
    apiMocks.previewProtectionChanges.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveSecondPreview = resolve;
        }),
    );

    props = { ...props, open: false };
    render();
    hookRuntime.flushEffects();

    previewLoadingTrace.length = 0;
    props = { ...props, open: true };
    render();
    hookRuntime.flushEffects();

    expect(apiMocks.previewProtectionChanges).toHaveBeenCalledTimes(2);
    expect(previewLoadingTrace.every((v) => v === false)).toBe(true);
    expect(latest.previewLoading).toBe(false);

    resolveSecondPreview(latest.previewItems);
    await flushMicrotasks();
    expect(latest.previewLoading).toBe(false);
  });
});
