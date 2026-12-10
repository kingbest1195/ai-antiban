import { beforeEach, describe, expect, it, vi } from "vitest";
import type { V33State } from "../../utils/api/supporter";

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "memo"; deps: unknown[] | undefined; value: unknown }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };
  let slots: Slot[] = [];
  let cursor = 0;
  let pendingEffects: Array<{ slotIdx: number; fn: () => void | (() => void); deps: unknown[] | undefined }> = [];
  let currentRender: (() => void) | null = null;
  let scheduled = false;

  const depsChanged = (prev: unknown[] | undefined, next: unknown[] | undefined) =>
    !prev || !next || prev.length !== next.length || prev.some((v, i) => !Object.is(v, next[i]));

  function flushEffects() {
    const queue = pendingEffects;
    pendingEffects = [];
    for (const item of queue) {
      const slot = slots[item.slotIdx] as Extract<Slot, { kind: "effect" }>;
      slot.cleanup?.();
      slot.deps = item.deps;
      const cleanup = item.fn();
      slot.cleanup = typeof cleanup === "function" ? cleanup : undefined;
    }
  }

  function trigger() {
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
    reset(fn: () => void) {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      slots = [];
      cursor = 0;
      pendingEffects = [];
      currentRender = fn;
    },
    beginRender() { cursor = 0; },
    flushEffects,
    unmount() {
      currentRender = null;
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      slots = [];
      pendingEffects = [];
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
            trigger();
          }
        },
      ];
    },
    useRef<T>(init: T) {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: init } });
      return (slots[idx] as Extract<Slot, { kind: "ref" }>).value as { current: T };
    },
    useMemo<T>(fn: () => T, deps: unknown[]): T {
      const idx = cursor++;
      if (idx >= slots.length) {
        const value = fn();
        slots.push({ kind: "memo", deps, value });
        return value;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "memo" }>;
      if (depsChanged(slot.deps, deps)) {
        slot.deps = deps;
        slot.value = fn();
      }
      return slot.value as T;
    },
    useCallback<T extends (...args: never[]) => unknown>(fn: T, deps: unknown[]): T {
      return this.useMemo(() => fn, deps);
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "effect", deps: undefined });
        pendingEffects.push({ slotIdx: idx, fn, deps });
        return;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "effect" }>;
      if (depsChanged(slot.deps, deps)) pendingEffects.push({ slotIdx: idx, fn, deps });
    },
  };
});

const mocks = vi.hoisted(() => ({
  getV33State: vi.fn<() => Promise<V33State>>(async () => ({
    star_prompt_dismissed: false,
    ai_dna_hide_vpn: false,
    supporter: null,
  })),
  previewPresetDeepLink: vi.fn(async () => ({
    v: 1,
    name: "Чистый NL",
    preferred_country: "NL",
    ai_domains_only: true,
  })),
  deepLinkListener: null as ((link: string) => void) | null,
  takePendingDeepLink: vi.fn<() => Promise<string | null>>(async () => null),
}));

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: hookRuntime.useState.bind(hookRuntime),
    useRef: hookRuntime.useRef.bind(hookRuntime),
    useCallback: hookRuntime.useCallback.bind(hookRuntime),
    useMemo: hookRuntime.useMemo.bind(hookRuntime),
    useEffect: hookRuntime.useEffect.bind(hookRuntime),
  };
});

vi.mock("../../utils/api/supporter", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api/supporter")>();
  return {
    ...actual,
    getV33State: mocks.getV33State,
    previewPresetDeepLink: mocks.previewPresetDeepLink,
  };
});

vi.mock("../../utils/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api")>();
  return {
    ...actual,
    getHideIpMode: vi.fn(async () => false),
    getPersonaRiskReport: vi.fn(async () => null),
    onDeepLink: vi.fn(async (cb: (link: string) => void) => {
      mocks.deepLinkListener = cb;
      return () => {
        mocks.deepLinkListener = null;
      };
    }),
    onOpenPaymentCheck: vi.fn(async () => () => {}),
    onRouteUnavailable: vi.fn(async () => () => {}),
    onShutdownProgress: vi.fn(async () => () => {}),
    takePendingDeepLink: mocks.takePendingDeepLink,
  };
});

vi.mock("../../shared/hooks", async () => ({
  useNavigation: () => ({
    currentRoute: { page: "home" },
    navStack: [{ page: "home" }],
    checksProvider: undefined,
    guideTarget: undefined,
    guideNavKey: 0,
    cleanRoomNavKey: 0,
    sosNavKey: 0,
    push: vi.fn(),
    pop: vi.fn(),
    reset: vi.fn(),
    goHome: vi.fn(),
    goTab: vi.fn(),
    openGuide: vi.fn(),
    openSubscription: vi.fn(),
  }),
  useToasts: () => ({ toasts: [], showToast: vi.fn(), dismissToast: vi.fn() }),
  useGatewayStats: () => ({ gatewayStats: null, refreshGatewayStats: vi.fn() }),
  useGatewayState: () => ({
    reports: {},
    activeReport: null,
    checksReport: null,
    state: null,
    refreshing: false,
    auditError: null,
    startupPending: false,
    partialAudit: null,
    currentIp: "--",
    currentCountry: "--",
    trustScore: 100,
    coverageSnapshot: null,
    routesSnapshot: null,
    dataAgeMinutes: null,
    sysproxyActive: true,
    setSysproxyActive: vi.fn(),
    autoUpdateEnabled: true,
    setAutoUpdateEnabled: vi.fn(),
    scanLatencyMs: null,
    runFullAudit: vi.fn(),
    runProviderAudit: vi.fn(),
    refreshState: vi.fn(async () => {}),
    refreshRoutes: vi.fn(async () => {}),
    guardPauseStatus: null,
    invalidateReports: vi.fn(),
  }),
  useProtectionToggles: () => ({
    cliProtected: true,
    killswitchFrozen: false,
    setKillswitchFrozen: vi.fn(),
    togglingSysproxy: false,
    handleToggleSysproxy: vi.fn(),
    handleToggleCliProtection: vi.fn(),
    handleToggleKillswitch: vi.fn(),
    syncProtectionStatus: vi.fn(),
    protection: undefined,
  }),
  usePinning: () => ({
    handleCopyIp: vi.fn(),
    handlePinIp: vi.fn(),
    handleUnpinIp: vi.fn(),
    handleToggleStrict: vi.fn(),
    handleAllowProvider: vi.fn(),
    handleUnblockProvider: vi.fn(),
    handleVerifyAndUnblockProvider: vi.fn(),
  }),
  useTimezoneSync: () => ({
    handleSyncTz: vi.fn(),
    syncingTz: false,
    tzSyncedNotice: false,
    osTzStatus: null,
    osTzLoading: false,
    osTzError: null,
    syncOsTimezone: vi.fn(),
    restoreOsTimezone: vi.fn(),
    openOsClock: vi.fn(),
  }),
  useUpdater: () => ({
    updateInfo: null,
    checkingUpdate: false,
    showUpdateModal: false,
    setShowUpdateModal: vi.fn(),
    installingUpdate: false,
    updateProgress: null,
    updaterStatus: null,
    rollbackReleases: [],
    rollbackLoading: false,
    rollbackLoaded: false,
    rollbackError: null,
    rollingBackVersion: null,
    handleCheckUpdates: vi.fn(),
    handleInstallUpdate: vi.fn(),
    handleToggleAutoUpdate: vi.fn(),
    handleLoadRollbackVersions: vi.fn(),
    handleInstallRollback: vi.fn(),
    applyUpdateProgress: vi.fn(),
    applyUpdateAvailable: vi.fn(),
    applyUpdateStatus: vi.fn(),
  }),
  useInterception: () => ({
    interceptPayload: null,
    setInterceptPayload: vi.fn(),
    allowError: null,
    handleAllowInterception: vi.fn(),
    handlePauseUntilNetworkChange: vi.fn(),
    handleSimulate: vi.fn(),
  }),
  useClaudeBackup: () => ({
    claudeSummary: null,
    loadClaudeSummary: vi.fn(),
    handleExportClaude: vi.fn(),
  }),
  useMockScenario: () => ({ scenario: "clean", handleSwitchScenario: vi.fn() }),
  useTrayEvents: vi.fn(),
}));

vi.mock("../../shared/hooks/useCoworkGuardWatcher", () => ({
  useCoworkGuardWatcher: () => ({
    status: null,
    needsRepair: false,
    repairing: false,
    error: null,
    repair: vi.fn(),
    refresh: vi.fn(),
  }),
}));

vi.mock("../../features/onboarding", () => ({
  useOnboarding: () => ({ open: false, run: 0, initialStep: 0, start: vi.fn(), finish: vi.fn() }),
}));

import { useAppShellController } from "../useAppShellController";

async function tick() {
  await Promise.resolve();
  await new Promise((r) => setTimeout(r, 0));
}

describe("useAppShellController: E2E pre-routing deep-links & live guardian refresh", () => {
  beforeEach(() => {
    mocks.deepLinkListener = null;
    mocks.takePendingDeepLink.mockResolvedValue(null);
    mocks.getV33State.mockResolvedValue({
      star_prompt_dismissed: false,
      ai_dna_hide_vpn: false,
      supporter: null,
    });
  });

  it("разводит supporter, preset и KeyV2 через onDeepLink до DeepLinkModal и обновляет isGuardian при активации", async () => {
    let ctrl!: ReturnType<typeof useAppShellController>;
    const render = () => {
      hookRuntime.beginRender();
      ctrl = useAppShellController();
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await tick();

    expect(mocks.deepLinkListener).not.toBeNull();
    expect(ctrl.v33.isGuardian).toBe(false);

    // 1. Supporter deep-link -> открывает SupporterModal, НЕ DeepLinkModal
    mocks.deepLinkListener!("zastava://supporter/eyJ2IjoxfQ.dGVzdHNpZw");
    await tick();
    expect(ctrl.v33.supporterDeepLink).toBe("zastava://supporter/eyJ2IjoxfQ.dGVzdHNpZw");
    expect(ctrl.pendingDeepLinkKey).toBeNull();
    ctrl.v33.consumeSupporterDeepLink();
    await tick();
    expect(ctrl.v33.supporterDeepLink).toBeNull();
    expect(ctrl.v33.supporterOpen).toBe(true);
    ctrl.v33.closeSupporter();
    await tick();
    expect(ctrl.v33.supporterDeepLink).toBeNull();
    expect(ctrl.v33.supporterOpen).toBe(false);

    // 2. Preset deep-link -> открывает PresetImportModal, НЕ DeepLinkModal
    mocks.deepLinkListener!("zastava://preset/eyJ2IjoxLCJuYW1lIjoiTkwifQ");
    await tick();
    expect(ctrl.v33.presetDeepLink).toBe("zastava://preset/eyJ2IjoxLCJuYW1lIjoiTkwifQ");
    expect(ctrl.pendingDeepLinkKey).toBeNull();
    ctrl.v33.clearPresetDeepLink();
    await tick();
    expect(ctrl.v33.presetDeepLink).toBeNull();

    // 3. KeyV2 -> проходит в штатный DeepLinkModal
    const keyV2 = "zastava://" + btoa(JSON.stringify({ label: "NL", country: "NL", exit_ip: "1.2.3.4", entry: [{ proto: "https", host: "1.2.3.4", port: 443 }] })).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    mocks.deepLinkListener!(keyV2);
    await tick();
    expect(ctrl.pendingDeepLinkKey).toBe(keyV2);

    // 4. Активация ключа Стража перечитывает getV33State() и обновляет isGuardian live
    const activatedSupporter = {
      v: 1,
      kid: "g1",
      tier: "guardian",
      goal_id: "goal1_apple_dev",
      issued_at: 1795790000,
      activated_at: 1795790100,
      nonce: "abc",
      tg_hash: "1234",
    };
    mocks.getV33State.mockResolvedValueOnce({
      star_prompt_dismissed: false,
      ai_dna_hide_vpn: false,
      supporter: activatedSupporter,
    });
    await ctrl.v33.handleSupporterChange(activatedSupporter);
    await tick();
    expect(ctrl.v33.isGuardian).toBe(true);
    expect(mocks.getV33State).toHaveBeenCalledTimes(2);

    hookRuntime.unmount();
  });
});
