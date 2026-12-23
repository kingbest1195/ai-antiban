// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

const quotaApiMocks = vi.hoisted(() => ({
  getQuotaCockpitSnapshot: vi.fn(),
  getGuardBridgeStatus: vi.fn(),
}));

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "memo"; deps: unknown[] | undefined; value: unknown }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };
  let active = false;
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
    isActive: () => active,
    reset(fn: () => void) {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      active = true;
      slots = [];
      cursor = 0;
      pendingEffects = [];
      currentRender = fn;
    },
    beginRender() {
      cursor = 0;
    },
    flushEffects,
    unmount() {
      active = false;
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
        slots.push({ kind: "effect", deps });
        pendingEffects.push({ slotIdx: idx, fn, deps });
        return;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "effect" }>;
      if (!deps || depsChanged(slot.deps, deps)) {
        pendingEffects.push({ slotIdx: idx, fn, deps });
      }
    },
  };
});

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useState(init) : actual.useState(init)) as typeof actual.useState,
    useRef: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useRef(init) : actual.useRef(init)) as typeof actual.useRef,
    useMemo: ((fn: () => unknown, deps: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useMemo(fn, deps) : actual.useMemo(fn, deps)) as typeof actual.useMemo,
    useCallback: ((fn: (...args: never[]) => unknown, deps: unknown[]) =>
      hookRuntime.isActive()
        ? hookRuntime.useCallback(fn, deps)
        : actual.useCallback(fn, deps)) as typeof actual.useCallback,
    useEffect: ((fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps)) as typeof actual.useEffect,
  };
});

vi.mock("../../utils/api/quotaCockpit", async () => {
  const actual = await vi.importActual<typeof import("../../utils/api/quotaCockpit")>(
    "../../utils/api/quotaCockpit",
  );
  return {
    ...actual,
    getQuotaCockpitSnapshot: (...args: unknown[]) => quotaApiMocks.getQuotaCockpitSnapshot(...args),
  };
});

vi.mock("../../utils/api/guardBridge", async () => {
  const actual = await vi.importActual<typeof import("../../utils/api/guardBridge")>(
    "../../utils/api/guardBridge",
  );
  return {
    ...actual,
    getGuardBridgeStatus: (...args: unknown[]) => quotaApiMocks.getGuardBridgeStatus(...args),
  };
});

import type { QuotaCockpitSnapshot } from "../../utils/api/quotaCockpit";
import { DEFAULT_TRAY_STATE } from "../popups/trayPopoverModel";
import { TrayPopoverWindow } from "../popups/TrayPopoverWindow";
import { useTrayPopoverController } from "../popups/useTrayPopoverController";
import { CooldownBanner } from "./CooldownBanner";
import { OverviewFeedV4 } from "./OverviewFeedV4";
import { QuotaCockpitV4Card } from "./QuotaCockpitV4Card";

const zaMotionCssRaw = readFileSync(new URL("../../styles/za-motion.css", import.meta.url), "utf8");
const zaPopupsCssRaw = readFileSync(new URL("../../styles/za-popups.css", import.meta.url), "utf8");

function makeSnapshot(nowSec: number): QuotaCockpitSnapshot {
  return {
    collectedAt: nowSec,
    proAllowed: false,
    includeNetwork: false,
    networkPaused: false,
    codex: {
      installedOrSeen: true,
      sessionFile: "~/.codex/sessions/mock.jsonl",
      updatedAt: nowSec - 60,
      planType: "plus",
      primaryUsedPercent: 16,
      primaryRemainingPct: 84,
      primaryResetsAt: nowSec + 5400,
      primaryResetInSecs: 5400,
      primaryWindowMinutes: 300,
      secondaryUsedPercent: 25,
      secondaryRemainingPct: 75,
      secondaryResetsAt: nowSec + 86400,
      secondaryResetInSecs: 86400,
      secondaryWindowMinutes: 10080,
      windowExpired: false,
      creditsBalance: null,
      creditsHasCredits: false,
      creditsUnlimited: false,
    },
    claude: {
      installedOrSeen: false,
      activeModel: null,
      window5hActive: false,
      window5hStart: null,
      window5hResetsAt: null,
      window5hResetInSecs: null,
      tokens5h: { inputTokens: 0, outputTokens: 0, cacheCreationInputTokens: 0, cacheReadInputTokens: 0 },
      tokens7d: { inputTokens: 0, outputTokens: 0, cacheCreationInputTokens: 0, cacheReadInputTokens: 0 },
      activeTokens5h: 0,
      activeTokens7d: 0,
      orca5hUsedPct: null,
      orca5hResetsAt: null,
      orca7dUsedPct: null,
      orca7dResetsAt: null,
      orcaSource: null,
      usd5h: 0,
      usd7d: 0,
      sessionsCount: 0,
      filesScanned: 0,
      filesCached: 0,
      filesParsed: 0,
    },
    antigravity: {
      installedOrSeen: false,
      oauthTokenPresent: false,
      oauthTokenMtime: null,
      cliLogPath: null,
      activeModel: null,
      authMethod: null,
      rateLimited: false,
      failedPrecondition: false,
      last429At: null,
      lastFailedPreconditionAt: null,
      recoveryResetsAt: null,
      recoveryRemainingSecs: null,
      sourceLabel: "none",
      healthProbes: [],
      orcaGemini5h: null,
      orcaGemini7d: null,
      orcaThirdParty5h: null,
      orcaThirdParty7d: null,
    },
    deepseek: {
      provider: "deepseek",
      proRequired: true,
      configured: false,
      keyHint: null,
      balanceUsd: null,
      currency: null,
      limitRemainingUsd: null,
      usageDailyUsd: null,
      usageWeeklyUsd: null,
      fetchedAt: null,
      stale: false,
      offline: true,
      status: "pro_required",
      error: null,
    },
    openrouter: {
      provider: "openrouter",
      proRequired: true,
      configured: false,
      keyHint: null,
      balanceUsd: null,
      currency: null,
      limitRemainingUsd: null,
      usageDailyUsd: null,
      usageWeeklyUsd: null,
      fetchedAt: null,
      stale: false,
      offline: true,
      status: "pro_required",
      error: null,
    },
    traySummary: "Codex 84%",
  };
}

function setupVisibilityGlobals(initialState: DocumentVisibilityState = "visible") {
  const docListeners = new Map<string, Set<() => void>>();
  const winListeners = new Map<string, Set<() => void>>();
  const docMock = {
    visibilityState: initialState,
    hasFocus: () => true,
    addEventListener: vi.fn((ev: string, cb: () => void) => {
      if (!docListeners.has(ev)) docListeners.set(ev, new Set());
      docListeners.get(ev)!.add(cb);
    }),
    removeEventListener: vi.fn((ev: string, cb: () => void) => {
      docListeners.get(ev)?.delete(cb);
    }),
  };
  const winMock = {
    setInterval: (...args: Parameters<typeof globalThis.setInterval>) => globalThis.setInterval(...args),
    clearInterval: (...args: Parameters<typeof globalThis.clearInterval>) => globalThis.clearInterval(...args),
    addEventListener: vi.fn((ev: string, cb: () => void) => {
      if (!winListeners.has(ev)) winListeners.set(ev, new Set());
      winListeners.get(ev)!.add(cb);
    }),
    removeEventListener: vi.fn((ev: string, cb: () => void) => {
      winListeners.get(ev)?.delete(cb);
    }),
  };
  vi.stubGlobal("document", docMock);
  vi.stubGlobal("window", winMock);
  return {
    setVisibility(next: DocumentVisibilityState) {
      docMock.visibilityState = next;
      docListeners.get("visibilitychange")?.forEach((cb) => cb());
    },
  };
}

describe("F0.3: WebView2 hidden-window animation & timer pause", () => {
  afterEach(() => {
    hookRuntime.unmount();
    quotaApiMocks.getQuotaCockpitSnapshot.mockReset();
    quotaApiMocks.getGuardBridgeStatus.mockReset();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("CSS содержит animation-play-state: paused для .za-dot--live и .zp-time__big em", () => {
    expect(zaMotionCssRaw).toContain(".za-paused .za-dot--live");
    expect(zaMotionCssRaw).toContain('[data-paused="true"] .za-dot--live');
    expect(zaMotionCssRaw).toContain("animation-play-state: paused;");

    expect(zaPopupsCssRaw).toContain(".zp-paused .zp-time__big em");
    expect(zaPopupsCssRaw).toContain('[data-paused="true"] .zp-time__big em');
    expect(zaPopupsCssRaw).toContain("animation-play-state: paused;");
  });

  it("OverviewFeedV4 и TrayPopoverWindow выставляют классы паузы и data-paused='true' при скрытии", () => {
    setupVisibilityGlobals("visible");
    const feedVisible = renderToStaticMarkup(createElement(OverviewFeedV4, { gatewayStats: null }));
    expect(feedVisible).toContain('data-paused="false"');
    expect(feedVisible).not.toContain("za-paused");

    const trayVisible = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: { ...DEFAULT_TRAY_STATE, popover_visible: true, tz_synced: true },
      }),
    );
    expect(trayVisible).toContain('data-paused="false"');
    expect(trayVisible).not.toContain("zp-paused");

    const trayClosedProp = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: { ...DEFAULT_TRAY_STATE, popover_visible: false, tz_synced: true },
      }),
    );
    expect(trayClosedProp).toContain('data-paused="true"');
    expect(trayClosedProp).toContain("zp-paused");
    expect(trayClosedProp).toContain('data-mascot-paused="true"');

    setupVisibilityGlobals("hidden");
    const feedHidden = renderToStaticMarkup(createElement(OverviewFeedV4, { gatewayStats: null }));
    expect(feedHidden).toContain('data-paused="true"');
    expect(feedHidden).toContain("za-paused");

    const trayHidden = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: { ...DEFAULT_TRAY_STATE, popover_visible: true, tz_synced: true },
      }),
    );
    expect(trayHidden).toContain('data-paused="true"');
    expect(trayHidden).toContain("zp-paused");
  });

  it("CooldownBanner останавливает 1с setInterval в hidden и мгновенно пересчитывает now при возврате в visible", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-20T12:00:00Z"));
    const env = setupVisibilityGlobals("visible");
    const setIntervalSpy = vi.spyOn(globalThis, "setInterval");
    const clearIntervalSpy = vi.spyOn(globalThis, "clearInterval");
    const cooldownUntil = Math.floor(Date.now() / 1000) + 120;

    let rendered: unknown = null;
    const render = () => {
      hookRuntime.beginRender();
      rendered = CooldownBanner({ cooldownUntil });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    expect(rendered).not.toBeNull();
    expect(setIntervalSpy).toHaveBeenCalledTimes(1);

    env.setVisibility("hidden");
    await vi.advanceTimersByTimeAsync(0);
    expect(clearIntervalSpy).toHaveBeenCalled();

    const callsBeforeHiddenWait = setIntervalSpy.mock.calls.length;
    await vi.advanceTimersByTimeAsync(150_000);
    expect(setIntervalSpy.mock.calls.length).toBe(callsBeforeHiddenWait);
    // Пока скрыто, nowSec не тикал — баннер ещё не пересчитался.
    expect(rendered).not.toBeNull();

    // Возврат в visible спустя 150с (таймер уже истёк): мгновенный пересчёт прячет баннер и не запускает новый интервал.
    env.setVisibility("visible");
    await vi.advanceTimersByTimeAsync(0);
    expect(rendered).toBeNull();
    expect(setIntervalSpy.mock.calls.length).toBe(callsBeforeHiddenWait);
  });

  it("QuotaCockpitV4Card ставит на паузу оба интервала (60с и 30с) в hidden и сразу обновляется при возврате", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-20T12:00:00Z"));
    const env = setupVisibilityGlobals("visible");
    quotaApiMocks.getQuotaCockpitSnapshot.mockImplementation(() =>
      Promise.resolve(makeSnapshot(Math.floor(Date.now() / 1000))),
    );
    quotaApiMocks.getGuardBridgeStatus.mockResolvedValue(null);

    const render = () => {
      hookRuntime.beginRender();
      QuotaCockpitV4Card({ onToast: () => {} });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();

    await vi.advanceTimersByTimeAsync(50);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenCalledTimes(1);

    env.setVisibility("hidden");
    await Promise.resolve();

    // 180с в hidden: ни 60с поллинг, ни 30с таймер сброса не крутятся.
    await vi.advanceTimersByTimeAsync(180_000);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenCalledTimes(1);

    // Возврат в visible сразу запускает локальный рефетч (false).
    env.setVisibility("visible");
    await vi.advanceTimersByTimeAsync(10);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenCalledTimes(2);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenLastCalledWith(false);
  });

  it("useTrayPopoverController ставит 30с таймер часов на паузу в hidden и мгновенно обновляет время при возврате", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-20T12:00:00Z"));
    const env = setupVisibilityGlobals("visible");

    const initialState = {
      ...DEFAULT_TRAY_STATE,
      tz_synced: true,
      home_tz: "UTC",
      real_time: null,
      popover_visible: true,
    };
    let ctrl!: ReturnType<typeof useTrayPopoverController>;
    const render = () => {
      hookRuntime.beginRender();
      ctrl = useTrayPopoverController({ initialState });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    expect(ctrl.isVisible).toBe(true);
    expect(ctrl.realClock).toEqual({ hh: "12", mm: "00" });

    env.setVisibility("hidden");
    await vi.advanceTimersByTimeAsync(0);
    expect(ctrl.isVisible).toBe(false);

    // Прошло 5 минут в hidden — часы не тикают на фоне.
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    expect(ctrl.realClock).toEqual({ hh: "12", mm: "00" });

    // При возврате в visible время пересчитывается мгновенно (12:05).
    env.setVisibility("visible");
    await vi.advanceTimersByTimeAsync(0);
    expect(ctrl.isVisible).toBe(true);
    expect(ctrl.realClock).toEqual({ hh: "12", mm: "05" });
  });
});
