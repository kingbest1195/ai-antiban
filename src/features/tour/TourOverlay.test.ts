import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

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
    beginRender() { cursor = 0; },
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
            if (!scheduled && currentRender) {
              scheduled = true;
              queueMicrotask(() => {
                scheduled = false;
                if (currentRender) {
                  currentRender();
                  flushEffects();
                }
              });
            }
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

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useState(init) : actual.useState(init)) as typeof actual.useState,
    useRef: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useRef(init) : actual.useRef(init)) as typeof actual.useRef,
    useCallback: ((fn: (...args: never[]) => unknown, deps: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useCallback(fn, deps) : actual.useCallback(fn, deps)) as typeof actual.useCallback,
    useMemo: ((fn: () => unknown, deps: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useMemo(fn, deps) : actual.useMemo(fn, deps)) as typeof actual.useMemo,
    useEffect: ((fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps)) as typeof actual.useEffect,
    useLayoutEffect: ((fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useLayoutEffect(fn, deps)) as typeof actual.useLayoutEffect,
    useContext: ((ctx: React.Context<unknown>) =>
      hookRuntime.isActive()
        ? (ctx as unknown as { _currentValue: unknown })._currentValue
        : actual.useContext(ctx)) as typeof actual.useContext,
  };
});

import { TOUR_STEPS, TourOverlay } from "./index";

describe("TourOverlay — ленивое монтирование целевого раздела", () => {
  const originalWindow = globalThis.window;
  const originalDocument = (globalThis as { document?: unknown }).document;
  const originalMutationObserver = (globalThis as { MutationObserver?: unknown }).MutationObserver;

  beforeEach(() => {
    Object.defineProperty(globalThis, "window", {
      value: {
        innerWidth: 1024,
        requestAnimationFrame: () => 0,
        cancelAnimationFrame: () => {},
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      },
      configurable: true,
      writable: true,
    });
  });

  afterEach(() => {
    hookRuntime.unmount();
    if (originalWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      Object.defineProperty(globalThis, "window", { value: originalWindow, configurable: true, writable: true });
    }
    if (originalDocument === undefined) {
      delete (globalThis as { document?: unknown }).document;
    } else {
      Object.defineProperty(globalThis, "document", { value: originalDocument, configurable: true, writable: true });
    }
    if (originalMutationObserver === undefined) {
      delete (globalThis as { MutationObserver?: unknown }).MutationObserver;
    } else {
      Object.defineProperty(globalThis, "MutationObserver", {
        value: originalMutationObserver,
        configurable: true,
        writable: true,
      });
    }
  });

  it("подсвечивает [data-tour-active='true'] и скроллит цель через MutationObserver, когда [data-tour] появляется после смены шага", async () => {
    const appsStep = TOUR_STEPS.find((s) => s.section === "apps")!;
    const claudeStep = TOUR_STEPS.find((s) => s.section === "claude")!;
    expect(appsStep).toBeTruthy();
    expect(claudeStep).toBeTruthy();

    let targetMounted = false;
    const attrs = new Map<string, string>();
    const scrollIntoView = vi.fn();
    const targetEl = {
      closest: () => null,
      setAttribute: (k: string, v: string) => attrs.set(k, v),
      removeAttribute: (k: string) => attrs.delete(k),
      getAttribute: (k: string) => attrs.get(k) ?? null,
      scrollIntoView,
      getBoundingClientRect: () => ({ left: 80, top: 70, right: 400, bottom: 150, width: 320, height: 80 }),
    } as unknown as HTMLElement;

    const mainEl = {
      closest: () => mainEl,
      querySelector: () => null,
      getBoundingClientRect: () => ({ left: 64, top: 0, right: 1024, bottom: 720, width: 960, height: 720 }),
    } as unknown as HTMLElement;

    const observers: Array<{
      callback: () => void;
      observedTarget: unknown;
      disconnected: boolean;
    }> = [];

    class MockMutationObserver {
      private record: { callback: () => void; observedTarget: unknown; disconnected: boolean };
      constructor(callback: () => void) {
        this.record = { callback, observedTarget: null, disconnected: false };
        observers.push(this.record);
      }
      observe(target: unknown) {
        this.record.observedTarget = target;
      }
      disconnect() {
        this.record.disconnected = true;
      }
    }

    Object.defineProperty(globalThis, "MutationObserver", {
      value: MockMutationObserver,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, "document", {
      value: {
        body: mainEl,
        documentElement: mainEl,
        querySelectorAll: (selector: string) =>
          targetMounted && selector === `[data-tour="${appsStep.targetId}"]` ? [targetEl] : [],
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      },
      configurable: true,
      writable: true,
    });

    let tree!: ReactElement;
    let currentStep = appsStep;
    const renderOverlay = () => {
      hookRuntime.beginRender();
      tree = TourOverlay({
        open: true,
        step: currentStep,
        stepIndex: 3,
        totalSteps: TOUR_STEPS.length,
        onPrev: vi.fn(),
        onNext: vi.fn(),
        onSkip: vi.fn(),
      }) as ReactElement;
    };

    hookRuntime.reset(renderOverlay);
    renderOverlay();
    hookRuntime.flushEffects();

    expect(tree).toBeTruthy();
    expect(attrs.get("data-tour-active")).toBeUndefined();
    expect(scrollIntoView).not.toHaveBeenCalled();
    expect(observers.length).toBe(1);
    expect(observers[0].observedTarget).toBe(mainEl);
    expect(observers[0].disconnected).toBe(false);

    // Второй коммит AppShell (visitedPages добавил раздел и смонтировал [data-tour])
    targetMounted = true;
    observers[0].callback();
    await Promise.resolve();

    expect(observers[0].disconnected).toBe(true);
    expect(attrs.get("data-tour-active")).toBe("true");
    expect(scrollIntoView).toHaveBeenCalledTimes(1);

    // Смена шага очищает подсветку и подключает новый observer; unmount отключает его
    targetMounted = false;
    currentStep = claudeStep;
    renderOverlay();
    hookRuntime.flushEffects();
    expect(attrs.get("data-tour-active")).toBeUndefined();
    expect(observers.length).toBe(2);
    expect(observers[1].disconnected).toBe(false);

    hookRuntime.unmount();
    expect(observers[1].disconnected).toBe(true);
  });
});
