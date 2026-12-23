import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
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
    rerender() {
      if (currentRender) {
        currentRender();
        flushEffects();
      }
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
    useEffect: ((fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps)) as typeof actual.useEffect,
  };
});

import { computeDocumentVisible, useDocumentVisible } from "./useDocumentVisible";

describe("useDocumentVisible", () => {
  afterEach(() => {
    hookRuntime.unmount();
    vi.unstubAllGlobals();
  });

  it("computeDocumentVisible корректно объединяет visibilityState, externalVisible и pauseOnBlur", () => {
    expect(computeDocumentVisible({ visibilityState: "visible", windowFocused: true })).toBe(true);
    expect(computeDocumentVisible({ visibilityState: "hidden", windowFocused: true })).toBe(false);
    expect(computeDocumentVisible({ visibilityState: "visible", windowFocused: true, externalVisible: false })).toBe(false);
    expect(computeDocumentVisible({ visibilityState: "visible", windowFocused: false, pauseOnBlur: false })).toBe(true);
    expect(computeDocumentVisible({ visibilityState: "visible", windowFocused: false, pauseOnBlur: true })).toBe(false);
  });

  it("безопасно работает в SSR без document и считывает начальный visibilityState", () => {
    function Probe({ externalVisible = true }: { externalVisible?: boolean }) {
      const visible = useDocumentVisible({ externalVisible });
      return createElement("div", { "data-visible": String(visible) });
    }

    expect(renderToStaticMarkup(createElement(Probe))).toContain('data-visible="true"');

    vi.stubGlobal("document", {
      visibilityState: "hidden",
      hasFocus: () => true,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    expect(renderToStaticMarkup(createElement(Probe))).toContain('data-visible="false"');

    vi.stubGlobal("document", {
      visibilityState: "visible",
      hasFocus: () => true,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    expect(renderToStaticMarkup(createElement(Probe, { externalVisible: false }))).toContain('data-visible="false"');
  });

  it("отслеживает visibilitychange, вызывает onResume только при hidden -> visible и снимает слушатели", async () => {
    const docListeners = new Map<string, Set<() => void>>();
    const docMock = {
      visibilityState: "visible" as DocumentVisibilityState,
      hasFocus: () => true,
      addEventListener: vi.fn((ev: string, cb: () => void) => {
        if (!docListeners.has(ev)) docListeners.set(ev, new Set());
        docListeners.get(ev)!.add(cb);
      }),
      removeEventListener: vi.fn((ev: string, cb: () => void) => {
        docListeners.get(ev)?.delete(cb);
      }),
    };
    vi.stubGlobal("document", docMock);
    vi.stubGlobal("window", {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });

    const onResume = vi.fn();
    let latest = true;
    const render = () => {
      hookRuntime.beginRender();
      latest = useDocumentVisible({ onResume });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();

    expect(latest).toBe(true);
    expect(onResume).not.toHaveBeenCalled();

    docMock.visibilityState = "hidden";
    docListeners.get("visibilitychange")?.forEach((cb) => cb());
    await Promise.resolve();
    expect(latest).toBe(false);
    expect(onResume).not.toHaveBeenCalled();

    docMock.visibilityState = "visible";
    docListeners.get("visibilitychange")?.forEach((cb) => cb());
    await Promise.resolve();
    expect(latest).toBe(true);
    expect(onResume).toHaveBeenCalledTimes(1);

    // Повторное событие без перехода hidden -> visible не вызывает onResume.
    docListeners.get("visibilitychange")?.forEach((cb) => cb());
    await Promise.resolve();
    expect(onResume).toHaveBeenCalledTimes(1);

    hookRuntime.unmount();
    expect(docMock.removeEventListener).toHaveBeenCalledWith("visibilitychange", expect.any(Function));
  });

  it("поддерживает externalVisible и pauseOnBlur", async () => {
    const winListeners = new Map<string, Set<() => void>>();
    const docMock = {
      visibilityState: "visible" as DocumentVisibilityState,
      hasFocus: () => true,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    };
    vi.stubGlobal("document", docMock);
    vi.stubGlobal("window", {
      addEventListener: vi.fn((ev: string, cb: () => void) => {
        if (!winListeners.has(ev)) winListeners.set(ev, new Set());
        winListeners.get(ev)!.add(cb);
      }),
      removeEventListener: vi.fn((ev: string, cb: () => void) => {
        winListeners.get(ev)?.delete(cb);
      }),
    });

    const onResume = vi.fn();
    let externalVisible = true;
    let latest = true;
    const render = () => {
      hookRuntime.beginRender();
      latest = useDocumentVisible({ externalVisible, pauseOnBlur: true, onResume });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    expect(latest).toBe(true);

    winListeners.get("blur")?.forEach((cb) => cb());
    await Promise.resolve();
    expect(latest).toBe(false);
    expect(onResume).not.toHaveBeenCalled();

    winListeners.get("focus")?.forEach((cb) => cb());
    await Promise.resolve();
    expect(latest).toBe(true);
    expect(onResume).toHaveBeenCalledTimes(1);

    externalVisible = false;
    hookRuntime.rerender();
    expect(latest).toBe(false);

    externalVisible = true;
    hookRuntime.rerender();
    expect(latest).toBe(true);
    expect(onResume).toHaveBeenCalledTimes(2);
  });
});
