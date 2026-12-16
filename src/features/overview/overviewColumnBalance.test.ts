import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const hookState = vi.hoisted(() => {
  let states: unknown[] = [];
  let stateIdx = 0;
  let refs: Array<{ current: unknown }> = [];
  let refIdx = 0;
  let effects: Array<() => void | (() => void)> = [];
  let cleanups: Array<() => void> = [];
  let setStateCount = 0;

  return {
    reset() {
      for (const fn of cleanups) fn();
      cleanups = [];
      states = [];
      stateIdx = 0;
      refs = [];
      refIdx = 0;
      effects = [];
      setStateCount = 0;
    },
    beginRender() {
      stateIdx = 0;
      refIdx = 0;
      effects = [];
    },
    flushEffects() {
      for (const eff of effects) {
        const cleanup = eff();
        if (typeof cleanup === "function") cleanups.push(cleanup);
      }
      effects = [];
    },
    getSetStateCount: () => setStateCount,
    getState: <T,>(idx: number) => states[idx] as T,
    useState<T>(init: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = stateIdx++;
      if (!(idx in states)) {
        states[idx] = typeof init === "function" ? (init as () => T)() : init;
      }
      const setter = (next: T | ((prev: T) => T)) => {
        const prev = states[idx] as T;
        const resolved = typeof next === "function" ? (next as (p: T) => T)(prev) : next;
        if (!Object.is(prev, resolved)) {
          states[idx] = resolved;
          setStateCount++;
        }
      };
      return [states[idx] as T, setter];
    },
    useRef<T>(init: T): { current: T } {
      const idx = refIdx++;
      if (!(idx in refs)) refs[idx] = { current: init };
      return refs[idx] as { current: T };
    },
    useEffect(fn: () => void | (() => void)) {
      effects.push(fn);
    },
    useMemo<T>(fn: () => T): T {
      return fn();
    },
  };
});

vi.mock("react", () => ({
  useState: hookState.useState,
  useRef: hookState.useRef,
  useEffect: hookState.useEffect,
  useMemo: hookState.useMemo,
}));

import { balanceOverviewColumns, measureIntrinsicCardHeight, useOverviewColumnBalance } from "./overviewColumnBalance";

describe("overviewColumnBalance", () => {
  const originalResizeObserver = globalThis.ResizeObserver;
  const originalRaf = globalThis.requestAnimationFrame;
  const originalCancelRaf = globalThis.cancelAnimationFrame;

  beforeEach(() => {
    hookState.reset();
    globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => {
      cb(0);
      return 1;
    }) as typeof requestAnimationFrame;
    globalThis.cancelAnimationFrame = vi.fn();
  });

  afterEach(() => {
    hookState.reset();
    globalThis.ResizeObserver = originalResizeObserver;
    globalThis.requestAnimationFrame = originalRaf;
    globalThis.cancelAnimationFrame = originalCancelRaf;
  });

  it("в compact-режиме отключает ResizeObserver и не вызывает setHeights", () => {
    const observe = vi.fn();
    const disconnect = vi.fn();
    const ctorSpy = vi.fn();

    globalThis.ResizeObserver = class {
      constructor(cb: ResizeObserverCallback) {
        ctorSpy(cb);
      }
      observe = observe;
      unobserve = vi.fn();
      disconnect = disconnect;
    } as unknown as typeof ResizeObserver;

    const feedEl = { getBoundingClientRect: () => ({ height: 320 }) } as unknown as HTMLElement;
    const adviceEl = { getBoundingClientRect: () => ({ height: 240 }) } as unknown as HTMLElement;

    hookState.beginRender();
    const result = useOverviewColumnBalance({
      compact: true,
      attnCount: 1,
      showWeek: true,
      showStar: true,
      feedCardRef: { current: feedEl },
      adviceCardRef: { current: adviceEl },
    });
    hookState.flushEffects();

    expect(ctorSpy).not.toHaveBeenCalled();
    expect(observe).not.toHaveBeenCalled();
    expect(hookState.getSetStateCount()).toBe(0);
    expect(result).toEqual({
      weekLeft: false,
      weekRight: true,
      starLeft: false,
      starRight: true,
      feedRows: 6,
    });
  });

  it("в !compact-режиме игнорирует дельту < 6px и обновляет высоты только при >= 6px", () => {
    let observerCb: ResizeObserverCallback | undefined;
    const observe = vi.fn();
    const disconnect = vi.fn();

    globalThis.ResizeObserver = class {
      constructor(cb: ResizeObserverCallback) {
        observerCb = cb;
      }
      observe = observe;
      unobserve = vi.fn();
      disconnect = disconnect;
    } as unknown as typeof ResizeObserver;

    const triggerResize = () => {
      if (!observerCb) throw new Error("ResizeObserver callback was not registered");
      observerCb([], {} as ResizeObserver);
    };

    let leftHeight = 300;
    let rightHeight = 320;
    const feedEl = { getBoundingClientRect: () => ({ height: leftHeight }) } as unknown as HTMLElement;
    const adviceEl = { getBoundingClientRect: () => ({ height: rightHeight }) } as unknown as HTMLElement;

    hookState.beginRender();
    useOverviewColumnBalance({
      compact: false,
      attnCount: 1,
      showWeek: true,
      showStar: true,
      feedCardRef: { current: feedEl },
      adviceCardRef: { current: adviceEl },
    });
    hookState.flushEffects();

    expect(observe).toHaveBeenCalledTimes(2);
    expect(hookState.getSetStateCount()).toBe(1);
    expect(hookState.getState<{ left?: number; right?: number }>(0)).toEqual({
      left: 333,
      right: 320,
    });

    // Субпиксельное / мелкое колебание < 6px не должно вызывать обновление состояния
    leftHeight = 304;
    rightHeight = 325;
    triggerResize();
    expect(hookState.getSetStateCount()).toBe(1);
    expect(hookState.getState<{ left?: number; right?: number }>(0)).toEqual({
      left: 333,
      right: 320,
    });

    // Изменение >= 6px должно обновить высоты
    leftHeight = 306;
    triggerResize();
    expect(hookState.getSetStateCount()).toBe(2);
    expect(hookState.getState<{ left?: number; right?: number }>(0)).toEqual({
      left: 339,
      right: 320,
    });
  });

  it("balanceOverviewColumns держит обе карточки справа и feedRows=6 в compact-режиме", () => {
    expect(
      balanceOverviewColumns({
        compact: true,
        attnCount: 0,
        leftBaseHeight: 500,
        rightBaseHeight: 100,
      }),
    ).toEqual({
      weekLeft: false,
      weekRight: true,
      starLeft: false,
      starRight: true,
      feedRows: 6,
    });
  });

  it("нормализует высоту левой карточки к 6 строкам в wide-режиме и не осциллирует при изменении feedRows", () => {
    let triggerResize: () => void = () => {};
    let leftHeight = 300;
    const rightHeight = 400;

    globalThis.ResizeObserver = class {
      constructor(cb: ResizeObserverCallback) {
        triggerResize = () => cb([], this as unknown as ResizeObserver);
      }
      observe = vi.fn();
      unobserve = vi.fn();
      disconnect = vi.fn();
    } as unknown as typeof ResizeObserver;

    const feedEl = { getBoundingClientRect: () => ({ height: leftHeight }) } as unknown as HTMLElement;
    const adviceEl = { getBoundingClientRect: () => ({ height: rightHeight }) } as unknown as HTMLElement;

    hookState.beginRender();
    const initial = useOverviewColumnBalance({
      compact: false,
      attnCount: 0,
      showWeek: false,
      showStar: false,
      feedCardRef: { current: feedEl },
      adviceCardRef: { current: adviceEl },
    });
    expect(initial.feedRows).toBe(5);
    hookState.flushEffects();

    // После первого замера (300 при 5 строках -> нормализовано к 333 при 6 строках) right=400 => feedRows=8
    hookState.beginRender();
    const expanded = useOverviewColumnBalance({
      compact: false,
      attnCount: 0,
      showWeek: false,
      showStar: false,
      feedCardRef: { current: feedEl },
      adviceCardRef: { current: adviceEl },
    });
    expect(expanded.feedRows).toBe(8);
    const setCountAfterFirst = hookState.getSetStateCount();

    // Симулируем рост DOM-карточки ленты до 8 строк: 333 + (8 - 6) * 33 = 399
    leftHeight = 333 + (expanded.feedRows - 6) * 33;
    triggerResize();

    // После нормализации базовая высота остаётся 333 -> setState не вызывается повторно
    expect(hookState.getSetStateCount()).toBe(setCountAfterFirst);
    expect(hookState.getState<{ left?: number; right?: number }>(0)).toEqual({
      left: 333,
      right: 400,
    });
  });

  it("measureIntrinsicCardHeight игнорирует растяжение .za-fill и auto-отступ .za-feed__foot", () => {
    const originalGetComputedStyle = globalThis.getComputedStyle;
    const makeChild = (h: number, isFoot = false) => ({
      classList: { contains: (cls: string) => isFoot && cls === "za-feed__foot" },
      getBoundingClientRect: () => ({ height: h }),
      _style: { display: "flex", marginTop: isFoot ? "180px" : "12px", marginBottom: "0px" },
    });
    const head = { ...makeChild(24), _style: { display: "flex", marginTop: "0px", marginBottom: "8px" } };
    const feed = { ...makeChild(198), _style: { display: "flex", marginTop: "12px", marginBottom: "0px" } };
    const foot = makeChild(38, true);

    const stretchedCard = {
      classList: { contains: (cls: string) => cls === "za-fill" },
      getBoundingClientRect: () => ({ height: 680 }),
      children: [head, feed, foot],
      _style: {
        paddingTop: "16px",
        paddingBottom: "16px",
        borderTopWidth: "0px",
        borderBottomWidth: "0px",
        rowGap: "0px",
        gap: "0px",
      },
    } as unknown as HTMLElement;

    globalThis.getComputedStyle = ((el: { _style?: Record<string, string> }) => el._style ?? {}) as unknown as typeof getComputedStyle;
    try {
      // 16+16 + 24+8 + 198+12 + 38 (foot marginTop 180px игнорируется) = 312, а не 680
      expect(measureIntrinsicCardHeight(stretchedCard)).toBe(312);
    } finally {
      globalThis.getComputedStyle = originalGetComputedStyle;
    }
  });
});
