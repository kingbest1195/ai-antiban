import { afterEach, describe, expect, it, vi } from "vitest";

const hookRuntime = vi.hoisted(() => {
  let states: unknown[] = [];
  let refs: Array<{ current: unknown }> = [];
  let effects: Array<() => void | (() => void)> = [];
  let cleanups: Array<(() => void) | void> = [];
  let stateIdx = 0;
  let refIdx = 0;
  let onRender: (() => void) | null = null;

  return {
    reset(renderFn: () => void) {
      cleanups.forEach((c) => c?.());
      states = [];
      refs = [];
      effects = [];
      cleanups = [];
      stateIdx = 0;
      refIdx = 0;
      onRender = renderFn;
    },
    beginRender() {
      stateIdx = 0;
      refIdx = 0;
      effects = [];
    },
    flush() {
      const pending = effects.splice(0);
      for (const fn of pending) cleanups.push(fn());
    },
    unmount() {
      cleanups.forEach((c) => c?.());
      cleanups = [];
    },
    useState<T>(init: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = stateIdx++;
      if (!(idx in states)) states[idx] = typeof init === "function" ? (init as () => T)() : init;
      const set = (next: T | ((prev: T) => T)) => {
        const cur = states[idx] as T;
        states[idx] = typeof next === "function" ? (next as (prev: T) => T)(cur) : next;
        onRender?.();
      };
      return [states[idx] as T, set];
    },
    useRef<T>(init: T): { current: T } {
      const idx = refIdx++;
      if (!refs[idx]) refs[idx] = { current: init };
      return refs[idx] as { current: T };
    },
    useCallback<T>(fn: T): T {
      return fn;
    },
    useMemo<T>(fn: () => T): T {
      return fn();
    },
    useEffect(fn: () => void | (() => void)) {
      effects.push(fn);
    },
  };
});

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: hookRuntime.useState,
    useRef: hookRuntime.useRef,
    useCallback: hookRuntime.useCallback,
    useMemo: hookRuntime.useMemo,
    useEffect: hookRuntime.useEffect,
  };
});

import {
  GUARDIAN_EASTER_REPLIES,
  GUARDIAN_REPLY_DURATION_MS,
  useMascotExplain,
} from "./mascotExplain";

describe("useMascotExplain: пасхалки Стража Заставы", () => {
  afterEach(() => {
    hookRuntime.unmount();
    vi.useRealTimers();
  });

  it("при guardian=false клик не возвращает реплик, при guardian=true переключает тёплые реплики и скрывает по таймеру", () => {
    vi.useFakeTimers();
    let guardian = false;
    let res!: ReturnType<typeof useMascotExplain>;
    const render = () => {
      hookRuntime.beginRender();
      res = useMascotExplain({ protectionOn: true, guardian });
    };

    hookRuntime.reset(render);
    render();
    hookRuntime.flush();

    expect(res.triggerGuardianReply()).toBeNull();
    expect(res.entry).toBeNull();
    expect(res.isTalking).toBe(false);

    guardian = true;
    render();
    const first = res.triggerGuardianReply();
    expect(first).toEqual(GUARDIAN_EASTER_REPLIES[0]);
    expect(res.entry).toEqual(GUARDIAN_EASTER_REPLIES[0]);
    expect(res.isTalking).toBe(true);

    const second = res.triggerGuardianReply();
    expect(second).toEqual(GUARDIAN_EASTER_REPLIES[1]);
    expect(res.entry).toEqual(GUARDIAN_EASTER_REPLIES[1]);

    vi.advanceTimersByTime(GUARDIAN_REPLY_DURATION_MS);
    expect(res.entry).toBeNull();
    expect(res.isTalking).toBe(false);
  });
});
