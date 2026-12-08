import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };

  let slots: Slot[] = [];
  let cursor = 0;
  let pending: Array<{ idx: number; fn: () => void | (() => void); deps: unknown[] | undefined }> = [];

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
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      slots = [];
      cursor = 0;
      pending = [];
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
        const cleanup = item.fn();
        slot.cleanup = typeof cleanup === "function" ? cleanup : undefined;
        slot.deps = item.deps;
      }
    },
    useState<T>(init: T): [T, (next: T) => void] {
      const idx = cursor++;
      if (!slots[idx]) {
        slots[idx] = { kind: "state", value: typeof init === "function" ? (init as () => T)() : init };
      }
      const slot = slots[idx] as Extract<Slot, { kind: "state" }>;
      const setState = (next: T) => {
        slot.value = typeof next === "function" ? (next as (prev: T) => T)(slot.value as T) : next;
      };
      return [slot.value as T, setState];
    },
    useRef<T>(init: T): { current: T } {
      const idx = cursor++;
      if (!slots[idx]) slots[idx] = { kind: "ref", value: { current: init } };
      return (slots[idx] as Extract<Slot, { kind: "ref" }>).value as { current: T };
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = cursor++;
      const slot = slots[idx] as Extract<Slot, { kind: "effect" }> | undefined;
      if (!slot) {
        slots[idx] = { kind: "effect", deps: undefined };
        pending.push({ idx, fn, deps });
      } else if (depsChanged(slot.deps, deps)) {
        pending.push({ idx, fn, deps });
      }
    },
  };
});

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: hookRuntime.useState,
    useRef: hookRuntime.useRef,
    useEffect: hookRuntime.useEffect,
  };
});

import { useAnimatedNumber } from "./useAnimatedNumber";

describe("useAnimatedNumber", () => {
  afterEach(() => {
    hookRuntime.reset();
    vi.unstubAllGlobals();
  });

  it("возвращает target сразу при первом рендере (включая SSR без window)", () => {
    hookRuntime.beginRender();
    expect(useAnimatedNumber(12, 360)).toBe(12);

    function Probe({ value }: { value: number }) {
      const n = useAnimatedNumber(value, 360);
      return createElement("span", null, `${n} из 12`);
    }
    expect(renderToStaticMarkup(createElement(Probe, { value: 12 }))).toContain("12 из 12");
  });

  it("мгновенно переключается на target при prefers-reduced-motion: reduce", () => {
    vi.stubGlobal("window", {
      matchMedia: () => ({ matches: true }),
    });

    hookRuntime.beginRender();
    expect(useAnimatedNumber(0, 360)).toBe(0);
    hookRuntime.flush();

    hookRuntime.beginRender();
    useAnimatedNumber(12, 360);
    hookRuntime.flush();

    hookRuntime.beginRender();
    expect(useAnimatedNumber(12, 360)).toBe(12);
  });

  it("плавно анимирует число через requestAnimationFrame, когда reduced-motion выключен", () => {
    let now = 0;
    const frames: Array<(ts: number) => void> = [];
    vi.stubGlobal("window", {
      matchMedia: () => ({ matches: false }),
    });
    vi.stubGlobal("performance", { now: () => now });
    vi.stubGlobal("requestAnimationFrame", (cb: (ts: number) => void) => {
      frames.push(cb);
      return frames.length;
    });
    vi.stubGlobal("cancelAnimationFrame", vi.fn());

    hookRuntime.beginRender();
    expect(useAnimatedNumber(0, 400)).toBe(0);
    hookRuntime.flush();

    hookRuntime.beginRender();
    expect(useAnimatedNumber(12, 400)).toBe(0);
    hookRuntime.flush();

    // На половине длительности (200ms из 400ms) значение между 0 и 12
    now = 200;
    frames.shift()?.(200);
    hookRuntime.beginRender();
    const mid = useAnimatedNumber(12, 400);
    expect(mid).toBeGreaterThan(0);
    expect(mid).toBeLessThan(12);

    // В конце (400ms) значение ровно 12
    now = 400;
    frames.shift()?.(400);
    hookRuntime.beginRender();
    expect(useAnimatedNumber(12, 400)).toBe(12);
  });
});
