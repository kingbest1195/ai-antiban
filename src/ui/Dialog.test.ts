import { createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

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
    useId: () => "dlg-1",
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
    useId: () => (hookRt.isActive() ? hookRt.useId() : actual.useId()),
    useState: ((i: unknown) => (hookRt.isActive() ? hookRt.useState(i) : actual.useState(i))) as typeof actual.useState,
    useRef: ((i: unknown) => (hookRt.isActive() ? hookRt.useRef(i) : actual.useRef(i))) as typeof actual.useRef,
    useEffect: ((f: () => void | (() => void), d?: unknown[]) =>
      hookRt.isActive() ? hookRt.useEffect(f, d) : actual.useEffect(f, d)) as typeof actual.useEffect,
  };
});

import { Dialog, computeRemainingSeconds } from "./Dialog";

function collectText(node: unknown): string {
  if (node == null || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(collectText).join(" ").replace(/\s+/g, " ");
  if (typeof node === "object" && "props" in (node as { props?: Record<string, unknown> })) {
    const props = (node as { props: Record<string, unknown> }).props;
    return [props.children].map(collectText).join(" ").replace(/\s+/g, " ");
  }
  return "";
}

describe("Dialog wall-clock countdown", () => {
  afterEach(() => {
    hookRt.unmount();
    vi.useRealTimers();
  });

  it("computeRemainingSeconds считает остаток по Date.now() и не уходит ниже 0", () => {
    expect(computeRemainingSeconds(100_000, 40_000)).toBe(60);
    expect(computeRemainingSeconds(100_000, 65_100)).toBe(35);
    expect(computeRemainingSeconds(100_000, 120_000)).toBe(0);
  });

  it("при прыжке системных часов (macOS App Nap / wake) мгновенно пересчитывает остаток и вызывает onTimeout один раз", () => {
    vi.useFakeTimers();
    const baseTime = new Date("2026-11-29T12:00:00Z").getTime();
    vi.setSystemTime(baseTime);

    const winListeners = new Map<string, Array<() => void>>();
    const docListeners = new Map<string, Array<() => void>>();
    const prevWindow = (globalThis as { window?: unknown }).window;
    const prevDoc = (globalThis as { document?: unknown }).document;
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: {
        setInterval: globalThis.setInterval.bind(globalThis),
        clearInterval: globalThis.clearInterval.bind(globalThis),
        addEventListener: (ev: string, cb: () => void) => {
          const arr = winListeners.get(ev) ?? [];
          arr.push(cb);
          winListeners.set(ev, arr);
        },
        removeEventListener: (ev: string, cb: () => void) => {
          winListeners.set(
            ev,
            (winListeners.get(ev) ?? []).filter((f) => f !== cb),
          );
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
        removeEventListener: (ev: string, cb: () => void) => {
          docListeners.set(
            ev,
            (docListeners.get(ev) ?? []).filter((f) => f !== cb),
          );
        },
      },
    });

    try {
      const onTimeout = vi.fn();
      let tree: unknown = null;
      hookRt.mount(() => {
        hookRt.beginRender();
        tree = createElement(Dialog as never, {
          title: "Запрос приостановлен",
          text: "Сменился IP",
          service: "Claude",
          ip: "1.2.3.4",
          country: "NL",
          seconds: 60,
          onTimeout,
          actions: [
            { label: "Пауза", onSelect: vi.fn() },
            { label: "Разрешить", onSelect: vi.fn() },
          ],
        });
        // Render function component directly so hooks execute inside hookRt.
        tree = (Dialog as unknown as (p: Record<string, unknown>) => unknown)({
          title: "Запрос приостановлен",
          text: "Сменился IP",
          service: "Claude",
          ip: "1.2.3.4",
          country: "NL",
          seconds: 60,
          onTimeout,
          actions: [
            { label: "Пауза", onSelect: vi.fn() },
            { label: "Разрешить", onSelect: vi.fn() },
          ],
        });
      });

      expect(collectText(tree)).toContain("60 с");

      // Симулируем 35 секунд сна WebView (без тиков setInterval) + событие system wake / visibility.
      vi.setSystemTime(baseTime + 35_000);
      for (const cb of winListeners.get("zastava:system-wake") ?? []) cb();
      expect(collectText(tree)).toContain("25 с");
      expect(onTimeout).not.toHaveBeenCalled();

      // Прыгаем за дедлайн (61 с) -> 0 с и ровно один вызов onTimeout.
      vi.setSystemTime(baseTime + 61_000);
      vi.advanceTimersByTime(250);
      expect(collectText(tree)).toContain("0 с");
      expect(onTimeout).toHaveBeenCalledTimes(1);

      vi.advanceTimersByTime(1000);
      expect(onTimeout).toHaveBeenCalledTimes(1);
    } finally {
      hookRt.unmount();
      Object.defineProperty(globalThis, "window", { configurable: true, value: prevWindow });
      Object.defineProperty(globalThis, "document", { configurable: true, value: prevDoc });
    }
  });
});
