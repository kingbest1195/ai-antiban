// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { isValidElement, type ReactElement, type ReactNode } from "react";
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
        slots.push({ kind: "effect", deps: undefined });
        pendingEffects.push({ slotIdx: idx, fn, deps });
      } else {
        const slot = slots[idx] as Extract<Slot, { kind: "effect" }>;
        if (!deps || depsChanged(slot.deps, deps)) {
          pendingEffects.push({ slotIdx: idx, fn, deps });
        }
      }
    },
  };
});

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: (init: unknown) => (hookRuntime.isActive() ? hookRuntime.useState(init) : actual.useState(init)),
    useRef: (init: unknown) => (hookRuntime.isActive() ? hookRuntime.useRef(init) : actual.useRef(init)),
    useEffect: (fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps),
  };
});

import { POWER_PILL_CONFIRM_TIMEOUT_MS, PowerPill, type PowerPillProps } from "./PowerPill";

const confirmCssRaw = readFileSync(new URL("./powerPillConfirm.css", import.meta.url), "utf8");

async function tick() {
  await Promise.resolve();
  await Promise.resolve();
}

function mountPowerPill(initial: PowerPillProps) {
  let props = { ...initial };
  let tree: ReactNode = null;
  const render = () => {
    hookRuntime.beginRender();
    tree = PowerPill(props);
  };
  hookRuntime.reset(render);
  render();
  hookRuntime.flushEffects();

  return {
    getHtml: () => renderToStaticMarkup(tree as ReactElement),
    getButtonProps: () => {
      if (!isValidElement(tree)) throw new Error("Expected ReactElement");
      return tree.props as {
        onClick?: () => void;
        onBlur?: () => void;
        className?: string;
      };
    },
    update: (next: Partial<PowerPillProps>) => {
      props = { ...props, ...next };
      render();
      hookRuntime.flushEffects();
    },
  };
}

describe("PowerPill foolproof confirmOff", () => {
  afterEach(() => {
    hookRuntime.unmount();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("включает защиту в 1 клик при on=false", async () => {
    const onToggle = vi.fn();
    const pill = mountPowerPill({ on: false, onToggle });

    expect(pill.getHtml()).toContain("Защита выключена");
    pill.getButtonProps().onClick?.();
    await tick();

    expect(onToggle).toHaveBeenCalledTimes(1);
    expect(pill.getHtml()).not.toContain("is-confirming");
  });

  it("требует 2 клика для выключения при on=true и вызывает onToggle на 2-м клике", async () => {
    vi.useFakeTimers();
    const onToggle = vi.fn();
    const pill = mountPowerPill({ on: true, onToggle });

    expect(pill.getHtml()).toContain("Защита включена");

    // 1-й клик -> переводит в режим подтверждения, НЕ выключает
    pill.getButtonProps().onClick?.();
    await tick();
    expect(onToggle).not.toHaveBeenCalled();

    const confirmingHtml = pill.getHtml();
    expect(confirmingHtml).toContain("is-confirming");
    expect(confirmingHtml).toContain("Точно выключить?");
    expect(confirmingHtml).toContain("Нажмите ещё раз (авто-отмена 4с)");

    // 2-й клик в пределах 4с -> вызывает onToggle и сбрасывает confirmOff
    pill.getButtonProps().onClick?.();
    await tick();
    expect(onToggle).toHaveBeenCalledTimes(1);
    expect(pill.getHtml()).not.toContain("is-confirming");
  });

  it("автоматически сбрасывает confirmOff через 4000ms", async () => {
    vi.useFakeTimers();
    const onToggle = vi.fn();
    const pill = mountPowerPill({ on: true, onToggle });

    pill.getButtonProps().onClick?.();
    await tick();
    expect(pill.getHtml()).toContain("is-confirming");

    vi.advanceTimersByTime(POWER_PILL_CONFIRM_TIMEOUT_MS - 1);
    await tick();
    expect(pill.getHtml()).toContain("is-confirming");

    vi.advanceTimersByTime(1);
    await tick();
    expect(pill.getHtml()).not.toContain("is-confirming");
    expect(pill.getHtml()).toContain("Защита включена");
    expect(onToggle).not.toHaveBeenCalled();
  });

  it("сбрасывает confirmOff при потере фокуса (onBlur)", async () => {
    vi.useFakeTimers();
    const onToggle = vi.fn();
    const pill = mountPowerPill({ on: true, onToggle });

    pill.getButtonProps().onClick?.();
    await tick();
    expect(pill.getHtml()).toContain("is-confirming");

    pill.getButtonProps().onBlur?.();
    await tick();
    expect(pill.getHtml()).not.toContain("is-confirming");
    expect(onToggle).not.toHaveBeenCalled();
  });

  it("сбрасывает confirmOff при on=false, toggling=true и startupPending=true", async () => {
    vi.useFakeTimers();
    const onToggle = vi.fn();
    const pill = mountPowerPill({ on: true, onToggle });

    // Сценарий 1: on -> false
    pill.getButtonProps().onClick?.();
    await tick();
    expect(pill.getHtml()).toContain("is-confirming");
    pill.update({ on: false });
    await tick();
    expect(pill.getHtml()).not.toContain("is-confirming");

    // Сценарий 2: toggling -> true
    pill.update({ on: true });
    await tick();
    pill.getButtonProps().onClick?.();
    await tick();
    expect(pill.getHtml()).toContain("is-confirming");
    pill.update({ toggling: true });
    await tick();
    expect(pill.getHtml()).not.toContain("is-confirming");

    // Сценарий 3: startupPending -> true
    pill.update({ toggling: false });
    await tick();
    pill.getButtonProps().onClick?.();
    await tick();
    expect(pill.getHtml()).toContain("is-confirming");
    pill.update({ startupPending: true });
    await tick();
    expect(pill.getHtml()).not.toContain("is-confirming");
  });

  it("powerPillConfirm.css использует только CSS-токены без сырых hex/rgb", () => {
    expect(confirmCssRaw).toContain("--warn");
    expect(confirmCssRaw).toContain("--warn-soft");
    expect(confirmCssRaw).toContain("--warn-text");
    expect(confirmCssRaw).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
    expect(confirmCssRaw).not.toMatch(/\brgba?\s*\(/i);
  });
});
