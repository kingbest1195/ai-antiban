import { createElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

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
    beginRender() {
      cursor = 0;
    },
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

import { Segmented } from "../../../ui";
import {
  GUARDIAN_CLOAK_CHANGED_EVENT,
  GUARDIAN_CLOAK_STORAGE_KEY,
  getGuardianCloak,
  setGuardianCloak,
} from "../../../shared/lib/guardianCloak";
import { CommunityV4Section } from "./CommunityV4Section";

function makeMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear: () => store.clear(),
    getItem: (k) => store.get(k) ?? null,
    key: (i) => Array.from(store.keys())[i] ?? null,
    removeItem: (k) => {
      store.delete(k);
    },
    setItem: (k, v) => {
      store.set(k, String(v));
    },
  };
}

function makeFakeWindow() {
  const listeners = new Map<string, Set<(e: Event) => void>>();
  return {
    addEventListener(type: string, cb: (e: Event) => void) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type)!.add(cb);
    },
    removeEventListener(type: string, cb: (e: Event) => void) {
      listeners.get(type)?.delete(cb);
    },
    dispatchEvent(event: Event) {
      for (const cb of listeners.get(event.type) ?? []) cb(event);
      return true;
    },
  };
}

function findInTree(node: ReactNode, pred: (el: ReactElement) => boolean): ReactElement | null {
  if (!node || typeof node === "boolean" || typeof node === "string" || typeof node === "number") return null;
  if (Array.isArray(node)) {
    for (const child of node) {
      const hit = findInTree(child, pred);
      if (hit) return hit;
    }
    return null;
  }
  if (typeof node === "object" && "type" in node && "props" in node) {
    const el = node as ReactElement;
    if (pred(el)) return el;
    const props = el.props as { children?: ReactNode };
    return findInTree(props.children, pred);
  }
  return null;
}

describe("CommunityV4Section + guardianCloak", () => {
  beforeEach(() => {
    vi.stubGlobal("localStorage", makeMemoryStorage());
    vi.stubGlobal("window", makeFakeWindow());
  });

  afterEach(() => {
    hookRuntime.unmount();
    vi.unstubAllGlobals();
  });

  it("guardianCloak валидирует значения и диспатчит событие при сохранении", () => {
    expect(getGuardianCloak()).toBe("gold");
    localStorage.setItem(GUARDIAN_CLOAK_STORAGE_KEY, "invalid-value");
    expect(getGuardianCloak()).toBe("gold");

    const listener = vi.fn();
    window.addEventListener(GUARDIAN_CLOAK_CHANGED_EVENT, listener);
    setGuardianCloak("emerald");
    expect(getGuardianCloak()).toBe("emerald");
    expect(localStorage.getItem(GUARDIAN_CLOAK_STORAGE_KEY)).toBe("emerald");
    expect(listener).toHaveBeenCalledTimes(1);
    expect((listener.mock.calls[0][0] as CustomEvent).detail).toBe("emerald");
  });

  it("скрывает переключатель плаща при isGuardian=false и показывает/сохраняет при isGuardian=true", async () => {
    hookRuntime.reset(() => {});
    hookRuntime.beginRender();
    const regularHtml = renderToStaticMarkup(
      createElement(CommunityV4Section, { isGuardian: false, onOpenAbout: () => {} }),
    );
    expect(regularHtml).not.toContain('data-testid="community-guardian-cloak"');
    expect(regularHtml).not.toContain("Классический изумрудный");
    expect(regularHtml).not.toContain("Ночной обсидиан");

    hookRuntime.reset(() => {});
    hookRuntime.beginRender();
    const guardianHtml = renderToStaticMarkup(
      createElement(CommunityV4Section, { isGuardian: true, onOpenAbout: () => {} }),
    );
    expect(guardianHtml).toContain('data-testid="community-guardian-cloak"');
    expect(guardianHtml).toContain("Золотой");
    expect(guardianHtml).toContain("Классический изумрудный");
    expect(guardianHtml).toContain("Ночной обсидиан");

    let tree: ReactNode = null;
    const render = () => {
      hookRuntime.beginRender();
      tree = CommunityV4Section({ isGuardian: true, onOpenAbout: () => {} });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();

    const seg = findInTree(tree, (el) => el.type === Segmented);
    expect(seg).not.toBeNull();
    (seg!.props as { onChange: (val: "gold" | "emerald" | "obsidian") => void }).onChange("emerald");
    await Promise.resolve();
    expect(localStorage.getItem(GUARDIAN_CLOAK_STORAGE_KEY)).toBe("emerald");
  });
});
