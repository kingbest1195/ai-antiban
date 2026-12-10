import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { UpdateCheckResult } from "../../types";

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
    rerender() {
      if (!renderFn) return;
      renderFn();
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
    useCallback<T>(fn: T, deps?: unknown[]) {
      const i = cursor++;
      if (i >= slots.length) {
        slots.push({ kind: "cb", value: fn, deps });
      } else if (changed(slots[i].deps, deps)) {
        slots[i].value = fn;
        slots[i].deps = deps;
      }
      return slots[i].value as T;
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
    useState: ((i: unknown) => (hookRt.isActive() ? hookRt.useState(i) : actual.useState(i))) as typeof actual.useState,
    useRef: ((i: unknown) => (hookRt.isActive() ? hookRt.useRef(i) : actual.useRef(i))) as typeof actual.useRef,
    useCallback: ((f: unknown, d?: unknown[]) =>
      hookRt.isActive() ? hookRt.useCallback(f, d) : actual.useCallback(f as never, d as never)) as typeof actual.useCallback,
    useEffect: ((f: () => void | (() => void), d?: unknown[]) =>
      hookRt.isActive() ? hookRt.useEffect(f, d) : actual.useEffect(f, d)) as typeof actual.useEffect,
  };
});

const apiMocks = vi.hoisted(() => ({
  checkForUpdates: vi.fn(),
  installUpdate: vi.fn(),
  toggleAutoUpdate: vi.fn(),
  listRollbackVersions: vi.fn(),
  installRollbackVersion: vi.fn(),
}));

vi.mock("../../utils/api", () => apiMocks);

import { updates as updatesCopy, toast as toastCopy } from "../copy/ru";
import { useUpdater } from "./useUpdater";

const SAMPLE_UPDATE: UpdateCheckResult = {
  current_version: "4.0.1",
  latest_version: "4.1.0",
  update_available: true,
  release_name: "Zastava v4.1.0",
  release_notes: "- Fix updater",
  release_url: "https://github.com/kingbest1195/ai-antiban/releases/tag/v4.1.0",
};

const UP_TO_DATE: UpdateCheckResult = {
  current_version: "4.1.0",
  latest_version: "4.1.0",
  update_available: false,
  release_name: "Zastava v4.1.0",
  release_notes: "",
  release_url: "https://github.com/kingbest1195/ai-antiban/releases/tag/v4.1.0",
};

const flushPromises = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

describe("useUpdater (F1)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    hookRt.unmount();
  });

  it("повторяет тихую проверку при переходе startupPending true -> false, если стартовая завершилась ошибкой", async () => {
    apiMocks.checkForUpdates
      .mockRejectedValueOnce({ kind: "network" })
      .mockResolvedValueOnce(UP_TO_DATE);

    const showToast = vi.fn();
    let pending = true;
    let state!: ReturnType<typeof useUpdater>;

    hookRt.mount(() => {
      hookRt.beginRender();
      state = useUpdater({
        showToast,
        setAutoUpdateEnabled: vi.fn(),
        startupPending: pending,
      });
    });

    await flushPromises();
    expect(apiMocks.checkForUpdates).toHaveBeenCalledTimes(1);
    expect(state.lastCheckError).toBe(updatesCopy.errors.network);
    expect(showToast).not.toHaveBeenCalled();

    pending = false;
    hookRt.rerender();
    await flushPromises();

    expect(apiMocks.checkForUpdates).toHaveBeenCalledTimes(2);
    expect(state.lastCheckError).toBeNull();
    expect(state.updateInfo).toEqual(UP_TO_DATE);
  });

  it("сохраняет lastCheckError при сбое ручной проверки и очищает его при успехе", async () => {
    apiMocks.checkForUpdates
      .mockResolvedValueOnce(UP_TO_DATE)
      .mockRejectedValueOnce({ kind: "network" })
      .mockResolvedValueOnce(UP_TO_DATE);

    const showToast = vi.fn();
    let state!: ReturnType<typeof useUpdater>;

    hookRt.mount(() => {
      hookRt.beginRender();
      state = useUpdater({
        showToast,
        setAutoUpdateEnabled: vi.fn(),
        startupPending: false,
      });
    });

    await flushPromises();
    expect(state.lastCheckError).toBeNull();

    await state.handleCheckUpdates(false);
    expect(state.lastCheckError).toBe(updatesCopy.errors.network);
    expect(showToast).toHaveBeenCalledWith(toastCopy.updates.checkError, updatesCopy.errors.network, "error");

    await state.handleCheckUpdates(false);
    expect(state.lastCheckError).toBeNull();
  });

  it("на событие updater://available (applyUpdateAvailable) сохраняет updateInfo и показывает неинтрузивный тост", async () => {
    apiMocks.checkForUpdates.mockResolvedValueOnce(UP_TO_DATE);
    const showToast = vi.fn();
    let state!: ReturnType<typeof useUpdater>;

    hookRt.mount(() => {
      hookRt.beginRender();
      state = useUpdater({
        showToast,
        setAutoUpdateEnabled: vi.fn(),
        startupPending: false,
      });
    });

    await flushPromises();
    state.applyUpdateAvailable(SAMPLE_UPDATE);

    expect(state.updateInfo).toEqual(SAMPLE_UPDATE);
    expect(state.lastCheckError).toBeNull();
    expect(showToast).toHaveBeenCalledWith(
      toastCopy.updates.available("4.1.0"),
      "Zastava v4.1.0",
      "info",
      expect.objectContaining({ label: updatesCopy.install, onClick: expect.any(Function) }),
      "updater:available:4.1.0",
    );
  });
});
