import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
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
  ACTIVE_APP_STATUS_EXPLAIN_KEY,
  GUARDIAN_EASTER_REPLIES,
  GUARDIAN_REPLY_DURATION_MS,
  EXPLAIN_SHOW_DELAY_MS,
  MODAL_OPEN_EVENT,
  MascotSayBubble,
  PET_HAPPY_DURATION_MS,
  PET_HINT_DURATION_MS,
  getActiveAppExplainProps,
  getActiveAppStatusExplainKey,
  useMascotExplain,
} from "./mascotExplain";
import { EX_TEXTS } from "../../shared/copy/ru/exTexts";

describe("useMascotExplain: пасхалки Стража Заставы", () => {
  afterEach(() => {
    hookRuntime.unmount();
    vi.unstubAllGlobals();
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

  it("F0.6.1: onFocus (keyboard focus-visible) запускает подсказку, а Escape / modal-open / hidden (idle-pause) мгновенно сбрасывают и отменяют таймеры", () => {
    vi.useFakeTimers();
    const docListeners = new Map<string, Set<(e?: unknown) => void>>();
    const winListeners = new Map<string, Set<(e?: unknown) => void>>();
    let visibilityState: "visible" | "hidden" = "visible";

    vi.stubGlobal("document", {
      get visibilityState() {
        return visibilityState;
      },
      addEventListener: (ev: string, fn: (e?: unknown) => void) => {
        if (!docListeners.has(ev)) docListeners.set(ev, new Set());
        docListeners.get(ev)!.add(fn);
      },
      removeEventListener: (ev: string, fn: (e?: unknown) => void) => {
        docListeners.get(ev)?.delete(fn);
      },
    });
    vi.stubGlobal("window", {
      addEventListener: (ev: string, fn: (e?: unknown) => void) => {
        if (!winListeners.has(ev)) winListeners.set(ev, new Set());
        winListeners.get(ev)!.add(fn);
      },
      removeEventListener: (ev: string, fn: (e?: unknown) => void) => {
        winListeners.get(ev)?.delete(fn);
      },
    });

    let res!: ReturnType<typeof useMascotExplain>;
    const render = () => {
      hookRuntime.beginRender();
      res = useMascotExplain({ protectionOn: true });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flush();

    // 1. Focus (focus-visible) запускает показ через 650мс
    const props = res.getExplainProps("forceAllow");
    expect(props["data-explain"]).toBe("forceAllow");
    props.onFocus();
    vi.advanceTimersByTime(EXPLAIN_SHOW_DELAY_MS);
    hookRuntime.flush();
    expect(res.activeKey).toBe("forceAllow");
    expect(res.entry).toEqual(EX_TEXTS.forceAllow);
    expect(res.isTalking).toBe(true);

    // 2. Escape закрывает подсказку
    docListeners.get("keydown")?.forEach((fn) => fn({ key: "Escape" }));
    hookRuntime.flush();
    expect(res.activeKey).toBeNull();
    expect(res.isTalking).toBe(false);

    // 3. Открытие модалки (zastava:modal-open) закрывает подсказку
    res.showExplain("bugReport");
    vi.advanceTimersByTime(EXPLAIN_SHOW_DELAY_MS);
    hookRuntime.flush();
    expect(res.activeKey).toBe("bugReport");
    winListeners.get(MODAL_OPEN_EVENT)?.forEach((fn) => fn());
    hookRuntime.flush();
    expect(res.activeKey).toBeNull();

    // 4. Idle-pause: при hidden очищает активную подсказку и игнорирует новые таймеры
    res.showExplain("cliProtection");
    vi.advanceTimersByTime(EXPLAIN_SHOW_DELAY_MS);
    hookRuntime.flush();
    expect(res.activeKey).toBe("cliProtection");
    visibilityState = "hidden";
    docListeners.get("visibilitychange")?.forEach((fn) => fn());
    hookRuntime.flush();
    expect(res.activeKey).toBeNull();

    res.showExplain("tunnelReset");
    vi.advanceTimersByTime(EXPLAIN_SHOW_DELAY_MS);
    expect(res.activeKey).toBeNull();
  });

  it("F0.6.1: маппит статусы активных приложений (protected, needs_reopen, bypass_suspected)", () => {
    expect(ACTIVE_APP_STATUS_EXPLAIN_KEY).toEqual({
      protected: "appStatusProtected",
      needs_reopen: "appStatusNeedsReopen",
      bypass_suspected: "appStatusBypassSuspected",
    });
    expect(getActiveAppStatusExplainKey("protected")).toBe("appStatusProtected");
    expect(getActiveAppStatusExplainKey("needs_reopen")).toBe("appStatusNeedsReopen");
    expect(getActiveAppStatusExplainKey("bypass_suspected")).toBe("appStatusBypassSuspected");
    expect(getActiveAppExplainProps("bypass_suspected")).toEqual({
      "data-explain": "appStatusBypassSuspected",
    });
  });

  it("DS v5.1: triggerPet играет m-happy 1.1s → «На посту» / реплика Стража 5.2s, а MascotSayBubble рендерит .za5-say / .is-nh", () => {
    vi.useFakeTimers();
    let res!: ReturnType<typeof useMascotExplain>;
    const render = () => {
      hookRuntime.beginRender();
      res = useMascotExplain({ protectionOn: true, guardian: false });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flush();

    res.triggerPet();
    expect(res.petMood).toBe("m-happy");
    expect(res.entry).toBeNull();

    vi.advanceTimersByTime(PET_HAPPY_DURATION_MS);
    expect(res.petMood).toBeNull();
    expect(res.entry?.title).toBe("На посту");
    expect(res.isTalking).toBe(true);

    vi.advanceTimersByTime(PET_HINT_DURATION_MS);
    expect(res.entry).toBeNull();
    expect(res.isTalking).toBe(false);

    const nhHtml = renderToStaticMarkup(
      createElement(MascotSayBubble, { entry: EX_TEXTS.stop, nearHero: true, tone: "ok" }),
    );
    expect(nhHtml).toContain("za5-say");
    expect(nhHtml).toContain("is-nh");
    expect(nhHtml).toContain("is-ok");
    expect(nhHtml).toContain("za5-sdg");
    expect(nhHtml).toContain("za5-sdp");
  });
});
