// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GoalProgress } from "../../utils/api/support";
import type { SupporterState } from "../../utils/api/supporter";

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

const mocks = vi.hoisted(() => ({
  fetchGoalProgressViaBackend: vi.fn<() => Promise<GoalProgress>>(),
  activateSupporterKey: vi.fn<(rawUrl: string) => Promise<SupporterState>>(),
  clearSupporterKey: vi.fn<() => Promise<void>>(),
  openExternal: vi.fn<(url: string) => Promise<void>>(async () => {}),
}));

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

vi.mock("../../utils/api/support", () => ({
  fetchGoalProgressViaBackend: mocks.fetchGoalProgressViaBackend,
}));

vi.mock("../../utils/api/supporter", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api/supporter")>();
  return {
    ...actual,
    activateSupporterKey: mocks.activateSupporterKey,
    clearSupporterKey: mocks.clearSupporterKey,
  };
});

vi.mock("../../utils/opener", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/opener")>();
  return {
    ...actual,
    openExternal: mocks.openExternal,
  };
});

import { Button, Segmented } from "../../ui";
import {
  GUARDIAN_CLOAK_CHANGED_EVENT,
  GUARDIAN_CLOAK_STORAGE_KEY,
} from "../../shared/lib/guardianCloak";
import {
  GOAL1_CACHE_KEY,
  GOAL1_CACHE_TTL_MS,
  buildSupportGoal1BotUrl,
  readGoal1Cache,
  writeGoal1Cache,
} from "./goal1Progress";
import { SupportSheet, type SupportSheetProps } from "./SupportSheet";

const SAMPLE_SUPPORTER: SupporterState = {
  v: 1,
  kid: "k1",
  tier: "guardian",
  goal_id: "goal1_apple_dev",
  issued_at: 1700000000,
  activated_at: 1700000100,
  nonce: "n1",
  tg_hash: "h1",
};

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
      for (const cb of listeners.get(event.type) ?? []) {
        cb(event);
      }
      return true;
    },
  };
}

function findAllInTree(node: ReactNode, pred: (el: ReactElement) => boolean, acc: ReactElement[] = []): ReactElement[] {
  if (!node || typeof node === "boolean" || typeof node === "string" || typeof node === "number") return acc;
  if (Array.isArray(node)) {
    for (const child of node) findAllInTree(child, pred, acc);
    return acc;
  }
  if (typeof node === "object" && "type" in node && "props" in node) {
    const el = node as ReactElement;
    if (pred(el)) acc.push(el);
    const props = el.props as { children?: ReactNode; action?: ReactNode };
    findAllInTree(props.children, pred, acc);
    findAllInTree(props.action, pred, acc);
  }
  return acc;
}

function textOf(node: ReactNode): string {
  if (node == null || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (typeof node === "object" && "props" in node) {
    const props = (node as ReactElement).props as { children?: ReactNode; title?: ReactNode };
    return `${textOf(props.title)}${textOf(props.children)}`;
  }
  return "";
}

async function tick() {
  await Promise.resolve();
  await new Promise((r) => setTimeout(r, 0));
}

describe("SupportSheet F4 + F6", () => {
  beforeEach(() => {
    vi.stubGlobal("localStorage", makeMemoryStorage());
    vi.stubGlobal("window", makeFakeWindow());
    mocks.fetchGoalProgressViaBackend.mockReset();
    mocks.activateSupporterKey.mockReset();
    mocks.clearSupporterKey.mockReset();
    mocks.openExternal.mockReset();
  });

  afterEach(() => {
    hookRuntime.unmount();
    vi.unstubAllGlobals();
  });

  it("F4: использует свежий кеш localStorage без сетевого запроса, а при истечении TTL обновляет данные", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const cachedGoal = {
      goal_id: "goal2_win_signing",
      target_rub: 15000,
      raised_rub: 6400,
      carryover_rub: 1400,
      guardians_count: 11,
      percent: 43,
      goal1_completed: true,
      updated_at_utc: "2026-12-21T10:00:00Z",
    };
    const now = Date.now();
    writeGoal1Cache(cachedGoal, now - 60_000);
    expect(readGoal1Cache(now)?.fresh).toBe(true);
    expect(GOAL1_CACHE_KEY).toBe("zastava.goal2_cache_v1");

    // 1. При закрытом окне запросов нет (строго ленивый при открытии).
    let tree: ReactNode = null;
    let currentProps: SupportSheetProps = {
      open: false,
      onClose: () => {},
      supporter: null,
    };
    const render = () => {
      hookRuntime.beginRender();
      tree = SupportSheet(currentProps);
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await tick();
    expect(fetchMock).not.toHaveBeenCalled();

    // 2. Открытие со свежим кешем мгновенно показывает 6 400 ₽ и перенос без сетевого fetch.
    currentProps = { ...currentProps, open: true };
    render();
    hookRuntime.flushEffects();
    await tick();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(mocks.fetchGoalProgressViaBackend).not.toHaveBeenCalled();
    expect(textOf(tree)).toContain("6");
    expect(textOf(tree)).toContain("15");
    expect(textOf(tree)).toContain("перенос из Цели #1");

    // 3. При просроченном TTL (> 5 мин) выполняется fetch и кеш обновляется.
    hookRuntime.unmount();
    writeGoal1Cache(cachedGoal, now - GOAL1_CACHE_TTL_MS - 1_000);
    fetchMock.mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        goal_id: "goal2_win_signing",
        target_rub: 15000,
        raised_rub: 7500,
        carryover_rub: 1400,
        guardians_count: 14,
        percent: 50,
        goal1_completed: true,
        updated_at_utc: "2026-12-21T12:00:00Z",
      }),
    });

    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await tick();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith("https://zastava.site/status/goal2.json", expect.any(Object));
    expect(textOf(tree)).toContain("50%");
    expect(readGoal1Cache()?.data.raised_rub).toBe(7500);
  });

  it("F4: при ошибке прямого fetch переходит на fetchGoalProgressViaBackend(), а при провале обоих тихо оставляет последний кеш", async () => {
    const staleCached = {
      goal_id: "goal2_win_signing",
      target_rub: 15000,
      raised_rub: 5200,
      carryover_rub: 0,
      guardians_count: 8,
      percent: 35,
      goal1_completed: true,
      updated_at_utc: "2026-12-21T09:00:00Z",
    };
    writeGoal1Cache(staleCached, Date.now() - GOAL1_CACHE_TTL_MS - 5_000);

    const fetchMock = vi.fn().mockRejectedValue(new Error("DPI reset"));
    vi.stubGlobal("fetch", fetchMock);
    mocks.fetchGoalProgressViaBackend.mockResolvedValueOnce({
      goal_id: "goal2_win_signing",
      target_rub: 15000,
      raised_rub: 7500,
      carryover_rub: 500,
      supporters: 20,
      guardians_count: 12,
      percent: 50,
      goal1_completed: true,
      goal1_target_rub: 10000,
      goal1_raised_rub: 10000,
      updated_at: 1797852600,
      updated_at_utc: "2026-12-21T11:30:00Z",
    });

    let tree: ReactNode = null;
    const render = () => {
      hookRuntime.beginRender();
      tree = SupportSheet({ open: true, onClose: () => {}, supporter: null });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await tick();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(mocks.fetchGoalProgressViaBackend).toHaveBeenCalledTimes(1);
    expect(textOf(tree)).toContain("50%");
    expect(textOf(tree)).toContain("перенос из Цели #1");
    expect(JSON.parse(localStorage.getItem(GOAL1_CACHE_KEY)!).data.raised_rub).toBe(7500);

    // Оба источника упали -> тихо остаётся последний кеш без баннера ошибки.
    hookRuntime.unmount();
    writeGoal1Cache(staleCached, Date.now() - GOAL1_CACHE_TTL_MS - 5_000);
    fetchMock.mockRejectedValue(new Error("Offline"));
    mocks.fetchGoalProgressViaBackend.mockRejectedValueOnce(new Error("No route"));

    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await tick();

    expect(textOf(tree)).toContain("35%");
    expect(textOf(tree)).not.toContain("Не удалось");
    expect(textOf(tree)).not.toContain("перенос из Цели #1");
  });

  it("F6: автоактивирует initialKeyUrl вида zastava://supporter/... один раз, показывает успех и очищает диплинк", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("offline")));
    mocks.fetchGoalProgressViaBackend.mockRejectedValue(new Error("offline"));
    mocks.activateSupporterKey.mockResolvedValueOnce(SAMPLE_SUPPORTER);

    const onSupporterChange = vi.fn();
    const onDeepLinkConsumed = vi.fn();
    const onNotify = vi.fn();
    const deepLink = "zastava://supporter/eyJ2IjoxfQ.dGVzdHNpZw";

    let props: SupportSheetProps = {
      open: true,
      onClose: () => {},
      supporter: null,
      initialKeyUrl: deepLink,
      onSupporterChange,
      onDeepLinkConsumed,
      onNotify,
    };
    let tree: ReactNode = null;
    const render = () => {
      hookRuntime.beginRender();
      tree = SupportSheet(props);
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await tick();

    expect(mocks.activateSupporterKey).toHaveBeenCalledTimes(1);
    expect(mocks.activateSupporterKey).toHaveBeenCalledWith(deepLink);
    expect(onSupporterChange).toHaveBeenCalledWith(SAMPLE_SUPPORTER);
    expect(onDeepLinkConsumed).toHaveBeenCalledTimes(1);
    expect(onNotify).toHaveBeenCalledWith(
      "Ключ Стража активирован",
      expect.any(String),
      "success",
    );
    expect(textOf(tree)).toContain("Ключ Стража активирован");

    // Повторный рендер с тем же или очищенным диплинком не вызывает зацикливания.
    props = { ...props, supporter: SAMPLE_SUPPORTER, initialKeyUrl: null };
    render();
    hookRuntime.flushEffects();
    await tick();
    expect(mocks.activateSupporterKey).toHaveBeenCalledTimes(1);
  });

  it("F6: кнопка «Поддержать в Telegram» передаёт выбранную сумму activeRub (?start=support_goal2_<amount>)", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("offline")));
    mocks.fetchGoalProgressViaBackend.mockRejectedValue(new Error("offline"));

    expect(buildSupportGoal1BotUrl(990)).toBe("https://t.me/zastava_app_bot?start=support_goal2_990");

    let tree: ReactNode = null;
    const render = () => {
      hookRuntime.beginRender();
      tree = SupportSheet({
        open: true,
        onClose: () => {},
        supporter: null,
        initialGoal1: {
          goal_id: "goal2_win_signing",
          target_rub: 15000,
          raised_rub: 7000,
          carryover_rub: 1000,
          guardians_count: 10,
          percent: 47,
          goal1_completed: true,
          updated_at_utc: "2026-12-21T10:00:00Z",
        },
      });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();

    // Выбираем тир 990 ₽
    const tier990 = findAllInTree(tree, (el) => el.type === "button" && textOf(el).includes("990 ₽"))[0];
    expect(tier990).toBeDefined();
    (tier990.props as { onClick: () => void }).onClick();
    await tick();

    const tgBtn990 = findAllInTree(
      tree,
      (el) => el.type === Button && textOf(el).includes("Поддержать в Telegram (990 ₽)"),
    )[0];
    expect(tgBtn990).toBeDefined();
    (tgBtn990.props as { onClick: () => void }).onClick();
    expect(mocks.openExternal).toHaveBeenCalledWith("https://t.me/zastava_app_bot?start=support_goal2_990");

    // Вводим кастомную сумму 750
    const customField = findAllInTree(
      tree,
      (el) => (el.props as { label?: string }).label === "Своя сумма (от 100 ₽)",
    )[0];
    expect(customField).toBeDefined();
    (customField.props as { onChange: (e: { target: { value: string } }) => void }).onChange({
      target: { value: "750" },
    });
    await tick();

    const tgBtn750 = findAllInTree(
      tree,
      (el) => el.type === Button && textOf(el).includes("Поддержать в Telegram (750 ₽)"),
    )[0];
    expect(tgBtn750).toBeDefined();
    (tgBtn750.props as { onClick: () => void }).onClick();
    expect(mocks.openExternal).toHaveBeenCalledWith("https://t.me/zastava_app_bot?start=support_goal2_750");
  });

  it("F6: переключатель плаща виден только при активном Страже и сохраняет выбор в localStorage + событие", async () => {
    hookRuntime.reset(() => {});
    hookRuntime.beginRender();
    const nonGuardianHtml = renderToStaticMarkup(
      createElement(SupportSheet, { open: true, onClose: () => {}, supporter: null, initialGoal1: null }),
    );
    expect(nonGuardianHtml).not.toContain('data-testid="support-guardian-cloak"');
    expect(nonGuardianHtml).not.toContain("Классический изумрудный");
    expect(nonGuardianHtml).not.toContain("Ночной обсидиан");
    expect(nonGuardianHtml).toContain("Подарить другу 5 дней");
    expect(nonGuardianHtml).toContain("5 дней и 2 ГБ чистого прокси без карты");

    hookRuntime.reset(() => {});
    hookRuntime.beginRender();
    const guardianHtml = renderToStaticMarkup(
      createElement(SupportSheet, { open: true, onClose: () => {}, supporter: SAMPLE_SUPPORTER, initialGoal1: null }),
    );
    expect(guardianHtml).toContain('data-testid="support-guardian-cloak"');
    expect(guardianHtml).toContain("zp-sup-cloak-seg");
    expect(guardianHtml).toContain("Золотой");
    expect(guardianHtml).toContain("Классический изумрудный");
    expect(guardianHtml).toContain("Ночной обсидиан");

    const popupsCss = readFileSync(new URL("./popups.css", import.meta.url), "utf8");
    expect(popupsCss).toContain(".zp-sup-cloak-seg .za-seg__opt");
    expect(popupsCss).toContain("white-space: normal");

    const eventListener = vi.fn();
    window.addEventListener(GUARDIAN_CLOAK_CHANGED_EVENT, eventListener);

    let tree: ReactNode = null;
    const render = () => {
      hookRuntime.beginRender();
      tree = SupportSheet({
        open: true,
        onClose: () => {},
        supporter: SAMPLE_SUPPORTER,
        initialGoal1: {
          goal_id: "goal1_apple_dev",
          target_rub: 10000,
          raised_rub: 7000,
          guardians_count: 10,
          percent: 70,
          updated_at_utc: "2026-12-10T10:00:00Z",
        },
      });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();

    const seg = findAllInTree(tree, (el) => el.type === Segmented)[0];
    expect(seg).toBeDefined();
    (seg.props as { onChange: (val: "gold" | "emerald" | "obsidian") => void }).onChange("obsidian");
    await tick();

    expect(localStorage.getItem(GUARDIAN_CLOAK_STORAGE_KEY)).toBe("obsidian");
    expect(eventListener).toHaveBeenCalledTimes(1);
    expect((eventListener.mock.calls[0][0] as CustomEvent).detail).toBe("obsidian");
  });
});
