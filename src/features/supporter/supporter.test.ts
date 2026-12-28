import { createElement, isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "memo"; deps: unknown[] | undefined; value: unknown }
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
    beginRender() { cursor = 0; },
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

const tauriMocks = vi.hoisted(() => ({
  isTauri: vi.fn(() => false),
  invoke: vi.fn(async () => null as unknown),
}));

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: tauriMocks.isTauri,
  invoke: tauriMocks.invoke,
}));

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useState(init) : actual.useState(init)) as typeof actual.useState,
    useRef: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useRef(init) : actual.useRef(init)) as typeof actual.useRef,
    useCallback: ((fn: (...args: never[]) => unknown, deps: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useCallback(fn, deps) : actual.useCallback(fn, deps)) as typeof actual.useCallback,
    useMemo: ((fn: () => unknown, deps: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useMemo(fn, deps) : actual.useMemo(fn, deps)) as typeof actual.useMemo,
    useEffect: ((fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps)) as typeof actual.useEffect,
  };
});

vi.mock("../../ui/Modal", () => ({
  Modal: ({
    open,
    title,
    children,
    footer,
  }: {
    open: boolean;
    title: string;
    children?: unknown;
    footer?: unknown;
  }) => (open ? createElement("div", { "data-modal": title }, children as never, footer as never) : null),
}));

import { OFFLINE_CATALOG_ITEMS } from "../guides/providers";
import {
  applyPresetDeepLink,
  previewPresetDeepLink,
  type SupporterState,
} from "../../utils/api/supporter";
import {
  dispatchDeepLinkRoute,
  GIFT_72H_BOT_URL,
  PresetImportModal,
  StarNudgeBanner,
  SUPPORT_GOAL1_BOT_URL,
  SUPPORT_GOAL2_BOT_URL,
  SupporterModal,
} from "./index";

function findElements(node: ReactNode, pred: (el: ReactElement<Record<string, unknown>>) => boolean, acc: ReactElement<Record<string, unknown>>[] = []) {
  if (!node || typeof node === "boolean" || typeof node === "string" || typeof node === "number") return acc;
  if (Array.isArray(node)) {
    for (const child of node) findElements(child, pred, acc);
    return acc;
  }
  if (isValidElement(node)) {
    const el = node as ReactElement<Record<string, unknown>>;
    if (pred(el)) acc.push(el);
    findElements(el.props.children as ReactNode, pred, acc);
    if (el.props.footer) findElements(el.props.footer as ReactNode, pred, acc);
  }
  return acc;
}

async function tick() {
  await Promise.resolve();
  await new Promise((r) => setTimeout(r, 0));
}

const SAMPLE_SUPPORTER: SupporterState = {
  v: 1,
  kid: "g1",
  tier: "guardian",
  goal_id: "goal1_apple_dev",
  issued_at: 1795790000,
  activated_at: 1795790100,
  nonce: "f9a1c3d802e4",
  tg_hash: "9b4e11a7c03d8f22",
};

describe("SupporterModal & Goal #2 progress", () => {
  afterEach(() => {
    hookRuntime.unmount();
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    tauriMocks.isTauri.mockReturnValue(false);
    tauriMocks.invoke.mockReset();
  });

  it("не рендерится и не делает сетевой запрос при open=false", () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const html = renderToStaticMarkup(
      createElement(SupporterModal, { open: false, onClose: vi.fn(), supporter: null }),
    );
    expect(html).toBe("");
    expect(fetchSpy).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("рендерит Цель #2, форму активации ключа, бота и золотой щит Стража без офлайн-прогресса и сырых цветов", () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);

    const guestHtml = renderToStaticMarkup(
      createElement(SupporterModal, { open: true, onClose: vi.fn(), supporter: null }),
    );
    expect(guestHtml).toContain("Поддержать проект ❤️");
    expect(guestHtml).toContain("Застава всегда бесплатна");
    expect(guestHtml).toContain("✓ Цель #1 (Apple Developer) собрана");
    expect(guestHtml).toContain("190 ₽");
    expect(guestHtml).toContain("+7 дн. Zastava Pro");
    expect(guestHtml).toContain("490 ₽");
    expect(guestHtml).toContain("Золотой плащ + 1 мес. Pro");
    expect(guestHtml).toContain("990 ₽");
    expect(guestHtml).toContain("Изумрудный плащ + прокси-бонус + 3 мес. Pro");
    expect(guestHtml).toContain("2 490 ₽");
    expect(guestHtml).toContain("Все плащи + 2 инвайта + 6 мес. Pro");
    expect(guestHtml).toContain("Вся защита в программе бесплатна навсегда");
    expect(guestHtml).toContain("Цель #2 · Подпись Windows");
    expect(guestHtml).toContain("15 000 ₽");
    expect(guestHtml).toContain("Живой прогресс-бар сбора — в Telegram-боте");
    expect(guestHtml).toContain("Открыть сбор в Telegram");
    expect(guestHtml).toContain("zastava://supporter/...");
    expect(guestHtml).toContain("Подарить другу 5 дней");
    expect(guestHtml).toContain("5 дней и 2 ГБ чистого прокси без карты");
    expect(guestHtml).not.toContain('role="progressbar"');
    expect(guestHtml).not.toContain("Офлайн-режим");
    expect(guestHtml).not.toContain("Загружаем прогресс");
    expect(guestHtml).not.toContain("подписей и сборок");
    expect(guestHtml).not.toContain("каталог Homebrew");
    expect(guestHtml).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
    expect(guestHtml).not.toMatch(/\brgba?\s*\(/i);
    expect(fetchSpy).not.toHaveBeenCalled();

    const guardianHtml = renderToStaticMarkup(
      createElement(SupporterModal, { open: true, onClose: vi.fn(), supporter: SAMPLE_SUPPORTER }),
    );
    expect(guardianHtml).toContain("Страж Заставы");
    expect(guardianHtml).toContain("Отвязать ключ");
    expect(guardianHtml).toContain('data-mascot-guardian="true"');
    expect(SUPPORT_GOAL2_BOT_URL).toBe("https://t.me/zastava_app_bot?start=support_goal2");
    expect(SUPPORT_GOAL1_BOT_URL).toBe(SUPPORT_GOAL2_BOT_URL);
    expect(GIFT_72H_BOT_URL).toBe("https://t.me/zastava_app_bot?start=gift_create");
  });

  it("делает ровно 1 ленивый запрос goal2.json при открытии, обновляет прогресс с carryover_rub и сбрасывает input/error при закрытии", async () => {
    const fetchSpy = vi.fn(async () => ({
      ok: true,
      json: async () => ({
        goal_id: "goal2_win_signing",
        target_rub: 15000,
        raised_rub: 3000,
        carryover_rub: 1500,
        guardians_count: 3,
        percent: 20,
        goal1_completed: true,
        updated_at_utc: "2026-12-21T12:00:00Z",
      }),
    }));
    vi.stubGlobal("fetch", fetchSpy);

    const onNotify = vi.fn();
    let isOpen = true;
    let tree: ReactNode = null as ReactNode;
    const render = () => {
      hookRuntime.beginRender();
      tree = SupporterModal({ open: isOpen, onClose: vi.fn(), supporter: null, onNotify });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await tick();

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(fetchSpy).toHaveBeenCalledWith(
      "https://zastava.site/status/goal2.json",
      expect.objectContaining({ cache: "no-store" }),
    );
    const openHtml = renderToStaticMarkup(tree as ReactElement);
    expect(openHtml).toContain('role="progressbar"');
    expect(openHtml).toContain("20%");
    expect(openHtml).toContain("перенос из Цели #1");
    expect(openHtml).toContain("Стражей: 3");
    expect(openHtml).not.toContain("Офлайн-режим");

    // Вводим некорректный ключ и получаем transient error
    const fields = findElements(tree, (el) => typeof el.props.onChange === "function" && el.props.placeholder === "zastava://supporter/...");
    expect(fields.length).toBe(1);
    (fields[0].props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: "bad-key" },
    });
    await tick();

    const activateBtns = findElements(tree, (el) => el.props.children === "Активировать");
    expect(activateBtns.length).toBe(1);
    await (activateBtns[0].props.onClick as () => Promise<void>)();
    await tick();
    expect(renderToStaticMarkup(tree as ReactElement)).toContain("Не удалось активировать ключ");

    // Закрываем модалку и открываем снова -> input и ошибка сброшены
    isOpen = false;
    render();
    hookRuntime.flushEffects();
    await tick();

    isOpen = true;
    render();
    hookRuntime.flushEffects();
    await tick();
    const reopenedHtml = renderToStaticMarkup(tree as ReactElement);
    expect(reopenedHtml).not.toContain("bad-key");
    expect(reopenedHtml).not.toContain("Не удалось активировать ключ");
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(onNotify).not.toHaveBeenCalled();
  });

  it("тихо откатывается к fallback-тексту без ошибок и тостов при сбое сети/таймауте goal2.json", async () => {
    vi.useFakeTimers();
    const onNotify = vi.fn();
    let capturedSignal: AbortSignal | undefined;
    const fetchSpy = vi.fn((_url: string, init?: RequestInit) => {
      capturedSignal = init?.signal ?? undefined;
      return new Promise((_resolve, reject) => {
        capturedSignal?.addEventListener("abort", () => {
          reject(new DOMException("Aborted", "AbortError"));
        });
      });
    });
    vi.stubGlobal("fetch", fetchSpy);

    let tree: ReactNode = null as ReactNode;
    const render = () => {
      hookRuntime.beginRender();
      tree = SupporterModal({ open: true, onClose: vi.fn(), supporter: null, onNotify });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(capturedSignal?.aborted).toBe(false);

    await vi.advanceTimersByTimeAsync(3000);
    await Promise.resolve();
    await Promise.resolve();

    expect(capturedSignal?.aborted).toBe(true);
    const html = renderToStaticMarkup(tree as ReactElement);
    expect(html).toContain("Живой прогресс-бар сбора — в Telegram-боте");
    expect(html).not.toContain('role="progressbar"');
    expect(html).not.toContain("zs-banner--danger");
    expect(onNotify).not.toHaveBeenCalled();
  });

  it("скрывает счётчик «Стражей» при guardians_count === 0 и «перенос» при carryover_rub === 0", async () => {
    const fetchSpy = vi.fn(async () => ({
      ok: true,
      json: async () => ({
        goal_id: "goal2_win_signing",
        target_rub: 15000,
        raised_rub: 5100,
        carryover_rub: 0,
        guardians_count: 0,
        percent: 34,
        goal1_completed: true,
        updated_at_utc: "2026-12-21T08:45:00Z",
      }),
    }));
    vi.stubGlobal("fetch", fetchSpy);

    let tree: ReactNode = null as ReactNode;
    const render = () => {
      hookRuntime.beginRender();
      tree = SupporterModal({ open: true, onClose: vi.fn(), supporter: null });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await tick();

    const html = renderToStaticMarkup(tree as ReactElement);
    expect(html).toContain('role="progressbar"');
    expect(html).toContain("(34%)");
    expect(html).toMatch(/5[\s\u00a0]100\s*₽/);
    expect(html).not.toContain("Стражей:");
    expect(html).not.toContain("перенос из Цели #1");
  });
});

describe("StarNudgeBanner anti-crisis invariant", () => {
  it("никогда не рендерится при isCrisis=true или visible=false", () => {
    expect(
      renderToStaticMarkup(createElement(StarNudgeBanner, { visible: true, isCrisis: true })),
    ).toBe("");
    expect(
      renderToStaticMarkup(createElement(StarNudgeBanner, { visible: false, isCrisis: false })),
    ).toBe("");
  });

  it("рендерит мягкий баннер при visible=true и !isCrisis", () => {
    const html = renderToStaticMarkup(
      createElement(StarNudgeBanner, { visible: true, isCrisis: false }),
    );
    expect(html).toContain("Поставить звезду ★");
    expect(html).toContain("Не сейчас");
    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
  });
});

describe("PresetImportModal & previewPresetDeepLink", () => {
  it("скрыта при deepLinkUrl=null и рендерит проверку при наличии ссылки", () => {
    expect(
      renderToStaticMarkup(createElement(PresetImportModal, { deepLinkUrl: null, onClose: vi.fn() })),
    ).toBe("");

    const html = renderToStaticMarkup(
      createElement(PresetImportModal, {
        deepLinkUrl: "zastava://preset/eyJ2IjoxLCJuYW1lIjoiTkwiLCJhaV9kb21haW5zX29ubHkiOnRydWV9",
        onClose: vi.fn(),
      }),
    );
    expect(html).toContain("Импорт безопасного пресета");
  });

  it("previewPresetDeepLink декодирует корректный SafePresetV1 и отклоняет битую ссылку", async () => {
    const raw = JSON.stringify({
      v: 1,
      name: "Чистый NL",
      preferred_country: "NL",
      ai_domains_only: true,
    });
    const bytes = new TextEncoder().encode(raw);
    const b64 = btoa(String.fromCharCode(...bytes))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const parsed = await previewPresetDeepLink(`zastava://preset/${b64}`);
    expect(parsed.name).toBe("Чистый NL");
    expect(parsed.preferred_country).toBe("NL");
    await expect(previewPresetDeepLink("zastava://preset/not.valid")).rejects.toThrow();
  });

  it("applyPresetDeepLink вызывает Tauri apply_preset_deep_link и PresetImportModal показывает ошибку вместо закрытия при сбое", async () => {
    const raw = JSON.stringify({
      v: 1,
      name: "Чистый NL",
      preferred_country: "NL",
      ai_domains_only: true,
    });
    const bytes = new TextEncoder().encode(raw);
    const b64 = btoa(String.fromCharCode(...bytes))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const presetUrl = `zastava://preset/${b64}`;

    // 1. Tauri runtime -> invoke("apply_preset_deep_link", { rawUrl })
    vi.stubGlobal("window", {});
    tauriMocks.isTauri.mockReturnValue(true);
    tauriMocks.invoke.mockResolvedValueOnce({
      name: "Чистый NL",
      preferred_country: "NL",
      ai_domains_only: true,
      applied_fields: ["preferred_country", "ai_domains_only"],
    });
    const applied = await applyPresetDeepLink(presetUrl);
    expect(applied.applied_fields).toEqual(["preferred_country", "ai_domains_only"]);
    expect(tauriMocks.invoke).toHaveBeenCalledWith("apply_preset_deep_link", { rawUrl: presetUrl });

    // 2. PresetImportModal при ошибке onApply остаётся открытым и показывает ошибку
    vi.unstubAllGlobals();
    tauriMocks.isTauri.mockReturnValue(false);
    const onClose = vi.fn();
    const onApply = vi.fn().mockRejectedValueOnce(new Error("save failed")).mockResolvedValueOnce(undefined);
    let tree: ReactNode = null as ReactNode;
    const render = () => {
      hookRuntime.beginRender();
      tree = PresetImportModal({ deepLinkUrl: presetUrl, onClose, onApply });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await tick();

    const applyBtns = findElements(tree, (el) => el.props.children === "Применить пресет");
    expect(applyBtns.length).toBe(1);
    await (applyBtns[0].props.onClick as () => Promise<void>)();
    await tick();

    expect(onApply).toHaveBeenCalledWith(expect.objectContaining({ name: "Чистый NL" }), presetUrl);
    expect(onClose).not.toHaveBeenCalled();
    expect(renderToStaticMarkup(tree as ReactElement)).toContain("Не удалось применить пресет");
    expect(renderToStaticMarkup(tree as ReactElement)).toContain("Что-то пошло не так");
    expect(renderToStaticMarkup(tree as ReactElement)).not.toContain("save failed");

    // Повторное применение при успехе закрывает модалку
    const retryBtns = findElements(tree, (el) => el.props.children === "Применить пресет");
    await (retryBtns[0].props.onClick as () => Promise<void>)();
    await tick();
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe("useV33DeepLinks / dispatchDeepLinkRoute", () => {
  it("разводит supporter, preset и route_key до DeepLinkModal и не пропускает битые ссылки в route_key", () => {
    const onSupporterLink = vi.fn();
    const onPresetLink = vi.fn();
    const onRouteKey = vi.fn();
    const onInvalidDeepLink = vi.fn();
    const handlers = { onSupporterLink, onPresetLink, onRouteKey, onInvalidDeepLink };

    dispatchDeepLinkRoute("zastava://supporter/abc123.sig456", handlers);
    expect(onSupporterLink).toHaveBeenCalledWith("zastava://supporter/abc123.sig456");
    expect(onRouteKey).not.toHaveBeenCalled();

    dispatchDeepLinkRoute("zastava://preset/eyJ2IjoxfQ", handlers);
    expect(onPresetLink).toHaveBeenCalledWith("zastava://preset/eyJ2IjoxfQ");
    expect(onRouteKey).not.toHaveBeenCalled();

    dispatchDeepLinkRoute("zastava://eyJ2IjoyLCJob3N0IjoiMS4xLjEuMSJ9", handlers);
    expect(onRouteKey).toHaveBeenCalledTimes(1);

    onRouteKey.mockClear();
    dispatchDeepLinkRoute("zastava://supporter/malformed-no-dot", handlers);
    dispatchDeepLinkRoute("zastava://preset/bad.with.dot", handlers);
    expect(onInvalidDeepLink).toHaveBeenCalledTimes(2);
    expect(onRouteKey).not.toHaveBeenCalled();
  });
});

describe("Offline catalog entries in providers.ts", () => {
  it("содержит все 5 записей v3.3.0 с валидными URL", () => {
    const ids = OFFLINE_CATALOG_ITEMS.map((item) => item.id);
    expect(ids).toEqual([
      "trial_72h",
      "proxy_iproyal",
      "antigravity_unlock",
      "concierge_setup",
      "kupikod",
    ]);
    for (const item of OFFLINE_CATALOG_ITEMS) {
      expect(item.url.startsWith("https://")).toBe(true);
    }
  });
});
