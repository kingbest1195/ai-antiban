import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { MAX_TOAST_QUEUE } from "./useToasts";
import { ToastsOverlay } from "../../features/popups/ToastsAndErrorsViews";

function makeHookHarness() {
  let state: unknown[] = [];
  const setters: Array<(v: unknown) => void> = [];
  const cleanups: Array<(() => void) | void> = [];
  const effects: Array<() => (() => void) | void> = [];
  let cursor = 0;

  vi.doMock("react", async () => {
    const actual = await vi.importActual<typeof import("react")>("react");
    return {
      ...actual,
      useCallback: <T extends (...args: never[]) => unknown>(fn: T) => fn,
      useRef: <T,>(init: T) => {
        const idx = cursor++;
        if (state[idx] === undefined) {
          state[idx] = { current: init };
        }
        return state[idx] as { current: T };
      },
      useEffect: (fn: () => (() => void) | void) => {
        effects.push(fn);
      },
      useState: <T,>(init: T | (() => T)) => {
        const idx = cursor++;
        if (state[idx] === undefined) {
          state[idx] = typeof init === "function" ? (init as () => T)() : init;
        }
        const set = (updater: T | ((prev: T) => T)) => {
          state[idx] =
            typeof updater === "function"
              ? (updater as (prev: T) => T)(state[idx] as T)
              : updater;
        };
        setters[idx] = set as (v: unknown) => void;
        return [state[idx] as T, set] as const;
      },
    };
  });

  return {
    reset: () => {
      state = [];
      cleanups.length = 0;
      effects.length = 0;
      cursor = 0;
    },
    begin: () => {
      cursor = 0;
      effects.length = 0;
    },
    flushEffects: () => {
      const pending = effects.splice(0, effects.length);
      for (const fn of pending) {
        const res = fn();
        if (typeof res === "function") cleanups.push(res);
      }
    },
    unmount: () => {
      for (const fn of cleanups.splice(0, cleanups.length)) {
        fn?.();
      }
    },
  };
}

describe("useToasts & ToastsOverlay (B1B-5)", () => {
  it("dedupKey склеивает дубли со счётчиком ×N, держит cap=20 и поддерживает dismissByPrefix / clearAll", async () => {
    vi.resetModules();
    const harness = makeHookHarness();
    const { useToasts: useToastsIsolated, MAX_TOAST_QUEUE: cap } = await import("./useToasts");
    expect(cap).toBe(20);

    harness.reset();
    const render = () => {
      harness.begin();
      return useToastsIsolated();
    };

    let api = render();
    api.showToast("Маршрут недоступен", "Таймаут", "error", undefined, "route-unavailable:r1");
    api = render();
    expect(api.toasts).toHaveLength(1);
    expect(api.toasts[0]?.count).toBe(1);

    api.showToast("Маршрут недоступен", "Таймаут 2", "error", undefined, "route-unavailable:r1");
    api.showToast("Маршрут недоступен", "Таймаут 3", "error", undefined, "route-unavailable:r1");
    api = render();
    expect(api.toasts).toHaveLength(1);
    expect(api.toasts[0]?.count).toBe(3);
    expect(api.toasts[0]?.description).toBe("Таймаут 3");

    api.showToast("Ошибка аудита", "Нет сети", "error", undefined, "audit-error");
    api = render();
    expect(api.toasts).toHaveLength(2);

    api.dismissByPrefix("route-unavailable:");
    api = render();
    expect(api.toasts).toHaveLength(1);
    expect(api.toasts[0]?.dedupKey).toBe("audit-error");

    for (let i = 0; i < MAX_TOAST_QUEUE + 5; i++) {
      api.showToast(`Toast ${i}`, undefined, "info", undefined, `k:${i}`);
    }
    api = render();
    expect(api.toasts).toHaveLength(MAX_TOAST_QUEUE);
    expect(api.toasts[0]?.dedupKey).toBe("k:5");

    api.clearAll();
    api = render();
    expect(api.toasts).toHaveLength(0);
    vi.doUnmock("react");
    vi.resetModules();
  });

  it("ToastsOverlay показывает ×N, максимум 3 тоста и кнопку «Закрыть все» при >= 2 уведомлениях", () => {
    const htmlSingle = renderToStaticMarkup(
      createElement(ToastsOverlay, {
        toasts: [{ id: "1", tone: "danger", title: "Ошибка маршрута", count: 4 }],
        onDismiss: vi.fn(),
        onClearAll: vi.fn(),
      }),
    );
    expect(htmlSingle).toContain("Ошибка маршрута");
    expect(htmlSingle).toContain("×4");
    expect(htmlSingle).not.toContain("Закрыть все");

    const htmlMulti = renderToStaticMarkup(
      createElement(ToastsOverlay, {
        toasts: [
          { id: "1", tone: "danger", title: "Старый 1" },
          { id: "2", tone: "warn", title: "Ошибка 2", count: 2 },
          { id: "3", tone: "info", title: "Инфо 3" },
          { id: "4", tone: "ok", title: "Новый 4" },
        ],
        onDismiss: vi.fn(),
        onClearAll: vi.fn(),
      }),
    );
    expect(htmlMulti).not.toContain("Старый 1");
    expect(htmlMulti).toContain("Ошибка 2");
    expect(htmlMulti).toContain("×2");
    expect(htmlMulti).toContain("Инфо 3");
    expect(htmlMulti).toContain("Новый 4");
    expect(htmlMulti).toContain("Закрыть все");
  });

  it("автоматически скрывает спокойные тосты через 5200 мс, но не скрывает danger и чистит таймеры", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("window", globalThis);
    vi.resetModules();
    const harness = makeHookHarness();
    const { useToasts: useToastsIsolated, TOAST_CALM_AUTO_HIDE_MS } = await import("./useToasts");
    expect(TOAST_CALM_AUTO_HIDE_MS).toBe(5200);

    harness.reset();
    const render = () => {
      harness.begin();
      const api = useToastsIsolated();
      harness.flushEffects();
      return api;
    };

    let api = render();
    api.showToast("Готово", "IP закреплён", "success", undefined, "calm:1");
    api.showToast("Ошибка", "Маршрут упал", "error", undefined, "err:1");
    api = render();
    expect(api.toasts).toHaveLength(2);
    expect(vi.getTimerCount()).toBe(2);

    vi.advanceTimersByTime(5199);
    api = render();
    expect(api.toasts).toHaveLength(2);

    vi.advanceTimersByTime(1);
    api = render();
    expect(api.toasts).toHaveLength(1);
    expect(api.toasts[0]?.tone).toBe("danger");
    expect(vi.getTimerCount()).toBe(1);

    // Ошибка (danger) тоже не висит вечно: автоскрытие через 12 000 мс
    vi.advanceTimersByTime(6800);
    api = render();
    expect(api.toasts).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);

    // dismissToast и clearAll очищают таймеры
    api.showToast("Инфо", undefined, "info", undefined, "calm:2");
    api.showToast("Предупреждение", undefined, "warning", undefined, "calm:3");
    api = render();
    expect(vi.getTimerCount()).toBe(2);

    const calm2Id = api.toasts.find((t) => t.dedupKey === "calm:2")!.id;
    api.dismissToast(calm2Id);
    api = render();
    expect(vi.getTimerCount()).toBe(1);

    api.clearAll();
    api = render();
    expect(vi.getTimerCount()).toBe(0);

    // unmount очищает все оставшиеся таймеры
    api.showToast("Перед размонтированием", undefined, "info");
    api = render();
    expect(vi.getTimerCount()).toBe(1);
    harness.unmount();
    expect(vi.getTimerCount()).toBe(0);

    vi.unstubAllGlobals();
    vi.useRealTimers();
    vi.doUnmock("react");
    vi.resetModules();
  });
});
