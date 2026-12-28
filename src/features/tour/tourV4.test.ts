// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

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
            if (!scheduled && currentRender) {
              scheduled = true;
              queueMicrotask(() => {
                scheduled = false;
                if (currentRender) {
                  currentRender();
                  flushEffects();
                }
              });
            }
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

const apiStateMock = vi.hoisted(() => ({
  completeOnboardingV3: vi.fn(async () => ({})),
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

vi.mock("../../utils/api/state", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api/state")>();
  return { ...actual, completeOnboardingV3: apiStateMock.completeOnboardingV3 };
});

import { filterPaletteItems } from "../../ui/Palette";
import { useMascotExplain } from "../mascot";
import { WelcomeSheet } from "../popups/WelcomeSheet";
import { SystemGuardSection } from "../settings/sections/SystemGuardSection";
import { CommandPalette, ShellV4Layout, buildCommandPaletteItems, isShellCompact } from "../shell-v4";
import {
  TOUR_SECTION_IDS,
  TOUR_STEPS,
  TOUR_V4_RESET_EVENT,
  TOUR_V4_SEEN_KEY,
  TourOverlay,
  computeTourBubblePosition,
  getTourStepsForSection,
  readSeenTourSections,
  resetAllTours,
  useV4Tour,
} from "./index";
import type { UseV4TourOptions } from "./index";

const tourCssRaw = readFileSync(new URL("./tour.css", import.meta.url), "utf8");

function makeMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() { return store.size; },
    clear: () => store.clear(),
    getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
    key: (i: number) => Array.from(store.keys())[i] ?? null,
    removeItem: (k: string) => { store.delete(k); },
    setItem: (k: string, v: string) => { store.set(k, String(v)); },
  };
}

function installMockWindow() {
  const localStorage = makeMemoryStorage();
  const listeners = new Map<string, Set<(ev: unknown) => void>>();
  const mockWin = {
    localStorage,
    innerWidth: 1024,
    location: { search: "", hash: "" },
    requestAnimationFrame: () => 0,
    cancelAnimationFrame: () => {},
    addEventListener: (type: string, fn: (ev: unknown) => void) => {
      const set = listeners.get(type) ?? new Set();
      set.add(fn);
      listeners.set(type, set);
    },
    removeEventListener: (type: string, fn: (ev: unknown) => void) => {
      listeners.get(type)?.delete(fn);
    },
    dispatchEvent: (ev: { type?: string }) => {
      const type = ev?.type ?? "";
      listeners.get(type)?.forEach((fn) => fn(ev));
      return true;
    },
  };
  Object.defineProperty(globalThis, "window", { value: mockWin, configurable: true, writable: true });
  return { localStorage, mockWin };
}

function collectElements(
  node: unknown,
  pred: (el: ReactElement<Record<string, unknown>>) => boolean,
  out: Array<ReactElement<Record<string, unknown>>> = [],
): Array<ReactElement<Record<string, unknown>>> {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const item of node) collectElements(item, pred, out);
    return out;
  }
  const el = node as ReactElement<Record<string, unknown>>;
  if ("type" in el && "props" in el) {
    if (pred(el)) out.push(el);
    if (el.props?.children) collectElements(el.props.children, pred, out);
  }
  return out;
}

describe("R3: Интерактивный тур и онбординг DS v4", () => {
  const originalWindow = globalThis.window;

  beforeEach(() => {
    installMockWindow();
    apiStateMock.completeOnboardingV3.mockClear();
  });

  afterEach(() => {
    hookRuntime.unmount();
    vi.useRealTimers();
    if (originalWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      Object.defineProperty(globalThis, "window", { value: originalWindow, configurable: true, writable: true });
    }
  });

  it("покрывает все 11 разделов v4 (1–3 шага), привязан к реальным data-tour и не содержит жаргона / v3-имён", () => {
    for (const sec of TOUR_SECTION_IDS) {
      const steps = getTourStepsForSection(sec);
      expect(steps.length, `раздел ${sec} должен иметь 1–3 шага`).toBeGreaterThanOrEqual(1);
      expect(steps.length).toBeLessThanOrEqual(3);
    }

    const targets = new Set(TOUR_STEPS.map((s) => s.targetId));
    expect(targets.size).toBe(TOUR_STEPS.length);

    const screenModules = import.meta.glob(
      [
        "../overview/**/*.tsx",
        "../coverage/**/*.tsx",
        "../claude-telemetry/**/*.tsx",
        "../antigravity/**/*.tsx",
        "../connect/**/*.tsx",
        "../clean-room/**/*.tsx",
        "../checks/**/*.tsx",
        "../bunker/**/*.tsx",
        "../guides/**/*.tsx",
        "../settings/**/*.tsx",
      ],
      { query: "?raw", import: "default", eager: true },
    ) as Record<string, string>;
    const allScreenSource = Object.values(screenModules).join("\n");

    for (const step of TOUR_STEPS) {
      expect(step.title.trim().length).toBeGreaterThan(2);
      expect(step.text.trim().length).toBeGreaterThan(10);
      expect(allScreenSource, `data-tour="${step.targetId}" должен быть размечен в V4-экране`).toContain(
        `data-tour="${step.targetId}"`,
      );
      const combined = `${step.title} ${step.text}`;
      for (const banned of ["Launchpad", "PayShield", "KYC", "BIN", "Stripe", "home", "services", "backup", "хвост", "PAC", "WinTun", "Sidecar", "ВПН"]) {
        expect(combined).not.toMatch(new RegExp(banned, "i"));
      }
    }
    const allTourText = TOUR_STEPS.map((s) => `${s.title} ${s.text}`).join(" ");
    for (const term of ["Покрыть только ИИ", "Покрыть весь интернет", "Только один сервер", "Ваш VPN", "VPN Заставы"]) {
      expect(allTourText).toContain(term);
    }
  });

  it("управляет сквозным туром (next/prev/skip/resetAllTours), localStorage и переключением разделов", async () => {
    const onSelectSection = vi.fn();
    let opts: UseV4TourOptions = {
      section: "overview",
      onSelectSection,
      welcomeOpen: false,
      onboardingDone: false,
    };
    let tour!: ReturnType<typeof useV4Tour>;
    const render = () => {
      hookRuntime.beginRender();
      tour = useV4Tour(opts);
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();

    expect(tour.tourOpen).toBe(false);

    // 1. Запуск полного сквозного тура
    tour.startTour();
    await Promise.resolve();
    expect(tour.tourOpen).toBe(true);
    expect(tour.stepIndex).toBe(0);
    expect(tour.totalSteps).toBe(TOUR_STEPS.length);
    expect(tour.currentStep?.section).toBe("overview");

    // 2. Проходим 3 шага Обзора -> автопереход на "connect"
    tour.nextStep();
    await Promise.resolve();
    expect(tour.stepIndex).toBe(1);
    tour.nextStep();
    await Promise.resolve();
    expect(tour.stepIndex).toBe(2);
    tour.nextStep();
    await Promise.resolve();
    expect(tour.currentStep?.section).toBe("connect");
    expect(onSelectSection).toHaveBeenCalledWith("connect");
    expect(readSeenTourSections()).toContain("overview");

    // 3. Возврат назад возвращает на "overview"
    tour.prevStep();
    await Promise.resolve();
    expect(tour.stepIndex).toBe(2);
    expect(tour.currentStep?.section).toBe("overview");
    expect(onSelectSection).toHaveBeenLastCalledWith("overview");

    // 4. Пропуск тура закрывает и фиксирует разделы в localStorage
    tour.skipTour();
    await Promise.resolve();
    expect(tour.tourOpen).toBe(false);
    expect(window.localStorage.getItem(TOUR_V4_SEEN_KEY)).not.toBeNull();

    // 5. resetAllTours() очищает storage, шлёт CustomEvent и запускает тур с Обзора
    const resetSpy = vi.fn();
    window.addEventListener(TOUR_V4_RESET_EVENT, resetSpy);
    resetAllTours();
    await Promise.resolve();
    expect(resetSpy).toHaveBeenCalledTimes(1);
    expect(readSeenTourSections()).toEqual([]);
    expect(tour.tourOpen).toBe(true);
    expect(tour.stepIndex).toBe(0);
    expect(tour.currentStep?.section).toBe("overview");

    // 6. Повторное прохождение тура по одному разделу ("cleanroom")
    tour.startTour("cleanroom");
    await Promise.resolve();
    expect(tour.totalSteps).toBe(3);
    expect(tour.currentStep?.id).toBe("clean-room-audit");
  });

  it("подавляется при welcomeOpen, isCrisis, hasBlockingModal и открывается при первом визите после знакомства", async () => {
    let opts: UseV4TourOptions = {
      section: "cleanroom",
      welcomeOpen: true,
      isCrisis: false,
      hasBlockingModal: false,
      onboardingDone: true,
    };
    let tour!: ReturnType<typeof useV4Tour>;
    const render = () => {
      hookRuntime.beginRender();
      tour = useV4Tour(opts);
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    expect(tour.tourOpen).toBe(false);

    // После закрытия WelcomeSheet при первом визите в cleanroom стартует 3-шаговый тур раздела
    opts = { ...opts, welcomeOpen: false };
    render();
    hookRuntime.flushEffects();
    await Promise.resolve();
    expect(tour.tourOpen).toBe(true);
    expect(tour.currentStep?.section).toBe("cleanroom");

    // Кризис и блокирующая модалка мгновенно подавляют показ тура
    opts = { ...opts, isCrisis: true };
    render();
    expect(tour.tourOpen).toBe(false);

    opts = { ...opts, isCrisis: false, hasBlockingModal: true };
    render();
    expect(tour.tourOpen).toBe(false);

    opts = { ...opts, hasBlockingModal: false };
    render();
    expect(tour.tourOpen).toBe(true);
  });

  it("подавляет hover-облачко маскота .za-say, пока тур активен (tourOpen)", async () => {
    vi.useFakeTimers();
    let suppressed = false;
    let explain!: ReturnType<typeof useMascotExplain>;
    const render = () => {
      hookRuntime.beginRender();
      explain = useMascotExplain({ protectionOn: true, suppressed });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();

    explain.showExplain("protection");
    vi.advanceTimersByTime(700);
    await Promise.resolve();
    expect(explain.entry).not.toBeNull();

    // Включаем тур -> .za-say очищается, а новые hover-наведения игнорируются
    suppressed = true;
    render();
    hookRuntime.flushEffects();
    await Promise.resolve();
    expect(explain.entry).toBeNull();
    expect(explain.isTalking).toBe(false);

    explain.showExplain("stop");
    vi.advanceTimersByTime(700);
    await Promise.resolve();
    expect(explain.entry).toBeNull();

    // В ShellV4Layout tourOverlay рендерится строго внутри .za-main с z-index: 35
    const layoutHtml = renderToStaticMarkup(
      createElement(
        ShellV4Layout,
        {
          section: "overview",
          onSelectSection: vi.fn(),
          status: { protectionOn: true },
          tourOpen: true,
          tourOverlay: createElement(TourOverlay, {
            open: true,
            step: TOUR_STEPS[0],
            stepIndex: 0,
            totalSteps: TOUR_STEPS.length,
            onPrev: vi.fn(),
            onNext: vi.fn(),
            onSkip: vi.fn(),
          }),
        },
        createElement("div", null, "Контент"),
      ),
    );
    const mainIdx = layoutHtml.indexOf('class="za-main za5-stage"');
    const tourIdx = layoutHtml.indexOf('data-testid="v4-tour-overlay"');
    expect(mainIdx).toBeGreaterThan(-1);
    expect(tourIdx).toBeGreaterThan(mainIdx);
    expect(layoutHtml).toContain("1 / " + TOUR_STEPS.length);
    expect(tourCssRaw).toContain("z-index: 35");
  });

  it("в компактном режиме 420×580 зажимается в пределах viewport (left: 10px; right: 10px; width: auto) и dock-fallback без перекрытий", () => {
    expect(isShellCompact(420)).toBe(true);
    expect(tourCssRaw).toContain("left: 10px;");
    expect(tourCssRaw).toContain("right: 10px;");
    expect(tourCssRaw).toContain("width: auto;");
    expect(tourCssRaw).toContain("max-width: none;");
    expect(tourCssRaw).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
    expect(tourCssRaw).not.toMatch(/\brgba?\s*\(/i);

    // 420×580: сайдбар 64px, .za-main 356×580. Большая карточка занимает почти весь экран -> dock fallback
    const dockPlacement = computeTourBubblePosition({
      mainRect: { left: 64, top: 0, right: 420, bottom: 580, width: 356, height: 580 },
      targetRect: { left: 80, top: 64, right: 404, bottom: 480, width: 324, height: 416 },
      bubbleWidth: 340,
      bubbleHeight: 176,
      compact: true,
    });
    expect(dockPlacement.mode).toBe("dock");

    // Если места снизу хватает -> позиционируется под целью с зажимом по левому краю
    const bottomPlacement = computeTourBubblePosition({
      mainRect: { left: 64, top: 0, right: 420, bottom: 580, width: 356, height: 580 },
      targetRect: { left: 80, top: 70, right: 404, bottom: 180, width: 324, height: 110 },
      bubbleWidth: 340,
      bubbleHeight: 176,
      compact: true,
    });
    expect(bottomPlacement.mode).toBe("bottom");
    expect(bottomPlacement.left).toBeGreaterThanOrEqual(8);

    const compactBubbleHtml = renderToStaticMarkup(
      createElement(TourOverlay, {
        open: true,
        compact: true,
        step: TOUR_STEPS[0],
        stepIndex: 0,
        totalSteps: 3,
        onPrev: vi.fn(),
        onNext: vi.fn(),
        onSkip: vi.fn(),
      }),
    );
    expect(compactBubbleHtml).toContain("za-tour-bubble--compact");
    expect(compactBubbleHtml).toContain("za-tour-bubble--dock");
    expect(compactBubbleHtml).toContain("1 / 3");
    expect(compactBubbleHtml).toContain("Пропустить");
    expect(compactBubbleHtml).toContain("Далее");
  });

  it("интегрирован с WelcomeSheet (4 цвета трея + старт тура), SystemGuardSection и CommandPalette (⌘K)", async () => {
    const onSelectSection = vi.fn();
    const onClose = vi.fn();
    const onStartTour = vi.fn();
    const welcomeHtml = renderToStaticMarkup(
      createElement(WelcomeSheet, { open: true, onClose, onSelectSection, onStartTour }),
    );
    expect(welcomeHtml).toContain("У меня есть ключ или подписка");
    expect(welcomeHtml).toContain("Я работаю через свой VPN");
    expect(welcomeHtml).toContain("Прокси для ИИ, 5 дней бесплатно");
    expect(welcomeHtml).toContain("Короткий тур");
    expect(welcomeHtml).toContain("Разберусь сам");
    expect(welcomeHtml).not.toContain("4 990");

    let welcomeTree!: ReactElement;
    hookRuntime.reset(() => {
      hookRuntime.beginRender();
      welcomeTree = WelcomeSheet({ open: true, onClose, onSelectSection, onStartTour }) as ReactElement;
    });
    welcomeTree = WelcomeSheet({ open: true, onClose, onSelectSection, onStartTour }) as ReactElement;
    const tourBtn = collectElements(
      welcomeTree,
      (el) => JSON.stringify(el.props.children ?? "").includes("Короткий тур"),
    ).find((el) => typeof el.props.onClick === "function");
    expect(tourBtn).toBeTruthy();
    await (tourBtn!.props.onClick as () => Promise<void>)();
    expect(apiStateMock.completeOnboardingV3).toHaveBeenCalledTimes(1);
    expect(onSelectSection).toHaveBeenCalledWith("overview");
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onStartTour).toHaveBeenCalledTimes(1);

    // 2-й путь в WelcomeSheet («Я работаю через свой VPN») включает режим поверх VPN и ведёт на overview
    const onUseOwnVpn = vi.fn();
    onSelectSection.mockClear();
    onClose.mockClear();
    let ownVpnTree!: ReactElement;
    hookRuntime.reset(() => {
      hookRuntime.beginRender();
      ownVpnTree = WelcomeSheet({
        open: true,
        onClose,
        onSelectSection,
        onUseOwnVpn,
      }) as ReactElement;
    });
    hookRuntime.beginRender();
    ownVpnTree = WelcomeSheet({
      open: true,
      onClose,
      onSelectSection,
      onUseOwnVpn,
    }) as ReactElement;
    const ownVpnBtn = collectElements(
      ownVpnTree,
      (el) => JSON.stringify(el.props.children ?? "").includes("Я работаю через свой VPN"),
    ).find((el) => typeof el.props.onClick === "function");
    expect(ownVpnBtn).toBeTruthy();
    await (ownVpnBtn!.props.onClick as () => Promise<void>)();
    await Promise.resolve();
    await Promise.resolve();
    expect(onUseOwnVpn).toHaveBeenCalledTimes(1);
    expect(onSelectSection).toHaveBeenCalledWith("overview");
    expect(onClose).toHaveBeenCalledTimes(1);

    // SystemGuardSection: кнопка «Пройти тур по разделам»
    const onSettingsStartTour = vi.fn();
    let guardTree!: ReactElement;
    const renderGuard = () => {
      hookRuntime.beginRender();
      guardTree = SystemGuardSection({
        coworkStatus: null,
        coworkBusy: false,
        onInstallCoworkGuard: vi.fn(),
        onRefreshCoworkGuard: vi.fn(),
        exportBusy: false,
        onExportDiagnostics: vi.fn(async () => {}),
        previewItems: [],
        previewLoading: false,
        previewError: null,
        previewOpen: false,
        onTogglePreview: vi.fn(),
        onStartTour: onSettingsStartTour,
      }) as ReactElement;
    };
    hookRuntime.reset(renderGuard);
    renderGuard();
    const settingsBtn = collectElements(
      guardTree,
      (el) => el.props.children === "Пройти тур по разделам" && typeof el.props.onClick === "function",
    )[0];
    expect(settingsBtn).toBeTruthy();
    (settingsBtn.props.onClick as () => void)();
    expect(onSettingsStartTour).toHaveBeenCalledTimes(1);

    hookRuntime.unmount();

    // CommandPalette (⌘K): команда «Запустить интерактивный тур»
    const onPaletteStartTour = vi.fn();
    const paletteItems = buildCommandPaletteItems({
      onNavigate: vi.fn(),
      onStartTour: onPaletteStartTour,
    });
    const matched = filterPaletteItems(paletteItems, "тур");
    const tourCmd = matched.find((i) => i.id === "quick:tour");
    expect(tourCmd?.label).toBe("Запустить интерактивный тур");
    tourCmd?.onSelect();
    expect(onPaletteStartTour).toHaveBeenCalledTimes(1);

    const palHtml = renderToStaticMarkup(
      createElement(CommandPalette, {
        open: true,
        onClose: vi.fn(),
        onNavigate: vi.fn(),
        onStartTour: onPaletteStartTour,
      }),
    );
    expect(palHtml).toContain("Запустить интерактивный тур");
  });
});
