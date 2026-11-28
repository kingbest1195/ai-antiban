// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ShellPage } from "../../shared/hooks";
import { SystemGuardSection } from "../settings/sections/SystemGuardSection";

const microTourCssRaw = readFileSync(new URL("./microTour.css", import.meta.url), "utf8");
import {
  MICRO_TOUR_SEEN_KEY,
  MascotTourBubble,
  MicroTourOverlay,
  TOUR_PAGE_IDS,
  TOUR_STEPS_BY_PAGE,
  getTourStepsForPage,
  markTourSeen,
  readSeenTours,
  resetAllMicroTours,
  useMicroTour,
} from "./index";

function makeMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear: () => store.clear(),
    getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
    key: (i: number) => Array.from(store.keys())[i] ?? null,
    removeItem: (k: string) => {
      store.delete(k);
    },
    setItem: (k: string, v: string) => {
      store.set(k, String(v));
    },
  };
}

function installMockWindow() {
  const localStorage = makeMemoryStorage();
  const listeners = new Map<string, Set<() => void>>();
  const mockWin = {
    localStorage,
    innerWidth: 460,
    innerHeight: 660,
    addEventListener: (type: string, fn: () => void) => {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type)!.add(fn);
    },
    removeEventListener: (type: string, fn: () => void) => {
      listeners.get(type)?.delete(fn);
    },
    dispatchEvent: (ev: { type?: string }) => {
      const set = ev?.type ? listeners.get(ev.type) : undefined;
      if (set) for (const fn of set) fn();
      return true;
    },
  };
  Object.defineProperty(globalThis, "window", { value: mockWin, configurable: true, writable: true });
  return { localStorage, mockWin };
}

function captureTour(opts: {
  page: ShellPage;
  onboardingOpen?: boolean;
  isCrisis?: boolean;
  hasBlockingModal?: boolean;
}) {
  let result!: ReturnType<typeof useMicroTour>;
  const Probe = () => {
    result = useMicroTour({
      page: opts.page,
      onboardingOpen: opts.onboardingOpen ?? false,
      isCrisis: opts.isCrisis ?? false,
      hasBlockingModal: opts.hasBlockingModal ?? false,
    });
    return null;
  };
  renderToStaticMarkup(createElement(Probe));
  return result;
}

describe("micro-tour: per-tab mascot micro-onboardings", () => {
  const originalWindow = globalThis.window;

  beforeEach(() => {
    installMockWindow();
  });

  afterEach(() => {
    if (originalWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      Object.defineProperty(globalThis, "window", { value: originalWindow, configurable: true, writable: true });
    }
  });

  it("covers all 7 main tabs with 2-3 steps each", () => {
    expect(TOUR_PAGE_IDS).toEqual(["home", "services", "clean-room", "backup", "connect", "checks", "guides"]);
    for (const page of TOUR_PAGE_IDS) {
      const steps = getTourStepsForPage(page);
      expect(steps.length).toBeGreaterThanOrEqual(2);
      expect(steps.length).toBeLessThanOrEqual(3);
    }
    expect(getTourStepsForPage("stats")).toEqual([]);
  });

  it("shows on first visit, marks page seen in zastava_micro_tour_seen_v1, and stays closed on second visit", () => {
    expect(MICRO_TOUR_SEEN_KEY).toBe("zastava_micro_tour_seen_v1");
    expect(readSeenTours()).toEqual([]);

    const firstVisit = captureTour({ page: "home" });
    expect(firstVisit.open).toBe(true);
    expect(firstVisit.stepIndex).toBe(0);
    expect(firstVisit.totalSteps).toBe(3);
    expect(firstVisit.step?.targetId).toBe("home-hero");

    markTourSeen("home");
    expect(readSeenTours()).toEqual(["home"]);
    expect(window.localStorage.getItem(MICRO_TOUR_SEEN_KEY)).toBe('["home"]');

    const secondVisit = captureTour({ page: "home" });
    expect(secondVisit.open).toBe(false);
    expect(secondVisit.step).toBeNull();

    // Another unvisited page still opens cleanly
    const servicesFirst = captureTour({ page: "services" });
    expect(servicesFirst.open).toBe(true);
    expect(servicesFirst.step?.targetId).toBe("services-list");
  });

  it("suppresses display when onboardingOpen === true, isCrisis === true, or hasBlockingModal === true", () => {
    expect(captureTour({ page: "home", onboardingOpen: true }).open).toBe(false);
    expect(captureTour({ page: "home", isCrisis: true }).open).toBe(false);
    expect(captureTour({ page: "home", hasBlockingModal: true }).open).toBe(false);

    // Overlay renders nothing during crisis or onboarding
    const hiddenByCrisis = renderToStaticMarkup(
      createElement(MicroTourOverlay, { page: "home", onboardingOpen: false, isCrisis: true }),
    );
    expect(hiddenByCrisis).toBe("");

    const hiddenByOnboarding = renderToStaticMarkup(
      createElement(MicroTourOverlay, { page: "home", onboardingOpen: true, isCrisis: false }),
    );
    expect(hiddenByOnboarding).toBe("");

    // Suppression must NOT mark the tab as seen
    expect(readSeenTours()).toEqual([]);
  });

  it("resetAllMicroTours() clears seen tabs cleanly and falls back safely if localStorage throws", () => {
    markTourSeen("home");
    markTourSeen("backup");
    markTourSeen("connect");
    expect(readSeenTours()).toEqual(["home", "backup", "connect"]);

    resetAllMicroTours();
    expect(readSeenTours()).toEqual([]);
    expect(captureTour({ page: "home" }).open).toBe(true);

    // Restricted webview fallback (localStorage throws)
    Object.defineProperty(globalThis, "window", {
      value: {
        get localStorage() {
          throw new Error("SecurityError");
        },
      },
      configurable: true,
      writable: true,
    });
    expect(() => readSeenTours()).not.toThrow();
    expect(readSeenTours()).toEqual([]);
    expect(() => resetAllMicroTours()).not.toThrow();
  });

  it("MascotTourBubble renders WatchdogMascot (protected, size=40), step badge, title, CTA, and corner dock fallback", () => {
    const step = TOUR_STEPS_BY_PAGE.home[0]!;
    const htmlNext = renderToStaticMarkup(
      createElement(MascotTourBubble, {
        step,
        stepIndex: 0,
        totalSteps: 3,
        isLast: false,
        guardian: true,
        onNext: vi.fn(),
        onFinish: vi.fn(),
        onDismiss: vi.fn(),
      }),
    );
    expect(htmlNext).toContain('data-mascot-state="protected"');
    expect(htmlNext).toContain('data-mascot-expressive="talking"');
    expect(htmlNext).toContain("zs-mascot--expressive-talking");
    expect(htmlNext).toContain('data-mascot-guardian="true"');
    expect(htmlNext).toContain("width:40px;height:40px");
    expect(htmlNext).toContain("1 / 3");
    expect(htmlNext).toContain(step.title);
    expect(htmlNext).toContain(step.body);
    expect(htmlNext).toContain("Далее");
    expect(htmlNext).toContain('aria-label="Закрыть подсказку"');
    expect(htmlNext).toContain('data-tour-mode="dock"');

    const middleStep = TOUR_STEPS_BY_PAGE.home[1]!;
    const htmlCurious = renderToStaticMarkup(
      createElement(MascotTourBubble, {
        step: middleStep,
        stepIndex: 1,
        totalSteps: 3,
        isLast: false,
        onNext: vi.fn(),
        onFinish: vi.fn(),
        onDismiss: vi.fn(),
      }),
    );
    expect(htmlCurious).toContain('data-mascot-expressive="curious"');
    expect(htmlCurious).toContain("zs-mascot--expressive-curious");

    const lastStep = TOUR_STEPS_BY_PAGE.connect[1]!;
    const htmlFinish = renderToStaticMarkup(
      createElement(MascotTourBubble, {
        step: lastStep,
        stepIndex: 1,
        totalSteps: 2,
        isLast: true,
        onNext: vi.fn(),
        onFinish: vi.fn(),
        onDismiss: vi.fn(),
      }),
    );
    expect(htmlFinish).toContain('data-mascot-expressive="happy"');
    expect(htmlFinish).toContain("zs-mascot--expressive-happy");
    expect(htmlFinish).toContain("2 / 2");
    expect(htmlFinish).toContain("Понятно");
    expect(microTourCssRaw).toContain("zs-tour-pop");
    expect(microTourCssRaw).not.toContain("zs-tour-bounce");
  });

  it("all tour steps use plain everyday Russian with zero technical jargon (ASN/DNSBL/SOCKS5/Clean Room/WebRTC)", () => {
    const allText = Object.values(TOUR_STEPS_BY_PAGE)
      .flat()
      .map((s) => `${s.title} ${s.body}`)
      .join("\n");

    for (const forbidden of [
      /\bASN\b/i,
      /\bDNSBL\b/i,
      /\bSOCKS5?\b/i,
      /Clean\s*Room/i,
      /\bWebRTC\b/i,
      /\bKYC\b/i,
      /\bBIN\b/i,
      /\bPAC\b/i,
      /\bTZ\b/i,
      /\bLaunchpad\b/i,
      /\bPowerPill\b/i,
    ]) {
      expect(allText).not.toMatch(forbidden);
    }
  });

  it("every tour targetId is wired as data-tour=... in the corresponding tab TSX and Settings exposes micro-tour reset", () => {
    const screenSources = import.meta.glob(
      [
        "../shell-v3/HomeHub.tsx",
        "../shell-v3/ServicesPage.tsx",
        "../clean-room/CleanRoomScreen.tsx",
        "../backup/BackupScreen.tsx",
        "../connect/ConnectSalesCards.tsx",
        "../connect/ConnectScreen.tsx",
        "../checks/ChecksScreen.tsx",
        "../guides/GuidesScreen.tsx",
      ],
      { query: "?raw", import: "default", eager: true },
    ) as Record<string, string>;
    const combinedScreens = Object.values(screenSources).join("\n");

    for (const page of TOUR_PAGE_IDS) {
      for (const step of TOUR_STEPS_BY_PAGE[page]) {
        expect(combinedScreens, `missing data-tour="${step.targetId}"`).toContain(`data-tour="${step.targetId}"`);
      }
    }

    const onResetMicroTours = vi.fn();
    const html = renderToStaticMarkup(
      createElement(SystemGuardSection, {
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
        cleaningProxy: false,
        proxyResult: null,
        onRequestCleanProxy: vi.fn(),
        onResetMicroTours,
        onReplayOnboarding: vi.fn(),
      }),
    );
    expect(html).toContain("Показать подсказки на вкладках снова");
    expect(html).toContain("Пройти знакомство заново");
  });
});
