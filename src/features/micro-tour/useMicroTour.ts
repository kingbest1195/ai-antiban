import { useCallback, useEffect, useState } from "react";
import type { ShellPage } from "../../shared/hooks";
import { getTourStepsForPage, isTourPageId, type TourPageId, type TourStep } from "./tourSteps";

export const MICRO_TOUR_SEEN_KEY = "zastava_micro_tour_seen_v1";
export const MICRO_TOUR_RESET_EVENT = "zastava:micro-tour-reset";

const resetListeners = new Set<() => void>();

export function readSeenTours(): TourPageId[] {
  try {
    if (typeof window === "undefined" || !window.localStorage) return [];
    const raw = window.localStorage.getItem(MICRO_TOUR_SEEN_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is TourPageId => typeof item === "string" && isTourPageId(item));
  } catch {
    return [];
  }
}

export function writeSeenTours(pages: readonly TourPageId[]): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    const unique = Array.from(new Set(pages.filter(isTourPageId)));
    window.localStorage.setItem(MICRO_TOUR_SEEN_KEY, JSON.stringify(unique));
  } catch {
    // Безопасный fallback для приватного режима и ограниченных webview.
  }
}

export function markTourSeen(page: TourPageId): TourPageId[] {
  const next = Array.from(new Set([...readSeenTours(), page]));
  writeSeenTours(next);
  return next;
}

/** Сбрасывает просмотренные микро-подсказки на всех вкладках и уведомляет открытые экраны. */
export function resetAllMicroTours(): void {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.removeItem(MICRO_TOUR_SEEN_KEY);
    }
  } catch {
    // ignore
  }
  for (const listener of resetListeners) {
    listener();
  }
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
    try {
      const ev = typeof CustomEvent === "function" ? new CustomEvent(MICRO_TOUR_RESET_EVENT) : null;
      if (ev) window.dispatchEvent(ev);
    } catch {
      // ignore
    }
  }
}

export interface UseMicroTourOptions {
  page: ShellPage;
  onboardingOpen: boolean;
  /** Антикризис: при alert / red / frozen / routeBroken / interceptActive подсказки не показываются. */
  isCrisis: boolean;
  hasBlockingModal?: boolean;
}

export interface UseMicroTourResult {
  open: boolean;
  pageId: TourPageId | null;
  step: TourStep | null;
  stepIndex: number;
  totalSteps: number;
  isLast: boolean;
  seenPages: readonly TourPageId[];
  next: () => void;
  dismiss: () => void;
  finish: () => void;
}

export function useMicroTour({
  page,
  onboardingOpen,
  isCrisis,
  hasBlockingModal = false,
}: UseMicroTourOptions): UseMicroTourResult {
  const [seenPages, setSeenPages] = useState<TourPageId[]>(readSeenTours);
  const [stepIndex, setStepIndex] = useState(0);

  const pageId = isTourPageId(page) ? page : null;
  const steps = getTourStepsForPage(page);

  useEffect(() => {
    setStepIndex(0);
  }, [page]);

  useEffect(() => {
    const syncFromReset = () => {
      setSeenPages(readSeenTours());
      setStepIndex(0);
    };
    resetListeners.add(syncFromReset);
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener(MICRO_TOUR_RESET_EVENT, syncFromReset);
    }
    return () => {
      resetListeners.delete(syncFromReset);
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener(MICRO_TOUR_RESET_EVENT, syncFromReset);
      }
    };
  }, []);

  const suppressed = onboardingOpen || isCrisis || hasBlockingModal;
  const alreadySeen = pageId ? seenPages.includes(pageId) : true;
  const open = Boolean(!suppressed && pageId && steps.length > 0 && !alreadySeen);
  const clampedIdx = steps.length > 0 ? Math.min(stepIndex, steps.length - 1) : 0;
  const step = open ? (steps[clampedIdx] ?? null) : null;
  const isLast = steps.length > 0 && clampedIdx >= steps.length - 1;

  const completePage = useCallback(() => {
    if (!pageId) return;
    setSeenPages(markTourSeen(pageId));
    setStepIndex(0);
  }, [pageId]);

  const next = useCallback(() => {
    if (!open) return;
    if (isLast) {
      completePage();
    } else {
      setStepIndex((idx) => Math.min(steps.length - 1, idx + 1));
    }
  }, [open, isLast, completePage, steps.length]);

  return {
    open,
    pageId,
    step,
    stepIndex: clampedIdx,
    totalSteps: steps.length,
    isLast,
    seenPages,
    next,
    dismiss: completePage,
    finish: completePage,
  };
}
