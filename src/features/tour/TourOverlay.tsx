import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useShellV4Compact } from "../shell-v4/ShellV4Layout";
import { TourBubble } from "./TourBubble";
import { computeTourBubblePosition, findTourTarget } from "./tourPosition";
import type { TourBubblePlacement } from "./tourPosition";
import type { TourStep } from "./tourSteps";
import "./tour.css";

export interface TourOverlayProps {
  open: boolean;
  step: TourStep | null;
  stepIndex: number;
  totalSteps: number;
  compact?: boolean;
  onPrev: () => void;
  onNext: () => void;
  onSkip: () => void;
}

const DEFAULT_BUBBLE_HEIGHT = 176;
const DEFAULT_BUBBLE_WIDTH = 340;

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/** Оверлей интерактивного тура внутри `.za-main`: подсветка цели и умное позиционирование пузыря. */
export function TourOverlay({
  open,
  step,
  stepIndex,
  totalSteps,
  compact: compactProp,
  onPrev,
  onNext,
  onSkip,
}: TourOverlayProps) {
  const shellCompact = useShellV4Compact();
  const compact = compactProp ?? shellCompact;
  const overlayRef = useRef<HTMLDivElement>(null);
  const bubbleRef = useRef<HTMLDivElement>(null);
  const activeTargetRef = useRef<HTMLElement | null>(null);
  const [placement, setPlacement] = useState<TourBubblePlacement>({ mode: "dock" });

  const updatePosition = useCallback(() => {
    if (!open || !step) return;
    const overlayEl = overlayRef.current;
    const mainEl = overlayEl?.closest(".za-main") ?? overlayEl?.parentElement;
    if (!mainEl) {
      setPlacement({ mode: "dock" });
      return;
    }

    const targetEl = findTourTarget(step.targetId);
    const mainRect = mainEl.getBoundingClientRect();
    const targetRect = targetEl ? targetEl.getBoundingClientRect() : null;
    const bubbleRect = bubbleRef.current?.getBoundingClientRect();
    const fallbackW = compact && typeof window !== "undefined"
      ? Math.min(DEFAULT_BUBBLE_WIDTH, Math.max(220, window.innerWidth - 68))
      : DEFAULT_BUBBLE_WIDTH;
    const bubbleWidth = bubbleRect && bubbleRect.width > 0 ? bubbleRect.width : fallbackW;
    const bubbleHeight = bubbleRect && bubbleRect.height > 0 ? bubbleRect.height : DEFAULT_BUBBLE_HEIGHT;

    setPlacement(
      computeTourBubblePosition({
        mainRect,
        targetRect,
        bubbleWidth,
        bubbleHeight,
        compact,
      }),
    );
  }, [open, step, compact]);

  // Снимаем/ставим атрибут [data-tour-active="true"] и скроллим цель в видимую область.
  useEffect(() => {
    const clearActive = () => {
      if (activeTargetRef.current) {
        activeTargetRef.current.removeAttribute("data-tour-active");
        activeTargetRef.current = null;
      }
    };

    if (!open || !step) {
      clearActive();
      return;
    }

    let cancelled = false;
    let rafId = 0;
    let observer: MutationObserver | null = null;

    const schedulePositionUpdate = () => {
      if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
        if (rafId && typeof window.cancelAnimationFrame === "function") {
          window.cancelAnimationFrame(rafId);
        }
        rafId = window.requestAnimationFrame(() => {
          rafId = 0;
          if (!cancelled) updatePosition();
        });
      }
    };

    const attachTarget = (targetEl: HTMLElement) => {
      clearActive();
      targetEl.setAttribute("data-tour-active", "true");
      activeTargetRef.current = targetEl;
      if (typeof targetEl.scrollIntoView === "function") {
        targetEl.scrollIntoView({
          block: "nearest",
          inline: "nearest",
          behavior: prefersReducedMotion() ? "auto" : "smooth",
        });
      }
    };

    clearActive();
    const targetEl = findTourTarget(step.targetId);
    if (targetEl) {
      attachTarget(targetEl);
      schedulePositionUpdate();
    } else if (typeof MutationObserver !== "undefined" && typeof document !== "undefined") {
      const observeRoot =
        overlayRef.current?.closest?.(".za-main") ??
        document.body ??
        document.documentElement;
      if (observeRoot) {
        observer = new MutationObserver(() => {
          if (cancelled) return;
          const nextTarget = findTourTarget(step.targetId);
          if (!nextTarget) return;
          observer?.disconnect();
          observer = null;
          attachTarget(nextTarget);
          updatePosition();
          schedulePositionUpdate();
        });
        observer.observe(observeRoot, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ["data-tour", "hidden"],
        });
      }
      schedulePositionUpdate();
    } else {
      schedulePositionUpdate();
    }

    return () => {
      cancelled = true;
      observer?.disconnect();
      observer = null;
      if (rafId && typeof window !== "undefined" && typeof window.cancelAnimationFrame === "function") {
        window.cancelAnimationFrame(rafId);
      }
      clearActive();
    };
  }, [open, step, updatePosition]);

  useLayoutEffect(() => {
    if (!open || !step) return;
    updatePosition();
  }, [open, step, stepIndex, compact, updatePosition]);

  useEffect(() => {
    if (!open || typeof window === "undefined") return;
    const onResizeOrScroll = () => updatePosition();
    const mainEl = overlayRef.current?.closest?.(".za-main");
    const scrollEl = mainEl?.querySelector?.(".za-scroll");
    window.addEventListener("resize", onResizeOrScroll);
    scrollEl?.addEventListener("scroll", onResizeOrScroll, { passive: true });
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined" && mainEl) {
      ro = new ResizeObserver(onResizeOrScroll);
      ro.observe(mainEl);
    }
    return () => {
      window.removeEventListener("resize", onResizeOrScroll);
      scrollEl?.removeEventListener("scroll", onResizeOrScroll);
      ro?.disconnect();
    };
  }, [open, updatePosition]);

  useEffect(() => {
    if (!open || typeof document === "undefined") return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        onSkip();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [open, onSkip]);

  if (!open || !step) return null;

  return (
    <div
      ref={overlayRef}
      className="za-tour"
      data-testid="v4-tour-overlay"
      data-tour-step={step.id}
    >
      <TourBubble
        step={step}
        stepIndex={stepIndex}
        totalSteps={totalSteps}
        placement={placement}
        compact={compact}
        bubbleRef={bubbleRef}
        onPrev={onPrev}
        onNext={onNext}
        onSkip={onSkip}
      />
    </div>
  );
}
