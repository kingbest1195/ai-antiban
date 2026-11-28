import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Button } from "../../ui";
import { WatchdogMascot } from "../mascot";
import type { MascotExpressiveMood } from "../mascot/WatchdogMascot";
import type { TourStep } from "./tourSteps";
import "./microTour.css";

export interface MascotTourBubbleProps {
  step: TourStep;
  stepIndex: number;
  totalSteps: number;
  isLast: boolean;
  guardian?: boolean;
  onNext: () => void;
  onFinish: () => void;
  onDismiss: () => void;
}

interface AnchorLayout {
  mode: "anchored" | "dock";
  top?: number;
  left?: number;
  width?: number;
  placement?: "top" | "bottom";
  tailLeft?: number;
}

function clamp(val: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, val));
}

function findVisibleTourTarget(targetId: string): HTMLElement | null {
  if (typeof document === "undefined") return null;
  const candidates = document.querySelectorAll<HTMLElement>(`[data-tour="${targetId}"]`);
  for (const el of candidates) {
    if (!el.closest("[hidden]")) return el;
  }
  return null;
}

function scrollTargetIntoView(el: HTMLElement): void {
  const maybeIfNeeded = el as HTMLElement & { scrollIntoViewIfNeeded?: (center?: boolean) => void };
  if (typeof maybeIfNeeded.scrollIntoViewIfNeeded === "function") {
    maybeIfNeeded.scrollIntoViewIfNeeded(true);
    return;
  }
  el.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
}

const useSafeLayoutEffect = typeof window !== "undefined" ? useLayoutEffect : useEffect;

/** Ненавязчивый выразительный маскот с речевым пузырём возле активной секции. */
export function MascotTourBubble({
  step,
  stepIndex,
  totalSteps,
  isLast,
  guardian = false,
  onNext,
  onFinish,
  onDismiss,
}: MascotTourBubbleProps) {
  const bubbleRef = useRef<HTMLElement>(null);
  const [layout, setLayout] = useState<AnchorLayout>({ mode: "dock" });
  const expressiveMood: MascotExpressiveMood =
    stepIndex === totalSteps - 1 ? "happy" : stepIndex % 2 === 0 ? "talking" : "curious";

  useSafeLayoutEffect(() => {
    if (typeof window === "undefined" || typeof document === "undefined") {
      setLayout({ mode: "dock" });
      return;
    }

    const target = findVisibleTourTarget(step.targetId);
    if (!target) {
      setLayout({ mode: "dock" });
      return;
    }

    target.setAttribute("data-tour-active", "true");
    scrollTargetIntoView(target);

    const measure = () => {
      const rect = target.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) {
        setLayout({ mode: "dock" });
        return;
      }

      const vw = window.innerWidth || 460;
      const vh = window.innerHeight || 660;
      const width = Math.min(360, Math.max(240, vw - 24));
      const bubbleHeight = bubbleRef.current?.offsetHeight || 152;
      const centerX = rect.left + rect.width / 2;
      const left = clamp(centerX - width / 2, 12, Math.max(12, vw - width - 12));
      const tailLeft = clamp(centerX - left - 5, 20, width - 30);

      const spaceBelow = vh - rect.bottom;
      const spaceAbove = rect.top;
      const placeBottom = spaceBelow >= bubbleHeight + 16 || spaceBelow >= spaceAbove;

      const top = placeBottom
        ? clamp(rect.bottom + 10, 12, Math.max(12, vh - bubbleHeight - 12))
        : clamp(rect.top - bubbleHeight - 10, 12, Math.max(12, vh - bubbleHeight - 12));

      setLayout({
        mode: "anchored",
        top,
        left,
        width,
        placement: placeBottom ? "bottom" : "top",
        tailLeft,
      });
    };

    measure();
    window.addEventListener("resize", measure);
    window.addEventListener("scroll", measure, true);

    return () => {
      target.removeAttribute("data-tour-active");
      window.removeEventListener("resize", measure);
      window.removeEventListener("scroll", measure, true);
    };
  }, [step.id, step.targetId]);

  const anchoredStyle =
    layout.mode === "anchored"
      ? {
          top: layout.top,
          left: layout.left,
          width: layout.width,
        }
      : undefined;

  return (
    <aside
      ref={bubbleRef}
      className={layout.mode === "dock" ? "zs-tour-bubble zs-tour-bubble--dock" : "zs-tour-bubble"}
      style={anchoredStyle}
      role="status"
      aria-live="polite"
      aria-label={`Подсказка: ${step.title}`}
      data-tour-step={step.id}
      data-tour-mode={layout.mode}
    >
      {layout.mode === "anchored" && (
        <span
          className={layout.placement === "top" ? "zs-tour-tail zs-tour-tail--bottom" : "zs-tour-tail zs-tour-tail--top"}
          style={{ left: layout.tailLeft }}
          aria-hidden="true"
        />
      )}

      <div key={step.id} className="zs-tour-mascot-wrap">
        <WatchdogMascot
          state="protected"
          size={40}
          expressive={expressiveMood}
          guardian={guardian}
          decorative
        />
      </div>

      <div className="zs-tour-content">
        <div className="zs-tour-head">
          <span className="zs-tour-badge">
            {stepIndex + 1} / {totalSteps}
          </span>
          <h4 className="zs-tour-title">{step.title}</h4>
          <button
            type="button"
            className="zs-tour-close"
            onClick={onDismiss}
            aria-label="Закрыть подсказку"
          >
            ×
          </button>
        </div>

        <p className="zs-tour-body">{step.body}</p>

        <div className="zs-tour-actions">
          <Button size="sm" variant="primary" onClick={isLast ? onFinish : onNext}>
            {isLast ? "Понятно" : "Далее"}
          </Button>
        </div>
      </div>
    </aside>
  );
}
