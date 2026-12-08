import { useEffect, useRef, useState } from "react";

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return true;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/**
 * Плавная анимация целочисленного счётчика (ease-out) с учётом `prefers-reduced-motion`.
 * На первом рендере (включая SSR) сразу возвращает `target` без мигания с нуля.
 */
export function useAnimatedNumber(target: number, durationMs = 360): number {
  const safeTarget = Number.isFinite(target) ? target : 0;
  const [display, setDisplay] = useState(safeTarget);
  const currentRef = useRef(safeTarget);

  useEffect(() => {
    const from = currentRef.current;
    if (from === safeTarget) return;

    if (
      durationMs <= 0 ||
      prefersReducedMotion() ||
      typeof requestAnimationFrame !== "function" ||
      typeof performance === "undefined"
    ) {
      currentRef.current = safeTarget;
      setDisplay(safeTarget);
      return;
    }

    let rafId = 0;
    const start = performance.now();
    const delta = safeTarget - from;

    const step = (now: number) => {
      const elapsed = now - start;
      const t = Math.min(1, Math.max(0, elapsed / durationMs));
      const eased = 1 - Math.pow(1 - t, 3);
      const next = t >= 1 ? safeTarget : Math.round(from + delta * eased);
      currentRef.current = next;
      setDisplay(next);
      if (t < 1) {
        rafId = requestAnimationFrame(step);
      }
    };

    rafId = requestAnimationFrame(step);
    return () => {
      if (rafId && typeof cancelAnimationFrame === "function") {
        cancelAnimationFrame(rafId);
      }
    };
  }, [safeTarget, durationMs]);

  return display;
}
