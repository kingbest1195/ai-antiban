import { useEffect, useRef } from "react";
import type { RefObject } from "react";
import { isTauri } from "@tauri-apps/api/core";
import { resizeTrayPopover } from "../../utils/api/trayPopover";

export const TRAY_POPOVER_MIN_HEIGHT = 240;
export const TRAY_POPOVER_MAX_HEIGHT = 480;
/** Суммарный вертикальный padding `.zp-tray-win` (6px сверху + 6px снизу). */
export const TRAY_POPOVER_VERTICAL_PADDING = 12;
export const TRAY_POPOVER_OPEN_DEDUPE_MS = 350;

/** Возвращает true, если с последнего открытия поповера прошло >= 350 мс (или это первый вызов). */
export function shouldHandleTrayOpen(lastOpenAt: number | null, now: number): boolean {
  if (lastOpenAt === null) return true;
  return now - lastOpenAt >= TRAY_POPOVER_OPEN_DEDUPE_MS;
}

/** Вычисляет зажатую в `[240, 480]` высоту окна `tray-popover` с учётом отступа под тень. */
export function computeTrayPopoverWindowHeight(contentHeight: number): number {
  if (!Number.isFinite(contentHeight) || contentHeight <= 0) {
    return 440;
  }
  return Math.min(
    TRAY_POPOVER_MAX_HEIGHT,
    Math.max(TRAY_POPOVER_MIN_HEIGHT, Math.ceil(contentHeight + TRAY_POPOVER_VERTICAL_PADDING)),
  );
}

/** Синхронизирует высоту нативного окна `tray-popover` с реальной высотой карточки через ResizeObserver. */
export function useTrayPopoverAutoSize(
  sectionRef: RefObject<HTMLElement | null>,
  enabled: boolean,
  openSeq: number,
): void {
  const lastSentHeightRef = useRef<number | null>(null);

  useEffect(() => {
    if (!enabled || !isTauri()) return;
    const el = sectionRef.current;
    if (!el) return;

    const syncHeight = () => {
      const rect = el.getBoundingClientRect();
      if (!rect || rect.height <= 0) return;
      const nextHeight = computeTrayPopoverWindowHeight(rect.height);
      if (lastSentHeightRef.current === nextHeight) return;
      lastSentHeightRef.current = nextHeight;
      void resizeTrayPopover(nextHeight);
    };

    syncHeight();
    if (typeof ResizeObserver === "undefined") return;
    let rafId: number | null = null;
    const observer = new ResizeObserver(() => {
      if (typeof requestAnimationFrame === "undefined") {
        syncHeight();
        return;
      }
      if (rafId !== null) cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(syncHeight);
    });
    observer.observe(el);

    return () => {
      observer.disconnect();
      if (rafId !== null && typeof cancelAnimationFrame !== "undefined") {
        cancelAnimationFrame(rafId);
      }
    };
  }, [enabled, openSeq, sectionRef]);
}
