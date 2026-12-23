import { useEffect, useRef } from "react";
import type { RefObject } from "react";
import { isTauri } from "@tauri-apps/api/core";
import { resizeTrayPopover } from "../../utils/api/trayPopover";

export const TRAY_POPOVER_MIN_HEIGHT = 240;
export const TRAY_POPOVER_MAX_HEIGHT = 560;
/** Суммарный вертикальный padding `.zp-tray-win` (6px сверху + 6px снизу). */
export const TRAY_POPOVER_VERTICAL_PADDING = 12;
export const TRAY_POPOVER_OPEN_DEDUPE_MS = 350;

/** Возвращает true, если с последнего открытия поповера прошло >= 350 мс (или это первый вызов). */
export function shouldHandleTrayOpen(lastOpenAt: number | null, now: number): boolean {
  if (lastOpenAt === null) return true;
  return now - lastOpenAt >= TRAY_POPOVER_OPEN_DEDUPE_MS;
}

/** Вычисляет зажатую в `[240, 560]` высоту окна `tray-popover` с учётом отступа под тень. */
export function computeTrayPopoverWindowHeight(contentHeight: number): number {
  if (!Number.isFinite(contentHeight) || contentHeight <= 0) {
    return 496;
  }
  return Math.min(
    TRAY_POPOVER_MAX_HEIGHT,
    Math.max(TRAY_POPOVER_MIN_HEIGHT, Math.ceil(contentHeight + TRAY_POPOVER_VERTICAL_PADDING)),
  );
}

/** Измеряет полную естественную высоту карточки поповера с учётом прокручиваемой области `.zp-rows`. */
export function measureTrayPopoverNaturalHeight(el: HTMLElement): number {
  const rect = el.getBoundingClientRect();
  if (!rect || rect.height <= 0) return 0;
  const rows = el.querySelector<HTMLElement>(".zp-rows");
  if (!rows) return rect.height;
  const hiddenOverflow = Math.max(0, rows.scrollHeight - rows.clientHeight);
  return rect.height + hiddenOverflow;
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
      const naturalHeight = measureTrayPopoverNaturalHeight(el);
      if (naturalHeight <= 0) return;
      const nextHeight = computeTrayPopoverWindowHeight(naturalHeight);
      if (lastSentHeightRef.current === nextHeight) return;
      lastSentHeightRef.current = nextHeight;
      void resizeTrayPopover(nextHeight);
    };

    syncHeight();
    let rafId: number | null = null;
    const scheduleSync = () => {
      if (typeof requestAnimationFrame === "undefined") {
        syncHeight();
        return;
      }
      if (rafId !== null) cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(syncHeight);
    };

    const rows = el.querySelector<HTMLElement>(".zp-rows");
    const resizeObserver =
      typeof ResizeObserver !== "undefined" ? new ResizeObserver(scheduleSync) : null;
    resizeObserver?.observe(el);
    if (rows) resizeObserver?.observe(rows);

    const mutationObserver =
      rows && typeof MutationObserver !== "undefined" ? new MutationObserver(scheduleSync) : null;
    if (rows) {
      mutationObserver?.observe(rows, { childList: true, subtree: true });
    }

    return () => {
      resizeObserver?.disconnect();
      mutationObserver?.disconnect();
      if (rafId !== null && typeof cancelAnimationFrame !== "undefined") {
        cancelAnimationFrame(rafId);
      }
    };
  }, [enabled, openSeq, sectionRef]);
}
