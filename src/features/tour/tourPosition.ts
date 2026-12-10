export interface RectLike {
  left: number;
  top: number;
  right: number;
  bottom: number;
  width: number;
  height: number;
}

export type TourBubblePlacementMode = "top" | "bottom" | "dock";

export interface TourBubblePlacement {
  mode: TourBubblePlacementMode;
  top?: number;
  left?: number;
  arrowLeft?: number;
}

export interface ComputeTourBubbleOptions {
  mainRect: RectLike;
  targetRect: RectLike | null;
  bubbleWidth: number;
  bubbleHeight: number;
  compact: boolean;
  topbarHeight?: number;
}

const EDGE_PADDING_PX = 12;
const TARGET_GAP_PX = 12;

/** Находит видимый DOM-элемент цели по `[data-tour="<targetId>"]`, игнорируя скрытые экраны. */
export function findTourTarget(targetId: string): HTMLElement | null {
  if (typeof document === "undefined" || !targetId) return null;
  const escaped = targetId.replace(/["\\]/g, "\\$&");
  const candidates = document.querySelectorAll<HTMLElement>(`[data-tour="${escaped}"]`);
  for (const el of candidates) {
    if (!el.closest("[hidden]")) {
      return el;
    }
  }
  return candidates[0] ?? null;
}

/**
 * Вычисляет позицию пузыря тура внутри `.za-main` (не перекрывая сайдбар слева).
 * В компактном режиме `420×580` при нехватке места сверху/снизу возвращает `mode: "dock"`.
 */
export function computeTourBubblePosition({
  mainRect,
  targetRect,
  bubbleWidth,
  bubbleHeight,
  compact,
  topbarHeight = 52,
}: ComputeTourBubbleOptions): TourBubblePlacement {
  if (!targetRect || (targetRect.width <= 0 && targetRect.height <= 0)) {
    return { mode: "dock" };
  }

  const maxLeft = Math.max(EDGE_PADDING_PX, mainRect.width - bubbleWidth - EDGE_PADDING_PX);
  const relTop = targetRect.top - mainRect.top;
  const relBottom = targetRect.bottom - mainRect.top;
  const targetCenterX = targetRect.left - mainRect.left + targetRect.width / 2;

  const rawLeft = compact
    ? (mainRect.width - bubbleWidth) / 2
    : targetCenterX - bubbleWidth / 2;
  const left = Math.round(Math.min(maxLeft, Math.max(EDGE_PADDING_PX, rawLeft)));
  const arrowLeft = Math.round(
    Math.min(bubbleWidth - 20, Math.max(20, targetCenterX - left)),
  );

  const spaceBelow = mainRect.height - relBottom - EDGE_PADDING_PX;
  const spaceAbove = relTop - topbarHeight - EDGE_PADDING_PX;
  const needed = bubbleHeight + TARGET_GAP_PX;

  if (spaceBelow >= needed && relBottom + TARGET_GAP_PX >= topbarHeight) {
    return {
      mode: "bottom",
      top: Math.round(Math.max(topbarHeight + 8, relBottom + TARGET_GAP_PX)),
      left,
      arrowLeft,
    };
  }

  if (spaceAbove >= needed) {
    return {
      mode: "top",
      top: Math.round(Math.max(topbarHeight + 8, relTop - bubbleHeight - TARGET_GAP_PX)),
      left,
      arrowLeft,
    };
  }

  return { mode: "dock" };
}
