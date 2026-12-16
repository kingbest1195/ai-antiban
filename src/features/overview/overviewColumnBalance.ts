import { useEffect, useMemo, useRef, useState } from "react";
import type { RefObject } from "react";

export interface OverviewBalanceInput {
  compact?: boolean;
  attnCount: number;
  showWeek?: boolean;
  showStar?: boolean;
  showQuota?: boolean;
  /** Измеренная (или стартовая) высота левой карточки ленты. */
  leftBaseHeight?: number;
  /** Измеренная (или стартовая) высота правой карточки советов. */
  rightBaseHeight?: number;
  weekHeight?: { left: number; right: number };
  starHeight?: { left: number; right: number };
  quotaHeight?: { left: number; right: number };
}

export interface OverviewBalanceResult {
  weekLeft: boolean;
  weekRight: boolean;
  starLeft: boolean;
  starRight: boolean;
  quotaLeft?: boolean;
  quotaRight?: boolean;
  feedRows: number;
}

const DEFAULT_LEFT_BASE_HEIGHT = 184 + 33 * 6;
const DEFAULT_WEEK_HEIGHT = { left: 175, right: 205 };
const DEFAULT_STAR_HEIGHT = { left: 140, right: 175 };
const DEFAULT_QUOTA_HEIGHT = { left: 360, right: 390 };
const COLUMN_GAP = 16;
const FEED_ROW_HEIGHT = 33;

/**
 * Чистый алгоритм балансировки колонок «Обзора» (из `design/v4-prototype/source/script.js`).
 * Карточки «Пульт квот», «Твоя неделя в ИИ» и «Поставить звезду» уходят в более короткую колонку,
 * а число строк ленты (5–10) подстраивается под разницу высот.
 */
export function balanceOverviewColumns({
  compact = false,
  attnCount,
  showWeek = true,
  showStar = true,
  showQuota = false,
  leftBaseHeight,
  rightBaseHeight,
  weekHeight = DEFAULT_WEEK_HEIGHT,
  starHeight = DEFAULT_STAR_HEIGHT,
  quotaHeight = DEFAULT_QUOTA_HEIGHT,
}: OverviewBalanceInput): OverviewBalanceResult {
  let left = leftBaseHeight ?? DEFAULT_LEFT_BASE_HEIGHT;
  let right = rightBaseHeight ?? 62 + (attnCount > 0 ? attnCount * 165 : 60);

  let quotaLeft = false;
  let quotaRight = false;
  let weekLeft = false;
  let weekRight = false;
  let starLeft = false;
  let starRight = false;

  if (showQuota) {
    if (!compact && left < right) {
      quotaLeft = true;
      left += quotaHeight.left + COLUMN_GAP;
    } else {
      quotaRight = true;
      right += quotaHeight.right + COLUMN_GAP;
    }
  }

  if (showWeek) {
    if (!compact && left < right) {
      weekLeft = true;
      left += weekHeight.left + COLUMN_GAP;
    } else {
      weekRight = true;
      right += weekHeight.right + COLUMN_GAP;
    }
  }

  if (showStar) {
    if (!compact && left < right) {
      starLeft = true;
      left += starHeight.left + COLUMN_GAP;
    } else {
      starRight = true;
      right += starHeight.right + COLUMN_GAP;
    }
  }

  const feedRows = compact
    ? 6
    : Math.max(5, Math.min(10, 6 + Math.floor((right - left) / FEED_ROW_HEIGHT)));

  if (!showQuota) {
    return { weekLeft, weekRight, starLeft, starRight, feedRows };
  }
  return { weekLeft, weekRight, starLeft, starRight, quotaLeft, quotaRight, feedRows };
}

export interface UseOverviewColumnBalanceOptions {
  compact: boolean;
  attnCount: number;
  showWeek: boolean;
  showStar: boolean;
  showQuota?: boolean;
  feedCardRef: RefObject<HTMLElement | null>;
  adviceCardRef: RefObject<HTMLElement | null>;
}

/**
 * Измеряет контентную высоту карточки без растяжения от `.za-fill` (`flex: 1 0 auto`),
 * чтобы балансировщик колонок не осциллировал при выравнивании высоты соседней колонки.
 */
export function measureIntrinsicCardHeight(el: HTMLElement | null): number | undefined {
  if (!el) return undefined;
  const rectHeight = el.getBoundingClientRect().height;
  if (
    !el.classList?.contains("za-fill") ||
    !el.children ||
    el.children.length === 0 ||
    typeof getComputedStyle !== "function"
  ) {
    return rectHeight;
  }
  const style = getComputedStyle(el);
  const padBorder =
    (parseFloat(style.paddingTop) || 0) +
    (parseFloat(style.paddingBottom) || 0) +
    (parseFloat(style.borderTopWidth) || 0) +
    (parseFloat(style.borderBottomWidth) || 0);
  const rowGap = parseFloat(style.rowGap || style.gap) || 0;
  let childrenSum = 0;
  let visibleCount = 0;
  for (const child of Array.from(el.children)) {
    const childStyle = getComputedStyle(child);
    if (childStyle.display === "none") continue;
    const h = child.getBoundingClientRect().height;
    const isAutoFoot = child.classList?.contains("za-feed__foot");
    const mt = isAutoFoot ? 0 : parseFloat(childStyle.marginTop) || 0;
    const mb = parseFloat(childStyle.marginBottom) || 0;
    childrenSum += h + mt + mb;
    visibleCount += 1;
  }
  const gaps = visibleCount > 1 ? rowGap * (visibleCount - 1) : 0;
  return padBorder + childrenSum + gaps;
}

/** ResizeObserver-обёртка над `balanceOverviewColumns` для подстройки под реальные высоты DOM. */
export function useOverviewColumnBalance({
  compact,
  attnCount,
  showWeek,
  showStar,
  showQuota = false,
  feedCardRef,
  adviceCardRef,
}: UseOverviewColumnBalanceOptions): OverviewBalanceResult {
  const [heights, setHeights] = useState<{ left?: number; right?: number }>({});
  const rafRef = useRef<number | null>(null);
  const feedRowsRef = useRef<number>(6);

  useEffect(() => {
    if (compact || typeof ResizeObserver === "undefined") return;
    const measure = () => {
      const left = measureIntrinsicCardHeight(feedCardRef.current);
      const right = measureIntrinsicCardHeight(adviceCardRef.current);
      if (!left && !right) return;
      setHeights((prev) => {
        // Нормализуем измеренную высоту левой карточки к базовым 6 строкам,
        // чтобы изменение `feedRows` не вызывало осцилляцию ResizeObserver в wide-режиме.
        const nextLeft =
          left && left > 0
            ? Math.round(left - (feedRowsRef.current - 6) * FEED_ROW_HEIGHT)
            : prev.left;
        const nextRight = right && right > 0 ? Math.round(right) : prev.right;
        const leftChanged =
          nextLeft !== undefined && (prev.left === undefined || Math.abs(nextLeft - prev.left) >= 6);
        const rightChanged =
          nextRight !== undefined && (prev.right === undefined || Math.abs(nextRight - prev.right) >= 6);
        if (!leftChanged && !rightChanged) return prev;
        return {
          left: leftChanged ? nextLeft : prev.left,
          right: rightChanged ? nextRight : prev.right,
        };
      });
    };

    const observer = new ResizeObserver(() => {
      if (typeof requestAnimationFrame === "undefined") {
        measure();
        return;
      }
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
      rafRef.current = requestAnimationFrame(measure);
    });

    if (feedCardRef.current) observer.observe(feedCardRef.current);
    if (adviceCardRef.current) observer.observe(adviceCardRef.current);
    measure();

    return () => {
      observer.disconnect();
      if (rafRef.current !== null && typeof cancelAnimationFrame !== "undefined") {
        cancelAnimationFrame(rafRef.current);
      }
    };
  }, [compact, feedCardRef, adviceCardRef]);

  const result = useMemo(
    () =>
      balanceOverviewColumns({
        compact,
        attnCount,
        showWeek,
        showStar,
        showQuota,
        leftBaseHeight: heights.left,
        rightBaseHeight: heights.right,
      }),
    [compact, attnCount, showWeek, showStar, showQuota, heights.left, heights.right],
  );
  feedRowsRef.current = result.feedRows;
  return result;
}
