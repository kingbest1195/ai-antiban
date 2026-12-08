import { useEffect, useMemo, useRef, useState } from "react";
import type { RefObject } from "react";

export interface OverviewBalanceInput {
  compact?: boolean;
  attnCount: number;
  showWeek?: boolean;
  showStar?: boolean;
  /** Измеренная (или стартовая) высота левой карточки ленты. */
  leftBaseHeight?: number;
  /** Измеренная (или стартовая) высота правой карточки советов. */
  rightBaseHeight?: number;
  weekHeight?: { left: number; right: number };
  starHeight?: { left: number; right: number };
}

export interface OverviewBalanceResult {
  weekLeft: boolean;
  weekRight: boolean;
  starLeft: boolean;
  starRight: boolean;
  feedRows: number;
}

const DEFAULT_LEFT_BASE_HEIGHT = 184 + 33 * 6;
const DEFAULT_WEEK_HEIGHT = { left: 175, right: 205 };
const DEFAULT_STAR_HEIGHT = { left: 140, right: 175 };
const COLUMN_GAP = 16;
const FEED_ROW_HEIGHT = 33;

/**
 * Чистый алгоритм балансировки колонок «Обзора» (из `design/v4-prototype/source/script.js`).
 * Карточки «Твоя неделя в ИИ» и «Поставить звезду» уходят в более короткую колонку,
 * а число строк ленты (5–10) подстраивается под разницу высот.
 */
export function balanceOverviewColumns({
  compact = false,
  attnCount,
  showWeek = true,
  showStar = true,
  leftBaseHeight,
  rightBaseHeight,
  weekHeight = DEFAULT_WEEK_HEIGHT,
  starHeight = DEFAULT_STAR_HEIGHT,
}: OverviewBalanceInput): OverviewBalanceResult {
  let left = leftBaseHeight ?? DEFAULT_LEFT_BASE_HEIGHT;
  let right = rightBaseHeight ?? 62 + (attnCount > 0 ? attnCount * 165 : 60);

  let weekLeft = false;
  let weekRight = false;
  let starLeft = false;
  let starRight = false;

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

  return { weekLeft, weekRight, starLeft, starRight, feedRows };
}

export interface UseOverviewColumnBalanceOptions {
  compact: boolean;
  attnCount: number;
  showWeek: boolean;
  showStar: boolean;
  feedCardRef: RefObject<HTMLElement | null>;
  adviceCardRef: RefObject<HTMLElement | null>;
}

/** ResizeObserver-обёртка над `balanceOverviewColumns` для подстройки под реальные высоты DOM. */
export function useOverviewColumnBalance({
  compact,
  attnCount,
  showWeek,
  showStar,
  feedCardRef,
  adviceCardRef,
}: UseOverviewColumnBalanceOptions): OverviewBalanceResult {
  const [heights, setHeights] = useState<{ left?: number; right?: number }>({});
  const rafRef = useRef<number | null>(null);
  const feedRowsRef = useRef<number>(6);

  useEffect(() => {
    if (compact || typeof ResizeObserver === "undefined") return;
    const measure = () => {
      const left = feedCardRef.current?.getBoundingClientRect().height;
      const right = adviceCardRef.current?.getBoundingClientRect().height;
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
        leftBaseHeight: heights.left,
        rightBaseHeight: heights.right,
      }),
    [compact, attnCount, showWeek, showStar, heights.left, heights.right],
  );
  feedRowsRef.current = result.feedRows;
  return result;
}
