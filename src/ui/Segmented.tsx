import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { CSSProperties, KeyboardEvent } from "react";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";
import { cx } from "./cx";
import type { ExplainKey } from "../shared/copy/ru/exTexts";
import type { ExplainTargetProps } from "../features/mascot/mascotExplain";

export interface SegmentedOption<T extends string = string> {
  value: T;
  label: string;
  icon?: IconName;
  disabled?: boolean;
  explainKey?: ExplainKey;
}

export interface SegmentedProps<T extends string = string> {
  /** 2–4 варианта. */
  options: SegmentedOption<T>[];
  value: T;
  onChange: (value: T) => void;
  /** Название группы для скринридера. */
  "aria-label": string;
  className?: string;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

const useIsomorphicLayoutEffect = typeof window !== "undefined" ? useLayoutEffect : useEffect;

/** SSR-расчёт позиции ползунка `.za-seg__thumb` без DOM (по индексу активного таба). */
export function computeSegmentedThumbFallback(count: number, activeIndex: number): CSSProperties | undefined {
  if (count <= 0 || activeIndex < 0) return undefined;
  return {
    width: `calc((100% - 6px) / ${count})`,
    transform: `translateX(${activeIndex * 100}%)`,
  };
}

/** Выбор одного из 2–4 вариантов (radiogroup): стрелки переключают, Tab уходит из группы. */
export function Segmented<T extends string = string>({
  options,
  value,
  onChange,
  className,
  getExplainProps,
  ...rest
}: SegmentedProps<T>) {
  const ref = useRef<HTMLDivElement>(null);
  const activeIndex = options.findIndex((o) => o.value === value);
  const [measured, setMeasured] = useState<{ left: number; width: number } | null>(null);

  useIsomorphicLayoutEffect(() => {
    const root = ref.current;
    if (!root || activeIndex < 0) {
      setMeasured(null);
      return;
    }

    const measure = () => {
      const buttons = root.querySelectorAll<HTMLButtonElement>('[role="radio"]');
      const activeBtn = buttons[activeIndex];
      if (!activeBtn || activeBtn.offsetWidth <= 0) {
        setMeasured(null);
        return;
      }
      setMeasured({ left: activeBtn.offsetLeft, width: activeBtn.offsetWidth });
    };

    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(root);
    return () => ro.disconnect();
  }, [activeIndex, options.length, value]);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const enabled = options.filter((o) => !o.disabled);
    const index = enabled.findIndex((o) => o.value === value);
    let next = -1;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") next = (index + 1) % enabled.length;
    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = (index - 1 + enabled.length) % enabled.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = enabled.length - 1;
    if (next < 0) return;
    e.preventDefault();
    onChange(enabled[next].value);
    const buttons = ref.current?.querySelectorAll<HTMLButtonElement>('[role="radio"]:not(:disabled)');
    buttons?.[next]?.focus();
  };

  const thumbStyle: CSSProperties | undefined = measured
    ? {
        width: `${measured.width}px`,
        transform: `translateX(${measured.left - 3}px)`,
      }
    : computeSegmentedThumbFallback(options.length, activeIndex);

  return (
    <div
      ref={ref}
      role="radiogroup"
      aria-label={rest["aria-label"]}
      className={cx("za-seg", "zs-seg", className)}
      onKeyDown={onKeyDown}
    >
      {thumbStyle && <span className="za-seg__thumb" aria-hidden="true" style={thumbStyle} />}
      {options.map((o) => {
        const selected = o.value === value;
        const explainProps = o.explainKey
          ? getExplainProps
            ? getExplainProps(o.explainKey)
            : { "data-explain": o.explainKey }
          : undefined;
        return (
          <button
            key={o.value}
            type="button"
            role="radio"
            aria-checked={selected}
            tabIndex={selected ? 0 : -1}
            disabled={o.disabled}
            className={cx("za-seg__opt", "zs-seg__opt")}
            onClick={() => onChange(o.value)}
            {...explainProps}
          >
            {o.icon && <Icon name={o.icon} />}
            {o.label}
          </button>
        );
      })}
    </div>
  );
}
