import type { CSSProperties, RefObject } from "react";
import { Button, Icon, cx } from "../../ui";
import { V4_SECTION_TITLES } from "../../shared/copy/ru/v4ShellCopy";
import { WatchdogPaws, WatchdogV51Svg } from "../mascot";
import type { TourBubblePlacement } from "./tourPosition";
import type { TourStep } from "./tourSteps";

export interface TourBubbleProps {
  step: TourStep;
  stepIndex: number;
  totalSteps: number;
  placement: TourBubblePlacement;
  compact: boolean;
  bubbleRef?: RefObject<HTMLDivElement | null>;
  onPrev: () => void;
  onNext: () => void;
  onSkip: () => void;
}

/** Плавающий пузырь шага интерактивного тура DS v4 со счётчиком и навигацией. */
export function TourBubble({
  step,
  stepIndex,
  totalSteps,
  placement,
  compact,
  bubbleRef,
  onPrev,
  onNext,
  onSkip,
}: TourBubbleProps) {
  const isFirst = stepIndex <= 0;
  const isLast = stepIndex + 1 >= totalSteps;
  const sectionLabel = V4_SECTION_TITLES[step.section] ?? step.section;

  const posStyle: CSSProperties =
    placement.mode === "dock"
      ? {}
      : compact
        ? { top: placement.top }
        : { top: placement.top, left: placement.left };

  return (
    <div
      ref={bubbleRef}
      role="dialog"
      aria-modal="false"
      aria-label={`${step.title} (${stepIndex + 1} из ${totalSteps})`}
      data-testid="v4-tour-bubble"
      data-placement={placement.mode}
      className={cx(
        "za-tour-bubble",
        placement.mode === "top" && "za-tour-bubble--top",
        placement.mode === "bottom" && "za-tour-bubble--bottom",
        placement.mode === "dock" && "za-tour-bubble--dock",
        compact && "za-tour-bubble--compact",
      )}
      style={posStyle}
    >
      <div className="za5-sdg" aria-hidden="true">
        <WatchdogV51Svg mood="m-talk" decorative />
      </div>
      <div className="za5-sdp" aria-hidden="true">
        <WatchdogPaws mood="m-on" />
      </div>

      <div className="za-tour-bubble__head">
        <span className="za-tour-bubble__section">{sectionLabel}</span>
        <span className="za-tour-bubble__count" data-testid="v4-tour-counter">
          {stepIndex + 1} / {totalSteps}
        </span>
        <button
          type="button"
          className="za-iconbtn za-tour-bubble__close"
          aria-label="Закрыть тур"
          onClick={onSkip}
        >
          <Icon name="x" size={14} />
        </button>
      </div>

      <h3 className="za-tour-bubble__title">{step.title}</h3>
      <p className="za-tour-bubble__text">{step.text}</p>

      <div className="za-tour-bubble__foot">
        <Button size="sm" variant="quiet" onClick={onSkip}>
          Пропустить
        </Button>
        <div className="za-tour-bubble__nav">
          {!isFirst && (
            <Button size="sm" variant="secondary" onClick={onPrev}>
              Назад
            </Button>
          )}
          <Button size="sm" variant="primary" onClick={onNext}>
            {isLast ? "Готово" : "Далее"}
          </Button>
        </div>
      </div>
    </div>
  );
}
