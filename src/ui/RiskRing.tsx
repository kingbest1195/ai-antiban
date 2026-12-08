import { cx } from "./cx";

export type RiskTone = "ok" | "warn" | "danger";

/** Длина окружности кольца риска: r = 30 в viewBox 72×72 (~188.5). */
export const RISK_RING_CIRCUMFERENCE = 2 * Math.PI * 30;

/** Тон кольца риска по баллу 0–100 (пороги DS v4: >=55 danger, >=25 warn, <25 ok). */
export function riskToneForScore(score: number): RiskTone {
  if (score >= 55) return "danger";
  if (score >= 25) return "warn";
  return "ok";
}

/** Длина дуги `stroke-dasharray` для балла 0–100. */
export function computeRiskDash(score: number): string {
  const value = Math.max(0, Math.min(100, Math.round(score)));
  return ((value / 100) * RISK_RING_CIRCUMFERENCE).toFixed(1);
}

export interface RiskRingProps {
  /** Оценка риска 0–100. */
  score: number;
  /** Переопределение тона; по умолчанию определяется по score. */
  tone?: RiskTone;
  "aria-label"?: string;
  className?: string;
}

/** SVG-кольцо риска DS v4 (`.za-ring`, 72×72, анимация `stroke-dasharray` 0.6s). */
export function RiskRing({ score, tone, "aria-label": ariaLabel, className }: RiskRingProps) {
  const value = Math.max(0, Math.min(100, Math.round(score)));
  const resolvedTone = tone ?? riskToneForScore(value);
  const dash = computeRiskDash(value);

  return (
    <div
      className={cx("za-ring", resolvedTone !== "ok" && `za-ring--${resolvedTone}`, className)}
      role="img"
      aria-label={ariaLabel ?? `Риск: ${value} из 100`}
    >
      <svg viewBox="0 0 72 72" aria-hidden="true">
        <circle className="za-ring__track" cx="36" cy="36" r="30" />
        <circle
          className="za-ring__val"
          cx="36"
          cy="36"
          r="30"
          style={{ strokeDasharray: `${dash} ${RISK_RING_CIRCUMFERENCE.toFixed(1)}` }}
        />
      </svg>
      <span className="za-ring__num" aria-hidden="true">
        {value}
      </span>
    </div>
  );
}
