import { useId, type CSSProperties } from "react";
import { AiMark } from "../../ui/AiMark";
import { Button, cx } from "../../ui";
import type { ExplainTargetProps } from "../mascot";

const PARTICLES: ReadonlyArray<CSSProperties> = Array.from({ length: 22 }, (_, i) => ({
  ["--x" as string]: `${(i * 41 + 9) % 94}%`,
  ["--sz" as string]: `${4 + (i % 5) * 2}px`,
  ["--d" as string]: `${5.5 + (i % 4) * 1.4}s`,
  ["--dl" as string]: `${-((i * 0.7) % 6).toFixed(2)}s`,
}));

/** Точный силуэт логотипа из src/assets/ai-icons/antigravity.svg (viewBox 0 0 24 24). */
const AG_ARCH_D =
  "M12 2.9C13.95 2.9 15.3 4.1 16.45 6.4L20.85 16.7C21.6 18.45 20.65 20.25 18.9 20.25C17.65 20.25 16.75 19.45 16.1 18L13.35 11.45C12.85 10.25 12.48 9.65 12 9.65C11.52 9.65 11.15 10.25 10.65 11.45L7.9 18C7.25 19.45 6.35 20.25 5.1 20.25C3.35 20.25 2.4 18.45 3.15 16.7L7.55 6.4C8.7 4.1 10.05 2.9 12 2.9Z";
const AG_ARC_D =
  "M8.85 16.9C10.8 15.4 13.2 15.4 15.15 16.9C15.65 17.28 15.65 18.05 15.1 18.4C14.7 18.65 14.2 18.58 13.8 18.32C12.65 17.55 11.35 17.55 10.2 18.32C9.8 18.58 9.3 18.65 8.9 18.4C8.35 18.05 8.35 17.28 8.85 16.9Z";

const EXTRUSION_STEPS: ReadonlyArray<{ dx: number; dy: number; mix: number }> = [
  { dx: 11.2, dy: 9.8, mix: 24 },
  { dx: 9.4, dy: 8.2, mix: 30 },
  { dx: 7.6, dy: 6.6, mix: 37 },
  { dx: 5.8, dy: 5.0, mix: 45 },
  { dx: 4.0, dy: 3.4, mix: 53 },
  { dx: 2.2, dy: 1.9, mix: 62 },
  { dx: 0.9, dy: 0.8, mix: 72 },
];

const LOGO_BASE_TF = "rotate(-7) skewX(6) scale(5.6) translate(-12 -11.6)";

export interface AntigravityV51HeroProps {
  okCount: number;
  totalCount: number;
  overallOk: boolean;
  primaryLabel: string;
  primaryBusy: boolean;
  restartBusy: boolean;
  primaryDisabled: boolean;
  restartDisabled: boolean;
  restartExplain: ExplainTargetProps | { "data-explain": "restart" };
  onPrimary: () => void;
  onRestart: () => void;
}

/** Тёмный верх раздела Antigravity DS v5.1 с частицами `.za5-ptc` и 3D-логотипом Antigravity. */
export function AntigravityV51Hero({
  okCount, totalCount, overallOk, primaryLabel, primaryBusy, restartBusy,
  primaryDisabled, restartDisabled, restartExplain, onPrimary, onRestart,
}: AntigravityV51HeroProps) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const frontGradId = `${uid}-ag-front`;
  const arcGradId = `${uid}-ag-arc`;
  const specGradId = `${uid}-ag-spec`;
  const glowGradId = `${uid}-ag-glow`;
  const shadowGradId = `${uid}-ag-shd`;
  const clipId = `${uid}-ag-clip`;

  const accent = overallOk ? "var(--brand)" : "var(--ai-antigravity)";
  const deepStop = overallOk
    ? "color-mix(in oklab, var(--brand) 66%, var(--bg-0))"
    : "color-mix(in oklab, var(--warn) 58%, var(--on-ai-antigravity))";
  const topStop = overallOk
    ? "color-mix(in oklab, var(--brand-text) 90%, var(--ink))"
    : "color-mix(in oklab, var(--ai-antigravity) 84%, var(--ink))";
  const arcTop = overallOk ? "var(--brand-text)" : "color-mix(in oklab, var(--ai-antigravity) 90%, var(--ink))";
  const arcBottom = overallOk
    ? "color-mix(in oklab, var(--brand) 78%, var(--bg-0))"
    : "color-mix(in oklab, var(--warn) 72%, var(--ai-antigravity))";
  const sideBase = overallOk ? "var(--brand)" : "var(--warn)";

  const title = overallOk
    ? `Всё готово\n${okCount} из ${totalCount}`
    : totalCount > 0 ? `Готово\nна ${okCount} из ${totalCount}` : "Защита\nAntigravity";
  const sub = overallOk
    ? "Google, DNS, пояс и кэш входа проверены"
    : "Проверим 5 вещей: Google, DNS, пояс, WebRTC и оплату";

  return (
    <section className="za5-hero za5-ton is-nite za5-sec-hero za5-sec-hero--tall">
      <div className={cx("za5-bgm za5-ptc", overallOk && "is-ok")} aria-hidden="true">
        {PARTICLES.map((style, idx) => <i key={idx} style={style} />)}
      </div>

      <svg className={cx("za5-deco za5-ag3d", overallOk && "is-ok")} viewBox="0 0 180 180" aria-hidden="true">
        <defs>
          <linearGradient id={frontGradId} x1="0.1" y1="0" x2="0.92" y2="1">
            <stop offset="0%" style={{ stopColor: topStop }} />
            <stop offset="52%" style={{ stopColor: accent }} />
            <stop offset="100%" style={{ stopColor: deepStop }} />
          </linearGradient>
          <linearGradient id={arcGradId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" style={{ stopColor: arcTop }} />
            <stop offset="100%" style={{ stopColor: arcBottom }} />
          </linearGradient>
          <linearGradient id={specGradId} x1="0" y1="0" x2="0.85" y2="0.9">
            <stop offset="0%" style={{ stopColor: "var(--ink)", stopOpacity: 0.46 }} />
            <stop offset="38%" style={{ stopColor: "var(--ink)", stopOpacity: 0.14 }} />
            <stop offset="68%" style={{ stopColor: "var(--ink)", stopOpacity: 0 }} />
          </linearGradient>
          <radialGradient id={glowGradId} cx="50%" cy="50%" r="50%">
            <stop offset="0%" style={{ stopColor: accent, stopOpacity: 0.28 }} />
            <stop offset="58%" style={{ stopColor: accent, stopOpacity: 0.08 }} />
            <stop offset="100%" style={{ stopColor: accent, stopOpacity: 0 }} />
          </radialGradient>
          <radialGradient id={shadowGradId} cx="50%" cy="50%" r="50%">
            <stop offset="0%" style={{ stopColor: "var(--bg-0)", stopOpacity: 0.72 }} />
            <stop offset="65%" style={{ stopColor: "var(--bg-0)", stopOpacity: 0.28 }} />
            <stop offset="100%" style={{ stopColor: "var(--bg-0)", stopOpacity: 0 }} />
          </radialGradient>
          <clipPath id={clipId}>
            <path d={AG_ARCH_D} />
            <path d={AG_ARC_D} />
          </clipPath>
        </defs>

        <circle cx="92" cy="80" r="76" fill={`url(#${glowGradId})`} />

        <ellipse className="za5-ag3d-shadow" cx="92" cy="154" rx="50" ry="11" fill={`url(#${shadowGradId})`} />

        <g className="za5-ag3d-body">
          {EXTRUSION_STEPS.map(({ dx, dy, mix }) => {
            const layerFill = `color-mix(in oklab, ${sideBase} ${mix}%, var(--bg-0))`;
            return (
              <g key={`${dx}-${dy}`} transform={`translate(${86 + dx} ${80 + dy}) ${LOGO_BASE_TF}`}>
                <path d={AG_ARCH_D} style={{ fill: layerFill }} />
                <path d={AG_ARC_D} style={{ fill: layerFill }} />
              </g>
            );
          })}

          <g transform={`translate(86 80) ${LOGO_BASE_TF}`}>
            <path
              d={AG_ARCH_D}
              fill={`url(#${frontGradId})`}
              style={{ stroke: "var(--ink)", strokeOpacity: 0.42 }}
              strokeWidth="0.22"
              strokeLinejoin="round"
            />
            <path
              d={AG_ARC_D}
              fill={`url(#${arcGradId})`}
              style={{ stroke: "var(--ink)", strokeOpacity: 0.42 }}
              strokeWidth="0.22"
              strokeLinejoin="round"
            />
            <g clipPath={`url(#${clipId})`}>
              <path d="M1 2.2L15.8 2.2L8.4 17.5L1 17.5Z" fill={`url(#${specGradId})`} />
              <ellipse cx="9.6" cy="5.2" rx="4.4" ry="1.9" transform="rotate(-18 9.6 5.2)" style={{ fill: "var(--ink)", opacity: 0.22 }} />
            </g>
          </g>
        </g>
      </svg>

      <div className="za5-sec-hero-in">
        <div className="za5-sec-head">
          <AiMark provider="antigravity" size="lg" />
          <div className="za5-sec-head-body">
            <h1 className="za5-sec-title">{title}</h1>
            <p className="za5-sec-sub">{sub}</p>
          </div>
        </div>
        <div className="za5-sec-acts">
          <Button variant={overallOk ? "secondary" : "primary"} disabled={primaryDisabled} onClick={onPrimary}>
            {primaryBusy ? "Настраиваем…" : primaryLabel}
          </Button>
          <Button variant="secondary" disabled={restartDisabled} onClick={onRestart} {...restartExplain}>
            {restartBusy ? "Перезапуск…" : "Перезапустить"}
          </Button>
        </div>
      </div>
    </section>
  );
}
