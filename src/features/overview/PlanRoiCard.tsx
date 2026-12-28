import { AiMark, Badge, type AiMarkId } from "../../ui";
import type { PlanRoiSummary, PlanRoiVerdict } from "../../utils/api/quotaCockpitTypes";
import "./resetRadarUi.css";

const KNOWN_AI_MARKS = new Set<AiMarkId>([
  "claude",
  "chatgpt",
  "gemini",
  "antigravity",
  "codex",
  "cursor",
]);

const PROVIDER_LABELS: Record<string, string> = {
  claude: "Claude",
  chatgpt: "ChatGPT",
  openai: "ChatGPT",
  codex: "Codex",
  gemini: "Gemini",
  antigravity: "Antigravity",
  cursor: "Cursor",
};

function toAiMarkId(provider: string): AiMarkId {
  const key = provider.toLowerCase();
  if (key === "openai") return "chatgpt";
  if (KNOWN_AI_MARKS.has(key as AiMarkId)) return key as AiMarkId;
  return "claude";
}

interface VerdictMeta {
  tone: "neutral" | "warn" | "info" | "ok";
  badge: string;
  describe: (s: PlanRoiSummary) => string;
}

const VERDICT_META: Record<PlanRoiVerdict, VerdictMeta> = {
  collecting_data: {
    tone: "neutral",
    badge: "Копим данные",
    describe: (s) => `Наблюдаем ${s.observedDays} из 5 дн. (${s.completedWindows} заверш. окон).`,
  },
  hitting_ceiling: {
    tone: "warn",
    badge: "Упор в потолок",
    describe: (s) => `5ч-потолок достигнут ${s.ceilingHits} раз, средний пик ${Math.round(s.avgPeakUsedPct)}%.`,
  },
  overpaying_reserve: {
    tone: "info",
    badge: "Есть запас",
    describe: (s) => `В среднем свободно ${Math.round(s.avgUnusedPct)}% окна (${Math.round(s.idleSharePct)}% спокойных окон).`,
  },
  optimal: {
    tone: "ok",
    badge: "Оптимально",
    describe: (s) => `Средний пик ${Math.round(s.avgPeakUsedPct)}% за ${s.completedWindows} заверш. окон.`,
  },
};

export interface PlanRoiCardProps {
  summaries?: PlanRoiSummary[] | null;
}

/**
 * Честная оценка окупаемости тарифов по локальной 30-дневной истории 5ч-окон.
 * Без рекламы, партнёрских ссылок и внешних офферов.
 */
export function PlanRoiCard({ summaries }: PlanRoiCardProps) {
  if (!summaries || summaries.length === 0) return null;

  return (
    <section className="zs-card za-roi" aria-label="Честный разбор тарифов" data-testid="plan-roi-card">
      <div className="zs-card__head">
        <h3 className="zs-card__title">Честный разбор тарифов</h3>
        <span className="zs-card__aside">Локально · без рекламы</span>
      </div>

      <ul className="za-roi__list">
        {summaries.map((item) => {
          const meta = VERDICT_META[item.verdict] ?? VERDICT_META.collecting_data;
          const providerName = PROVIDER_LABELS[item.provider.toLowerCase()] ?? item.provider;
          const detail = meta.describe(item);
          const labelText = item.label?.trim();
          return (
            <li
              key={item.provider}
              className="za-roi__row"
              data-roi-provider={item.provider}
              data-roi-verdict={item.verdict}
            >
              <AiMark provider={toAiMarkId(item.provider)} size="sm" />
              <div className="za-roi__body">
                <div className="za-roi__top">
                  <span className="za-roi__name">{providerName}</span>
                  <Badge tone={meta.tone}>{meta.badge}</Badge>
                </div>
                {labelText && labelText !== detail && (
                  <p className="za-roi__detail">{labelText}</p>
                )}
                <p className="za-roi__detail">{detail}</p>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
