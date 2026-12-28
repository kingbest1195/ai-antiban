import { useEffect, useState, type RefObject } from "react";
import { Button, Icon } from "../../ui";
import type { HeroTone } from "../../ui";
import { WatchdogMascot } from "../mascot";
import {
  buildAiRhythmViewModel,
  formatAiHours,
  formatPeakHour,
  formatProductName,
  pluralRu,
} from "../ai-dna/aiDnaModel";
import { StarNudgeBanner } from "../supporter";
import { getAiRhythmStats, type AiRhythmSummary } from "../../utils/api/aiDna";
import type { V33State } from "../../utils/api/supporter";

export interface OverviewAdviceItem {
  id: string;
  icon: "alert" | "refresh" | "shield" | "info";
  title: string;
  sub: string;
  action: string;
  onAction: () => void;
}

export interface OverviewAdviceCardProps {
  items: OverviewAdviceItem[];
  riskTone?: HeroTone;
  cardRef?: RefObject<HTMLElement | null>;
}

/** Карточка «Советы» на экране Обзора DS v5.1 (без растяжения `za-fill`). */
export function OverviewAdviceCard({ items, riskTone = "ok", cardRef }: OverviewAdviceCardProps) {
  const hasAttention = items.length > 0 || riskTone !== "ok";
  return (
    <section ref={cardRef} className="zs-card" aria-label="Советы" data-tour="overview-advice">
      <div className="zs-card__head">
        <h3 className="zs-card__title">Советы</h3>
        <span className="zs-card__aside">
          {riskTone !== "ok" ? "Есть замечания" : items.length > 0 ? "Можно не спешить" : "Всё в порядке"}
        </span>
      </div>

      {items.length > 0 ? (
        <ul className="zs-rows">
          {items.map((item) => (
            <li key={item.id} className="zs-row" style={{ alignItems: "flex-start" }}>
              <span className="zs-row__icon zs-row__icon--warn">
                <Icon name={item.icon} />
              </span>
              <div className="zs-row__body">
                <p className="zs-row__title">{item.title}</p>
                <p className="zs-row__sub">{item.sub}</p>
                <Button size="sm" style={{ marginTop: 8 }} onClick={item.onAction}>
                  {item.action}
                </Button>
              </div>
            </li>
          ))}
        </ul>
      ) : hasAttention ? (
        <div style={{ display: "flex", gap: 12, alignItems: "center", padding: "4px 0" }}>
          <span className="zs-row__icon zs-row__icon--warn">
            <Icon name="alert" />
          </span>
          <div>
            <p className="zs-row__title">Есть замечания в проверках</p>
            <p className="zs-row__sub">Откройте раздел «Проверки», чтобы увидеть подробности.</p>
          </div>
        </div>
      ) : (
        <div style={{ display: "flex", gap: 12, alignItems: "center", padding: "4px 0" }}>
          <span className="zs-row__icon zs-row__icon--ok">
            <Icon name="check" />
          </span>
          <div>
            <p className="zs-row__title">Всё настроено</p>
            <p className="zs-row__sub">Если что-то изменится, совет появится здесь.</p>
          </div>
        </div>
      )}
    </section>
  );
}

export interface OverviewWeekTeaserProps {
  archetypeLabel?: string;
  quoteText?: string;
  initialSummary?: AiRhythmSummary;
  onOpenWeek: () => void;
}

export function formatOverviewRhythmTeaser(
  summary: AiRhythmSummary,
): { label: string; quote: string } | null {
  const activeDays = Math.max(0, summary.active_days ?? 0);
  if (summary.total_ai_hits <= 0 && activeDays <= 0) return null;
  const peakStr = summary.peak_local_hour !== null && Number.isFinite(summary.peak_local_hour)
    ? `Пик ${formatPeakHour(summary.peak_local_hour)}`
    : null;
  const stackItems = summary.top_stack.length > 0
    ? summary.top_stack.slice(0, 2).map(formatProductName)
    : summary.top_product
      ? [formatProductName(summary.top_product)]
      : [];
  const stackStr = stackItems.length > 0 ? stackItems.join(" + ") : null;
  const label = [peakStr, stackStr].filter(Boolean).join(" · ") || "Ритм недели готов";
  const archetype = buildAiRhythmViewModel(summary, true).archetype;
  return { label, quote: `${archetype.title} — ${archetype.tagline}` };
}

/** Тизер-карточка «Ваша неделя в ИИ» (подгружает короткую строку ритма и открывает локальный экспорт PNG). */
export function OverviewWeekTeaser({
  archetypeLabel,
  quoteText,
  initialSummary,
  onOpenWeek,
}: OverviewWeekTeaserProps) {
  const [liveSummary, setLiveSummary] = useState<AiRhythmSummary | null>(initialSummary ?? null);

  useEffect(() => {
    if (archetypeLabel !== undefined || initialSummary) return;
    let active = true;
    void getAiRhythmStats(7)
      .then((next) => {
        if (active) setLiveSummary(next);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [archetypeLabel, initialSummary]);

  const teaser = liveSummary ? formatOverviewRhythmTeaser(liveSummary) : null;
  const resolvedLabel = archetypeLabel ?? teaser?.label ?? "Сводка недели и ритм в ИИ";
  const resolvedQuote =
    quoteText ?? teaser?.quote ?? "Локальная карточка для соцсетей: собирается на устройстве без сети.";
  const hasStats = Boolean(liveSummary && (liveSummary.total_ai_hits > 0 || liveSummary.active_days > 0));
  const hoursBadge = hasStats ? formatAiHours(liveSummary?.estimated_ai_hours) : null;
  const leaksCount = liveSummary?.window_intercepted_leaks ?? 0;
  const leaksBadge = hasStats
    ? leaksCount > 0
      ? `${leaksCount} ${pluralRu(leaksCount, "сбой отражён", "сбоя отражено", "сбоев отражено")}`
      : "0 сбоев за неделю"
    : null;
  const topProductName = liveSummary?.top_product ? formatProductName(liveSummary.top_product) : null;

  return (
    <button
      type="button"
      className="za5-pn is-fl za5-ton is-ok za5-week"
      aria-label="Ваша неделя в ИИ"
      onClick={onOpenWeek}
    >
      <b className="za5-t1 za5-week__title">Ваша неделя в ИИ</b>
      <span className="za5-week__sub">{resolvedLabel}</span>
      {hasStats && (
        <span className="za5-week__metrics" data-testid="week-teaser-metrics">
          {hoursBadge && hoursBadge !== "—" && (
            <span className="za5-week__chip">~{hoursBadge} в ИИ</span>
          )}
          {leaksBadge && <span className="za5-week__chip">{leaksBadge}</span>}
          {topProductName && <span className="za5-week__chip">Лидер: {topProductName}</span>}
        </span>
      )}
      <span className="za5-week__quote">{resolvedQuote}</span>
      <span className="za5-t2 za5-week__cta">Открыть карточку</span>
      <span className="za5-week__dog" aria-hidden="true">
        <WatchdogMascot variant="v51" state="protected" mood="m-on" decorative />
      </span>
    </button>
  );
}

export interface OverviewStarCardProps {
  visible: boolean;
  isCrisis: boolean;
  onDismiss?: (next: V33State) => void;
}

/** Карточка «Поставить звезду» с антикризисным предохранителем. */
export function OverviewStarCard({ visible, isCrisis, onDismiss }: OverviewStarCardProps) {
  if (!visible || isCrisis) return null;
  return <StarNudgeBanner visible={visible} isCrisis={isCrisis} onDismiss={onDismiss} />;
}
