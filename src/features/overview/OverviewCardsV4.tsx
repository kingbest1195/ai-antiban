import type { RefObject } from "react";
import { Button, Icon } from "../../ui";
import type { HeroTone } from "../../ui";
import { StarNudgeBanner } from "../supporter";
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

/** Карточка «Советы» на экране Обзора DS v4. */
export function OverviewAdviceCard({ items, riskTone = "ok", cardRef }: OverviewAdviceCardProps) {
  const hasAttention = items.length > 0 || riskTone !== "ok";
  return (
    <section ref={cardRef} className="zs-card za-fill" aria-label="Советы" data-tour="overview-advice">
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
  onOpenWeek: () => void;
}

/** Тизер-карточка «Твоя неделя в ИИ» (открывает локальную генерацию PNG и VpnBetrayalsCard). */
export function OverviewWeekTeaser({
  archetypeLabel = "Сводка недели и перехваты VPN",
  quoteText = "Локальная карточка для соцсетей: собирается на устройстве без сети.",
  onOpenWeek,
}: OverviewWeekTeaserProps) {
  return (
    <section className="zs-card za-teaser" aria-label="Твоя неделя в ИИ">
      <div className="za-teaser__row">
        <span className="zs-row__icon">
          <Icon name="zap" />
        </span>
        <div className="zs-row__body">
          <p className="zs-row__title">Твоя неделя в ИИ</p>
          <p className="zs-row__sub">{archetypeLabel}</p>
        </div>
      </div>
      <p className="za-quote">{quoteText}</p>
      <Button variant="secondary" icon="download" onClick={onOpenWeek}>
        Открыть карточку
      </Button>
    </section>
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
