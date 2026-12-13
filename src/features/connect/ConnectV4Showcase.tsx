import { useState } from "react";
import type { RouteView, RoutesSnapshot } from "../../types";
import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { common, connect as copy } from "../../shared/copy/ru";
import { openExternal } from "../../utils/opener";
import { HOSTINGS } from "./hostings";
import { Badge, Button, Collapse, Icon, Row, Rows } from "../../ui";

export interface ConnectV4ShowcaseProps {
  routes?: RouteView[];
  snapshot?: RoutesSnapshot | null;
  hasRoutes?: boolean;
  isLegacyConfigured?: boolean;
  onOpenGuide: (guideId: string) => void;
}

/** Витрина DS v4 «Ваш VPN / ключ / прокси» с тарифами §11.6 и диплинками zastava-bot. */
export function ConnectV4Showcase({ onOpenGuide }: ConnectV4ShowcaseProps) {
  const [selectedPlanId, setSelectedPlanId] = useState<string>(
    V4_TARIFFS_COPY.proxyForAi.plans[0].id,
  );
  const [vpsOpen, setVpsOpen] = useState<boolean>(false);

  const currentPlan =
    V4_TARIFFS_COPY.proxyForAi.plans.find((p) => p.id === selectedPlanId) ??
    V4_TARIFFS_COPY.proxyForAi.plans[0];

  const planBotUrl =
    currentPlan.id === "team"
      ? V4_TARIFFS_COPY.deepLinks.conciergeSetup
      : V4_TARIFFS_COPY.deepLinks.proxyIproyal;

  return (
    <div className="za-stack">
      <section className="za-section">
        <h2 className="zs-overline">Если нужен свой чистый адрес</h2>
        <div className="zs-card">
          <div className="zs-row" style={{ padding: 0, border: 0 }}>
            <span className="zs-row__icon zs-row__icon--ok">
              <Icon name="zap" />
            </span>
            <div className="zs-row__body">
              <p className="zs-row__title">Попробовать Прокси для ИИ бесплатно (5 дней)</p>
              <p className="zs-row__sub">
                5 дней и 2 ГБ на чистом адресе (10–12 стран на выбор) в {V4_TARIFFS_COPY.botHandle} — при продлении IP и ключ сохраняются.
              </p>
            </div>
            <Button
              size="sm"
              variant="primary"
              onClick={() => void openExternal(V4_TARIFFS_COPY.deepLinks.trial72h)}
            >
              Получить 5 дней
            </Button>
          </div>
        </div>
        <div className="za-offers">
          <article className="za-offer">
            <div className="za-offer__head">
              <span className="za-offer__icon">
                <Icon name="globe" className="zi--lg" />
              </span>
              <div style={{ flex: 1 }}>
                <p className="zs-card__title">{V4_TARIFFS_COPY.proxyForAi.title}</p>
                <p className="zs-row__sub">{V4_TARIFFS_COPY.proxyForAi.subtitle}</p>
              </div>
            </div>
            <ul>
              {V4_TARIFFS_COPY.proxyForAi.bullets.map((line) => (
                <li key={line}>
                  <Icon name="check" />
                  <span>{line}</span>
                </li>
              ))}
            </ul>
            <div className="za-plans" role="radiogroup" aria-label="Пакет прокси">
              {V4_TARIFFS_COPY.proxyForAi.plans.map((pl) => {
                const checked = pl.id === currentPlan.id;
                return (
                  <button
                    key={pl.id}
                    className="za-plan"
                    type="button"
                    role="radio"
                    aria-checked={checked}
                    onClick={() => setSelectedPlanId(pl.id)}
                  >
                    <b>{pl.name}</b>
                    <i>{pl.price}</i>
                    <span>{pl.note}</span>
                  </button>
                );
              })}
            </div>
            <p className="zs-row__sub">
              {currentPlan.hint}
            </p>
            <Button
              variant="primary"
              block
              onClick={() => void openExternal(planBotUrl)}
            >
              Выбрать в боте · {currentPlan.name}
            </Button>
          </article>

          <article className="za-offer">
            <div className="za-offer__head">
              <span className="za-offer__icon">
                <Icon name="shield" className="zi--lg" />
              </span>
              <div style={{ flex: 1 }}>
                <p className="zs-card__title">{V4_TARIFFS_COPY.zastavaVpn.title}</p>
                <p className="zs-row__sub">{V4_TARIFFS_COPY.zastavaVpn.subtitle}</p>
              </div>
            </div>
            <p className="za-offer__price">
              {V4_TARIFFS_COPY.zastavaVpn.priceMonth} в месяц{" "}
              <span>· {V4_TARIFFS_COPY.zastavaVpn.priceQuarter} за 3 месяца</span>
            </p>
            <ul>
              <li>
                <Icon name="check" />
                <span>Безлимитный трафик, до 5 слотов на узел без «плохих соседей»</span>
              </li>
              <li>
                <Icon name="check" />
                <span>
                  9 стран: 🇳🇱 Нидерланды, 🇩🇪 Германия, 🇸🇪 Швеция, 🇵🇱 Польша, 🇬🇧 Великобритания, 🇫🇷 Франция, 🇺🇸 США, 🇨🇦 Канада, 🇯🇵 Япония
                </span>
              </li>
              <li>
                <Icon name="check" />
                <span>Тот же ключ работает в Happ, v2rayNG и любом клиенте Xray</span>
              </li>
              <li>
                <Icon name="check" />
                <span>Ключ приходит за 1 минуту в {V4_TARIFFS_COPY.botHandle}</span>
              </li>
            </ul>
            <Button
              variant="secondary"
              block
              onClick={() => void openExternal(V4_TARIFFS_COPY.botUrl)}
            >
              Получить VPN · {V4_TARIFFS_COPY.zastavaVpn.priceMonth}
            </Button>
          </article>
        </div>
        <p className="za-offers__footnote">{V4_TARIFFS_COPY.proxyForAi.afterChoiceFootnote}</p>
      </section>

      <section className="zs-card">
        <div className="zs-row" style={{ padding: 0, border: 0 }}>
          <span className="zs-row__icon">
            <Icon name="key" />
          </span>
          <div className="zs-row__body">
            <p className="zs-row__title">{V4_TARIFFS_COPY.conciergeSetup.title}</p>
            <p className="zs-row__sub">
              {V4_TARIFFS_COPY.conciergeSetup.description}
            </p>
          </div>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => void openExternal(V4_TARIFFS_COPY.deepLinks.conciergeSetup)}
          >
            Заказать в боте
          </Button>
        </div>
      </section>

      <section className="zs-card" aria-label={V4_TARIFFS_COPY.zastavaPro.title}>
        <Rows>
          <Row
            icon="pulse"
            title={
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <span>
                  {V4_TARIFFS_COPY.zastavaPro.title} · {V4_TARIFFS_COPY.zastavaPro.price}
                </span>
                <Badge tone="ok">{V4_TARIFFS_COPY.zastavaPro.badge}</Badge>
              </span>
            }
            sub={V4_TARIFFS_COPY.zastavaPro.summary}
            trail={
              <Button
                size="sm"
                variant="secondary"
                onClick={() => void openExternal(V4_TARIFFS_COPY.deepLinks.zastavaPro)}
              >
                Подключить в боте
              </Button>
            }
          />
        </Rows>
      </section>

      <section className="za-grid2">
        <div className="zs-card za-grid2__card">
          <button
            className="za-press za-grid2__toggle"
            type="button"
            aria-expanded={vpsOpen}
            onClick={() => setVpsOpen((v) => !v)}
          >
            <span className="zs-row__icon">
              <Icon name="folder" />
            </span>
            <span className="zs-row__body">
              <span className="zs-row__title" style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <span>Свой VPN</span>
                <Badge tone="ok">Бесплатно</Badge>
              </span>
            </span>
            <Icon name="chev" />
          </button>
          <p className="za-grid2__body">
            VPS от 180 ₽/мес у хостера · ваш личный сервер без посредников
          </p>
          <Collapse open={vpsOpen}>
            <div>
              <Rows>
                {HOSTINGS.map((h) => (
                  <Row
                    key={h.id}
                    icon="globe"
                    title={h.name}
                    sub={h.sub}
                    trail={
                      <Button size="sm" variant="secondary" onClick={() => void openExternal(h.url)}>
                        {common.goTo}
                      </Button>
                    }
                  />
                ))}
              </Rows>
            </div>
          </Collapse>
          <div className="za-grid2__foot">
            <Button
              variant="secondary"
              size="sm"
              block
              onClick={() => onOpenGuide("01-personal-vpn-15min")}
            >
              {copy.vpn.open}
            </Button>
          </div>
        </div>

        <div className="zs-card za-grid2__card">
          <div className="za-grid2__head">
            <span className="zs-row__icon zs-row__icon--ok">
              <Icon name="zap" />
            </span>
            <div className="zs-row__body">
              <p className="zs-row__title">{V4_TARIFFS_COPY.giftForFriend.title}</p>
            </div>
          </div>
          <p className="za-grid2__body">{V4_TARIFFS_COPY.giftForFriend.summary}</p>
          <div className="za-grid2__foot">
            <Button
              size="sm"
              variant="secondary"
              block
              onClick={() => void openExternal(V4_TARIFFS_COPY.deepLinks.giftCreate)}
            >
              {V4_TARIFFS_COPY.giftForFriend.ctaLabel}
            </Button>
          </div>
        </div>
      </section>
    </div>
  );
}
