import { useState } from "react";
import type { RouteView, RoutesSnapshot } from "../../types";
import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { common, connect as copy } from "../../shared/copy/ru";
import { openExternal } from "../../utils/opener";
import { HOSTINGS } from "./hostings";
import { Button, Collapse, Icon, Row, Rows } from "../../ui";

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
    <>
      <section className="za-section">
        <h2 className="zs-overline">Если нужен свой чистый адрес</h2>
        <div className="zs-card" style={{ display: "flex", gap: 12, alignItems: "center", marginBottom: 12 }}>
          <span className="zs-row__icon zs-row__icon--ok">
            <Icon name="zap" />
          </span>
          <div className="zs-row__body">
            <p className="zs-row__title">Попробовать Прокси для ИИ бесплатно (5 дней)</p>
            <p className="zs-row__sub">
              5 дней и 2 ГБ на чистом адресе США в {V4_TARIFFS_COPY.botHandle} — при продлении IP и ключ сохраняются.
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
        <div className="za-offers">
          <article className="za-offer">
            <div className="za-offer__head">
              <span className="za-offer__icon">
                <Icon name="globe" className="zi--lg" />
              </span>
              <div style={{ flex: 1 }}>
                <p className="zs-card__title">{V4_TARIFFS_COPY.proxyForAi.title}</p>
                <p className="zs-row__sub">Отдельный чистый IP США, 30 дней</p>
              </div>
            </div>
            <ul>
              <li>
                <Icon name="check" />
                <span>ChatGPT, Claude, Cursor, Gemini, Antigravity — с одного чистого адреса</span>
              </li>
              <li>
                <Icon name="check" />
                <span>Сайты .ru и .рф идут напрямую — экономит гигабайты</span>
              </li>
              <li>
                <Icon name="check" />
                <span>Включается в Заставе в 1 клик на Mac и Windows</span>
              </li>
              <li className="za-li--muted">
                <Icon name="x" />
                <span>Торренты и отправка почты по SMTP закрыты; видео расходует ГБ быстрее</span>
              </li>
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
                <p className="zs-row__sub">Личный сервер · 9 стран · до 3 устройств</p>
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
      </section>

      <section className="zs-card">
        <div className="zs-row" style={{ padding: 0, border: 0 }}>
          <span className="zs-row__icon">
            <Icon name="key" />
          </span>
          <div className="zs-row__body">
            <p className="zs-row__title">Настройка под ключ · 1 490 ₽</p>
            <p className="zs-row__sub">
              Поможем с сервером, изоляцией и оплатой. Для команды: 3 места — 4 990 ₽, 5 мест — 6 990 ₽.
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

      <section className="za-grid2">
        <div className="zs-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <button
            className="za-press"
            type="button"
            style={{
              display: "flex",
              gap: 12,
              alignItems: "center",
              border: 0,
              background: "none",
              padding: 0,
              color: "inherit",
              font: "inherit",
              textAlign: "left",
              cursor: "pointer",
            }}
            aria-expanded={vpsOpen}
            onClick={() => setVpsOpen((v) => !v)}
          >
            <span className="zs-row__icon">
              <Icon name="folder" />
            </span>
            <span className="zs-row__body">
              <span className="zs-row__title" style={{ display: "block" }}>
                Свой VPN
              </span>
              <span className="zs-row__sub" style={{ display: "block" }}>
                VPS от 180 ₽ в месяц, пошаговый гайд
              </span>
            </span>
            <Icon name="chev" />
          </button>
          <Collapse open={vpsOpen}>
            <div style={{ paddingTop: 6 }}>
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
              <Button
                variant="secondary"
                size="sm"
                block
                className="mt-2"
                onClick={() => onOpenGuide("01-personal-vpn-15min")}
              >
                {copy.vpn.open}
              </Button>
            </div>
          </Collapse>
        </div>

        <button
          className="zs-card za-press"
          type="button"
          style={{
            display: "flex",
            gap: 12,
            alignItems: "center",
            border: 0,
            color: "inherit",
            font: "inherit",
            textAlign: "left",
            cursor: "pointer",
          }}
          onClick={() => void openExternal(V4_TARIFFS_COPY.deepLinks.giftCreate)}
        >
          <span className="zs-row__icon zs-row__icon--ok">
            <Icon name="zap" />
          </span>
          <span className="zs-row__body">
            <span className="zs-row__title" style={{ display: "block" }}>
              Подарить другу 5 дней
            </span>
            <span className="zs-row__sub" style={{ display: "block" }}>
              Пропуск Прокси для ИИ в Telegram
            </span>
          </span>
          <Icon name="chev" />
        </button>
      </section>
    </>
  );
}
