import { useState } from "react";
import type { RouteView, RoutesSnapshot } from "../../types";
import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { common, connect as copy } from "../../shared/copy/ru";
import { openExternal } from "../../utils/opener";
import { HOSTINGS } from "./hostings";
import { Badge, Button, Collapse, Flag, Icon, Row, Rows } from "../../ui";
import "./connectV4.css";

export interface ConnectV4ShowcaseProps {
  routes?: RouteView[];
  snapshot?: RoutesSnapshot | null;
  hasRoutes?: boolean;
  isLegacyConfigured?: boolean;
  onOpenGuide: (guideId: string) => void;
}

const COMPACT_PLAN_NOTES: Record<string, string> = {
  start: "До 5 чел. · 12 стран",
  pro: "До 3 чел. · 12 стран",
  own: "Только ваш IP · Pro бесплатно",
  team: "3–5 мест × 50 ГБ · пульт в Telegram",
};

const COMPACT_PROXY_BULLETS = [
  "Домашние IP, соседей мало или нет",
  "12 стран: США, Европа и Азия",
  "Сайты .ru и банки напрямую, экономит трафик",
] as const;

const COMPACT_VPN_BULLETS = [
  "Безлимитный трафик · до 5 слотов на узел",
  "9 стран: Нидерланды, Германия, США, UK, Япония и др.",
  "Тот же ключ работает в Заставе, Happ и V2Box",
] as const;

const PROXY_COUNTRY_CHIPS: ReadonlyArray<{ code: string; name: string }> = [
  { code: "US", name: "США" },
  { code: "NL", name: "Нидерланды" },
  { code: "DE", name: "Германия" },
  { code: "GB", name: "UK" },
  { code: "FI", name: "Финляндия" },
  { code: "SE", name: "Швеция" },
  { code: "PL", name: "Польша" },
  { code: "CA", name: "Канада" },
  { code: "SG", name: "Сингапур" },
];

const VPN_COUNTRY_CHIPS: ReadonlyArray<{ code: string; name: string }> = [
  { code: "NL", name: "Нидерланды" },
  { code: "DE", name: "Германия" },
  { code: "US", name: "США" },
  { code: "GB", name: "UK" },
  { code: "JP", name: "Япония" },
];

function CountryFlagsRow({
  countries,
  extra,
}: {
  countries: ReadonlyArray<{ code: string; name: string }>;
  extra: string;
}) {
  return (
    <div className="zc-flags" aria-label="Доступные страны">
      {countries.map((item) => (
        <span key={item.code} className="zc-flag">
          <Flag code={item.code} size="sm" />
          <span>{item.name}</span>
        </span>
      ))}
      <span className="zc-flag zc-flag--more">{extra}</span>
    </div>
  );
}

/** Витрина DS v5.1 «Готовые серверы»: SVG-флаги, честные формулировки COPY.md и карточки 20px. */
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
    <div className="za-stack zc-showcase">
      <section className="za-section">
        <h2 className="zs-overline">Если нужен готовый чистый сервер</h2>

        <div className="zs-card zc-panel">
          <div className="zs-row" style={{ padding: 0, border: 0 }}>
            <span className="zs-row__icon zs-row__icon--ok">
              <Icon name="zap" />
            </span>
            <div className="zs-row__body">
              <p className="zs-row__title">Прокси для ИИ, 5 дней бесплатно</p>
              <p className="zs-row__sub">
                2 ГБ на чистом IP, 12 стран на выбор. При продлении IP останется.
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
          <article className="za-offer zc-panel">
            <div className="za-offer__head">
              <span className="za-offer__icon">
                <Icon name="globe" className="zi--lg" />
              </span>
              <div style={{ flex: 1 }}>
                <p className="zs-card__title">{V4_TARIFFS_COPY.proxyForAi.title}</p>
                <p className="zs-row__sub">Домашние IP, нет в спам-базах · 12 стран</p>
              </div>
            </div>
            <ul>
              {COMPACT_PROXY_BULLETS.map((line) => (
                <li key={line}>
                  <Icon name="check" />
                  <span>{line}</span>
                </li>
              ))}
            </ul>
            <CountryFlagsRow countries={PROXY_COUNTRY_CHIPS} extra="+3" />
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
                    <span>{COMPACT_PLAN_NOTES[pl.id] ?? pl.note}</span>
                  </button>
                );
              })}
            </div>
            <p className="zs-row__sub">{currentPlan.hint}</p>
            <Button
              variant="primary"
              block
              onClick={() => void openExternal(planBotUrl)}
            >
              Выбрать в боте · {currentPlan.name}
            </Button>
          </article>

          <article className="za-offer zc-panel">
            <div className="za-offer__head">
              <span className="za-offer__icon">
                <Icon name="shield" className="zi--lg" />
              </span>
              <div style={{ flex: 1 }}>
                <p className="zs-card__title">{V4_TARIFFS_COPY.zastavaVpn.title}</p>
                <p className="zs-row__sub">Для всех зарубежных сайтов · 9 стран · до 3 устройств</p>
              </div>
            </div>
            <p className="za-offer__price">
              {V4_TARIFFS_COPY.zastavaVpn.priceMonth} в месяц{" "}
              <span>· {V4_TARIFFS_COPY.zastavaVpn.priceQuarter} за 3 месяца</span>
            </p>
            <ul>
              {COMPACT_VPN_BULLETS.map((line) => (
                <li key={line}>
                  <Icon name="check" />
                  <span>{line}</span>
                </li>
              ))}
            </ul>
            <CountryFlagsRow countries={VPN_COUNTRY_CHIPS} extra="+4" />
            <Button
              variant="secondary"
              block
              onClick={() => void openExternal(V4_TARIFFS_COPY.botUrl)}
            >
              Получить VPN · {V4_TARIFFS_COPY.zastavaVpn.priceMonth}
            </Button>
          </article>
        </div>

        <p className="za-offers__footnote">
          После выбора в боте придёт ключ — вставьте в Заставу в 1 клик.
        </p>
      </section>

      <section className="zs-card zc-panel">
        <div className="zs-row" style={{ padding: 0, border: 0 }}>
          <span className="zs-row__icon">
            <Icon name="key" />
          </span>
          <div className="zs-row__body">
            <p className="zs-row__title">{V4_TARIFFS_COPY.conciergeSetup.title}</p>
            <p className="zs-row__sub">
              Созвон 45 мин с мастером, Личный IP на 1 мес и единый код настройки без паролей. Команда: 4 990–6 990 ₽.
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

      <section className="zs-card zc-panel" aria-label={V4_TARIFFS_COPY.zastavaPro.title}>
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
            sub="Полный пульт в Telegram, контроль прогрева 72–96 ч и тревога при обрыве VPN. В «Личном IP 50 ГБ» — бесплатно."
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
        <div className="zs-card za-grid2__card zc-panel">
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
                <span>Свой сервер (VPS)</span>
                <Badge tone="ok">Бесплатно</Badge>
              </span>
            </span>
            <Icon name="chev" />
          </button>
          <p className="za-grid2__body">
            Личный VPS от 190 ₽/мес у хостера · полный контроль без посредников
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

        <div className="zs-card za-grid2__card zc-panel">
          <div className="za-grid2__head">
            <span className="zs-row__icon zs-row__icon--ok">
              <Icon name="zap" />
            </span>
            <div className="zs-row__body">
              <p className="zs-row__title">{V4_TARIFFS_COPY.giftForFriend.title}</p>
            </div>
          </div>
          <p className="za-grid2__body">
            5 дней и 2 ГБ чистого прокси без карты — друг попробует Заставу бесплатно
          </p>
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
