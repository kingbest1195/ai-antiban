import { useState } from "react";
import { Badge, Button, Card, Icon, Row, Rows, cx } from "../../ui";
import { guides as copy } from "../../shared/copy/ru";
import { openExternal } from "../../utils/opener";
import { GuidesV4SmsCard } from "./GuidesV4SmsCard";
import { BLACKLISTED_PROVIDERS, VIRTUAL_CARD_PROVIDERS } from "./providers";
import { Rich } from "./Rich";

export interface GuidesV4PayTabProps {
  focusSms?: boolean;
  focusSmsKey?: number;
  onOpenPaymentTools?: () => void;
  onNavigateToCleanRoom?: (step?: number) => void;
}

/** Вкладка «Чем оплатить» в DS v4: карты, блок выбора номера SMS, нюансы, правила 72ч/72ч и чёрный список. */
export function GuidesV4PayTab({
  focusSms = false,
  focusSmsKey,
  onOpenPaymentTools,
  onNavigateToCleanRoom,
}: GuidesV4PayTabProps) {
  const [openCardSteps, setOpenCardSteps] = useState<Record<string, boolean>>({});
  const [blackOpen, setBlackOpen] = useState(false);
  const [rulesOpen, setRulesOpen] = useState(false);
  const t = copy.payment;

  return (
    <>
      <p className="za-lead">
        Проверенные способы оплатить Claude, ChatGPT и Gemini из России — без посредников и перекупов. Сверху — самые безопасные.
      </p>
      <div className="za-providers za-providers--2">
        {VIRTUAL_CARD_PROVIDERS.map((p, idx) => {
          const stepsOpen = Boolean(openCardSteps[p.id]);
          return (
            <article key={p.id} className={cx("za-prov", idx === 0 && "za-prov--top")}>
              <div className="za-prov__head">
                <p className="zs-card__title">{p.name}</p>
                <Badge tone={p.tier === "tier1_iap" ? "ok" : "info"}>{p.badge}</Badge>
              </div>
              <p className="zs-row__sub">{p.subtitle}</p>
              <p className="za-lead">
                <Rich text={p.description} />
              </p>
              {p.warnings.map((warning) => (
                <p key={warning} className="za-prov__warn">
                  <Icon name="alert" size={14} />
                  <span>
                    <Rich text={warning} />
                  </span>
                </p>
              ))}
              {p.alternative && (
                <div className="guides-alt">
                  <p className="guides-alt__title">{p.alternative.title}</p>
                  <p className="guides-alt__text">
                    <Rich text={p.alternative.text} />
                  </p>
                </div>
              )}
              {p.steps && p.steps.length > 0 && (
                <div className={cx("za-collapse", stepsOpen && "za-collapse--open")}>
                  <div>
                    <ol className="guides-steps">
                      {p.steps.map((step, i) => (
                        <li key={i} className="guides-steps__item">
                          <span className="guides-steps__num">{i + 1}</span>
                          <span className="guides-steps__text">
                            <Rich text={step} />
                          </span>
                        </li>
                      ))}
                    </ol>
                  </div>
                </div>
              )}
              {p.nuances && p.nuances.length > 0 && (
                <details className="guides-nuances">
                  <summary className="guides-nuances__summary">
                    <Icon name="chev" className="guides-nuances__chev" />
                    <span>{t.nuancesToggle}</span>
                  </summary>
                  <ul className="guides-nuances__list">
                    {p.nuances.map((nuance) => (
                      <li key={nuance}>
                        <Rich text={nuance} />
                      </li>
                    ))}
                  </ul>
                </details>
              )}
              <span className="za-prov__spacer" />
              {p.extraLinks && p.extraLinks.length > 0 ? (
                <div className="zs-guides-v4__actions--row">
                  {p.url ? (
                    <Button
                      size="sm"
                      variant={idx === 0 ? "primary" : "secondary"}
                      onClick={() => openExternal(p.url!)}
                    >
                      {p.ctaLabel ?? "Перейти на сайт"}
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant={idx === 0 ? "primary" : "secondary"}
                      onClick={() => setOpenCardSteps((prev) => ({ ...prev, [p.id]: !prev[p.id] }))}
                    >
                      {stepsOpen ? "Скрыть инструкцию" : "Инструкция"}
                    </Button>
                  )}
                  {p.extraLinks.map((link) => (
                    <Button
                      key={link.url}
                      size="sm"
                      variant="secondary"
                      onClick={() => openExternal(link.url)}
                    >
                      {link.label}
                    </Button>
                  ))}
                </div>
              ) : p.url ? (
                <Button variant={idx === 0 ? "primary" : "secondary"} onClick={() => openExternal(p.url!)}>
                  {p.ctaLabel ?? "Перейти на сайт"}
                </Button>
              ) : (
                <Button
                  variant={idx === 0 ? "primary" : "secondary"}
                  onClick={() => setOpenCardSteps((prev) => ({ ...prev, [p.id]: !prev[p.id] }))}
                >
                  {stepsOpen ? "Скрыть инструкцию" : "Инструкция"}
                </Button>
              )}
            </article>
          );
        })}
      </div>

      {onOpenPaymentTools && (
        <Card>
          <Rows>
            <Row
              icon="shield"
              title="Проверка карты и адреса перед оплатой"
              sub="Сверка BIN-кода, безналоговых штатов США и прогрева в Чистой комнате"
              trail={
                <Button size="sm" onClick={onOpenPaymentTools}>
                  Открыть
                </Button>
              }
            />
          </Rows>
        </Card>
      )}

      <GuidesV4SmsCard
        focused={focusSms}
        focusKey={focusSmsKey}
        onNavigateToCleanRoom={onNavigateToCleanRoom}
      />

      <Card>
        <button
          type="button"
          className="za-row-toggle"
          aria-expanded={rulesOpen}
          onClick={() => setRulesOpen((prev) => !prev)}
        >
          <span className="zs-row__icon zs-row__icon--ok">
            <Icon name="shield" />
          </span>
          <span className="zs-row__body">
            <span className="zs-row__title zs-guides-v4__block">{t.rulesLabel}</span>
            <span className="zs-row__sub zs-guides-v4__block">
              US Apple ID (OR / DE / MT), прогрев 72 ч и защита маршрута 72 ч
            </span>
          </span>
          <Icon
            name="chev"
            className={cx("zs-guides-v4__chev", rulesOpen && "zs-guides-v4__chev--open")}
          />
        </button>
        <div className={cx("za-collapse", rulesOpen && "za-collapse--open")}>
          <div>
            <div className="guides-points zs-guides-v4__actions" aria-label={t.appStoreRulesTitle}>
              <p className="guides-points__title">{t.appStoreRulesTitle}</p>
              <ul className="guides-points__list">
                {t.appStoreRules.map((rule) => (
                  <li key={rule}>
                    <Rich text={rule} />
                  </li>
                ))}
              </ul>
            </div>
            <Rows className="zs-guides-v4__black-list">
              {t.rules.map((rule) => (
                <Row key={rule.title} title={rule.title} sub={<Rich text={rule.text} />} />
              ))}
            </Rows>
          </div>
        </div>
      </Card>

      <Card>
        <button
          type="button"
          className="za-row-toggle"
          aria-expanded={blackOpen}
          onClick={() => setBlackOpen((prev) => !prev)}
        >
          <span className="zs-row__icon zs-row__icon--danger">
            <Icon name="x" />
          </span>
          <span className="zs-row__body">
            <span className="zs-row__title zs-guides-v4__block">Чем платить не стоит</span>
            <span className="zs-row__sub zs-guides-v4__block">
              {BLACKLISTED_PROVIDERS.length} сервисов, на которых чаще всего просят паспорт или блокируют
            </span>
          </span>
          <Icon
            name="chev"
            className={cx("zs-guides-v4__chev", blackOpen && "zs-guides-v4__chev--open")}
          />
        </button>
        <div className={cx("za-collapse", blackOpen && "za-collapse--open")}>
          <div>
            <Rows className="zs-guides-v4__black-list">
              {BLACKLISTED_PROVIDERS.map((bl) => (
                <Row key={bl.id} title={bl.name} sub={bl.reason} />
              ))}
            </Rows>
          </div>
        </div>
      </Card>
    </>
  );
}
