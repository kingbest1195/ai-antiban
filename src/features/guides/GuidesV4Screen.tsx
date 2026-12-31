import { useEffect, useRef, useState } from "react";
import { Badge, Button, Card, Flag, Row, Rows, Segmented, cx } from "../../ui";
import { guides as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import { splitLeadingCountryFlag } from "../../shared/lib/country";
import { openExternal, openTelegramSupport } from "../../utils/opener";
import { CatalogAndToolsCard } from "./CatalogAndToolsCard";
import { GuideContext, type GuideContextValue } from "./context";
import { GuidesV4MethodCard } from "./GuidesV4MethodCard";
import { GuidesV4OsTab } from "./GuidesV4OsTab";
import { GuidesV4PayTab } from "./GuidesV4PayTab";
import {
  GUIDES_QUICK_CARDS,
  mapGuideSection,
  type GuideMethodTab,
  type GuideTab,
} from "./guidesV4Data";
import { VPS_PROVIDERS } from "./providers";
import { Rich } from "./Rich";
import { markUrlGuideUsed, peekUrlGuide, resolveGuide } from "./routing";
import { useCopy } from "./useCopy";
import "./guides.css";

export interface GuidesV4ScreenProps {
  initialGuide?: string;
  navKey?: number;
  currentIp?: string;
  hideIpMode?: boolean;
  currentCountry?: string;
  currentTimezone?: string;
  onPinIp?: (ip: string) => void;
  onSyncTimezone?: () => void;
  onNavigateToApps?: () => void;
  onNavigateToChecks?: () => void;
  onNavigateToConnect?: () => void;
  onNavigateToCleanRoom?: (step?: number) => void;
  onOpenPaymentTools?: () => void;
  onToast?: ShowToast;
}

/** Экран «Гайды» DS v4: VPS с командами, оплата, защита ОС и готовые решения. */
export function GuidesV4Screen({
  initialGuide = "01-personal-vpn-15min",
  navKey,
  currentIp = "185.212.102.40",
  hideIpMode = false,
  currentCountry,
  currentTimezone,
  onPinIp,
  onSyncTimezone,
  onNavigateToApps,
  onNavigateToChecks,
  onNavigateToConnect,
  onNavigateToCleanRoom,
  onOpenPaymentTools,
  onToast,
}: GuidesV4ScreenProps) {
  const [first] = useState(() => resolveGuide(peekUrlGuide() ?? initialGuide));
  const [tab, setTab] = useState<GuideTab>(() => mapGuideSection(first.section));
  const [method, setMethod] = useState<GuideMethodTab>(first.method ?? "amnezia");
  const [focusSms, setFocusSms] = useState<boolean>(() => first.anchor === "sms");

  useEffect(markUrlGuideUsed, []);
  const lastTarget = useRef<string | undefined>(initialGuide);
  const lastNavKey = useRef<number | undefined>(navKey);
  useEffect(() => {
    if (lastTarget.current === initialGuide && lastNavKey.current === navKey) return;
    lastTarget.current = initialGuide;
    lastNavKey.current = navKey;
    const resolved = resolveGuide(initialGuide);
    setTab(mapGuideSection(resolved.section));
    if (resolved.method) setMethod(resolved.method);
    setFocusSms(resolved.anchor === "sms");
  }, [initialGuide, navKey]);

  const { copiedId, copy: copyText } = useCopy(onToast);
  const trimmedCountry = currentCountry?.trim();
  const resolvedCountry = trimmedCountry && trimmedCountry !== "--" ? trimmedCountry : undefined;

  const ctx: GuideContextValue = {
    currentIp,
    hideIpMode,
    currentCountry: resolvedCountry,
    currentTimezone,
    onPinIp,
    onToast,
    copiedId,
    copy: copyText,
  };

  return (
    <GuideContext.Provider value={ctx}>
      <div className="za5-guides-root">
        <section className="za5-hero za5-ton is-nite za5-guides-hero" aria-label="Гайды">
          <div className="za5-bgm" aria-hidden="true">
            <svg className="za5-guides-book" viewBox="0 0 230 170">
              <g fill="none" strokeLinejoin="round">
                <path
                  d="M115 50C92 30 52 26 20 32v128c32-6 72-2 95 18 23-20 63-24 95-18V32c-32-6-72-2-95 18z"
                  fill="var(--bg-3)"
                />
                <path d="M115 50v128" stroke="var(--bg-1)" strokeWidth="4" />
                <g stroke="var(--ink-3)" strokeWidth="5" strokeLinecap="round" strokeDasharray=".1 11">
                  <path className="za5-flw" d="M42 66c18-2 38 0 54 8M42 92c18-2 38 0 54 8" />
                </g>
                <path
                  className="za5-flw"
                  d="M134 74c16-8 36-10 54-8M134 100c16-8 36-10 54-8"
                  stroke="var(--brand)"
                  strokeWidth="5"
                  strokeLinecap="round"
                  strokeDasharray=".1 11"
                />
              </g>
            </svg>
          </div>
          <div className="za5-hero-in za5-guides-hero__in">
            <h1 className="za5-d2 za5-guides-hero__title">Гайды</h1>
            <p className="za5-guides-hero__sub">
              <b>Гайды бесплатны.</b> Застава не берёт денег за советы — вы платите только выбранному сервису, напрямую ему.
            </p>
          </div>
        </section>

        <div className="za5-sheet za5-guides-sheet">
          <div data-tour="guides-nav">
            <Segmented<GuideTab>
              aria-label={copy.nav.label}
              value={tab}
              onChange={setTab}
              options={[
                { value: "vps", label: "Где арендовать" },
                { value: "pay", label: "Чем оплатить" },
                { value: "os", label: "Защита компьютера" },
                { value: "ready", label: "Готовые решения" },
              ]}
            />
          </div>

          <section className="za5-guides-quick" aria-label="Быстрые разборы">
            {GUIDES_QUICK_CARDS.map((card) => (
              <article key={card.id} className="za5-guides-card">
                <div className="za5-guides-card__head">
                  <h2 className="za5-guides-card__title">{card.title}</h2>
                  <Badge tone={card.badgeTone}>{card.badge}</Badge>
                </div>
                <p className="za5-guides-card__lead">{card.lead}</p>
                <ul className="za5-guides-card__list">
                  {card.points.map((point) => (
                    <li key={point}>{point}</li>
                  ))}
                </ul>
                {card.ctaLabel && onNavigateToCleanRoom && (
                  <div className="za5-guides-card__actions">
                    <Button size="sm" variant="secondary" onClick={() => onNavigateToCleanRoom(3)}>
                      {card.ctaLabel}
                    </Button>
                  </div>
                )}
              </article>
            ))}
          </section>

          <div data-tour="guides-content" className="za5-guides-content">
          {tab === "vps" && (
          <>
            <p className="za-lead">
              Свой сервер — это адрес, на котором больше никого нет: никаких «плохих соседей» из массового VPN. Оплата картой РФ или СБП, настройка — 15 минут.
            </p>
            <div className="za-providers">
              {VPS_PROVIDERS.map((v, idx) => (
                <article key={v.id} className={cx("za-prov", idx === 0 && "za-prov--top")}>
                  <div className="za-prov__head">
                    <p className="zs-card__title">{v.name}</p>
                    <Badge tone={idx === 0 ? "ok" : idx === 2 ? "info" : "neutral"}>{v.badge}</Badge>
                  </div>
                  <p className="za-prov__price">{v.price}</p>
                  <p className="zs-row__sub">{v.tier}</p>
                  <p className="za-prov__specs">{v.specs}</p>
                  <div className="za-mini">
                    {v.locations.map((loc) => {
                      const { code, label } = splitLeadingCountryFlag(loc);
                      return (
                        <span key={loc} className="za-chipx">
                          {code && <Flag code={code} size={13} />}
                          <span>{label}</span>
                        </span>
                      );
                    })}
                  </div>
                  <p className="zs-row__sub">Оплата: {v.payments.join(", ")}</p>
                  <span className="za-prov__spacer" />
                  <Button variant={idx === 0 ? "primary" : "secondary"} onClick={() => openExternal(v.url)}>
                    Перейти на сайт
                  </Button>
                </article>
              ))}
            </div>

            <GuidesV4MethodCard
              method={method}
              onMethodChange={setMethod}
              onNavigateToConnect={onNavigateToConnect}
            />
          </>
        )}

        {tab === "pay" && (
          <GuidesV4PayTab
            focusSms={focusSms}
            focusSmsKey={navKey}
            onOpenPaymentTools={onOpenPaymentTools}
            onNavigateToCleanRoom={onNavigateToCleanRoom}
          />
        )}

        {tab === "os" && (
          <GuidesV4OsTab
            currentIp={currentIp}
            hideIpMode={hideIpMode}
            currentTimezone={currentTimezone}
            onPinIp={onPinIp}
            onSyncTimezone={onSyncTimezone}
            onNavigateToApps={onNavigateToApps}
            onNavigateToChecks={onNavigateToChecks}
            onToast={onToast}
          />
        )}

        {tab === "ready" && (
          <>
            <CatalogAndToolsCard />
            <Card>
              <Rows>
                <Row
                  icon="info"
                  tone="neutral"
                  title={copy.support.title}
                  sub={<Rich text={copy.support.text} />}
                  onClick={() => {
                    onToast?.(copy.toast.support, copy.toast.supportText, "info");
                    openTelegramSupport();
                  }}
                />
              </Rows>
            </Card>
          </>
        )}
          </div>
        </div>
      </div>
    </GuideContext.Provider>
  );
}
