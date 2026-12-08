import { useEffect, useRef, useState } from "react";
import { Badge, Button, Card, Icon, Row, Rows, Segmented, cx } from "../../ui";
import { guides as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import { openExternal, openTelegramSupport } from "../../utils/opener";
import { CatalogAndToolsCard } from "./CatalogAndToolsCard";
import { GuideContext, type GuideContextValue } from "./context";
import { GuidesV4MethodCard } from "./GuidesV4MethodCard";
import { GuidesV4OsTab } from "./GuidesV4OsTab";
import { GuidesV4PayTab } from "./GuidesV4PayTab";
import {
  QUICK_TIPS,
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
  onNavigateToConnect?: () => void;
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
  onNavigateToConnect,
  onOpenPaymentTools,
  onToast,
}: GuidesV4ScreenProps) {
  const [first] = useState(() => resolveGuide(peekUrlGuide() ?? initialGuide));
  const [tab, setTab] = useState<GuideTab>(() => mapGuideSection(first.section));
  const [method, setMethod] = useState<GuideMethodTab>(first.method ?? "amnezia");
  const [openTip, setOpenTip] = useState<string | null>(null);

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
      <div className="za-page">
        <div className="za-free">
          <Icon name="info" />
          <span>
            <b>Гайды бесплатны.</b> Застава не берёт денег за советы — вы платите только выбранному сервису, напрямую ему.
          </span>
        </div>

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
                    {v.locations.map((loc) => (
                      <span key={loc} className="za-chipx">
                        {loc}
                      </span>
                    ))}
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

            <div className="za-guides">
              {QUICK_TIPS.map((tip) => {
                const expanded = openTip === tip.id;
                return (
                  <button
                    key={tip.id}
                    type="button"
                    className="za-guide"
                    aria-expanded={expanded}
                    onClick={() => setOpenTip(expanded ? null : tip.id)}
                  >
                    <span className="za-guide__icon">
                      <Icon name="info" />
                    </span>
                    <span className="zs-card__title">{tip.title}</span>
                    <span className="za-guide__meta">{tip.meta}</span>
                    <div className={cx("za-collapse", expanded && "za-collapse--open")}>
                      <div>
                        <p className="zs-row__sub zs-guides-v4__tip-detail">{tip.detail}</p>
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </>
        )}

        {tab === "pay" && <GuidesV4PayTab onOpenPaymentTools={onOpenPaymentTools} />}

        {tab === "os" && (
          <GuidesV4OsTab
            currentIp={currentIp}
            currentTimezone={currentTimezone}
            onPinIp={onPinIp}
            onSyncTimezone={onSyncTimezone}
            onNavigateToApps={onNavigateToApps}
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
    </GuideContext.Provider>
  );
}
