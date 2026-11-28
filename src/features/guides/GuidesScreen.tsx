import { useEffect, useRef, useState } from "react";
import { Card, Row, Rows, Segmented } from "../../ui";
import { guides as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import { openTelegramSupport } from "../../utils/opener";
import { GuideContext } from "./context";
import type { GuideContextValue } from "./context";
import { CatalogAndToolsCard } from "./CatalogAndToolsCard";
import { Rich } from "./Rich";
import { OsGuide } from "./OsGuide";
import { PaymentGuide } from "./PaymentGuide";
import { markUrlGuideUsed, peekUrlGuide, resolveGuide } from "./routing";
import type { GuideSection, OsPart, VpsMethod } from "./routing";
import { useCopy } from "./useCopy";
import { VpsGuide } from "./VpsGuide";
import "./guides.css";

export interface GuidesScreenProps {
  /** Какой гайд открыть: «Обзор», «Подключение», диалог обрыва и трей передают id (см. resolveGuide). */
  initialGuide?: string;
  navKey?: number;
  currentIp?: string;
  hideIpMode?: boolean;
  currentCountry?: string;
  currentTimezone?: string;
  onPinIp?: (ip: string) => void;
  onOpenPaymentTools?: () => void;
  onToast?: ShowToast;
}

/** Экран «Гайды»: три раздела (Свой VPS, Оплата, Защита ОС), внутри — способы и части с переключением. */
export function GuidesScreen({
  initialGuide = "01-personal-vpn-15min",
  navKey,
  currentIp = "185.212.102.40",
  hideIpMode = false,
  currentCountry,
  currentTimezone,
  onPinIp,
  onOpenPaymentTools,
  onToast,
}: GuidesScreenProps) {
  // ?guide= из адреса применяется только при первом показе, дальше действует цель от вызывающего.
  const [first] = useState(() => resolveGuide(peekUrlGuide() ?? initialGuide));
  const [section, setSection] = useState<GuideSection>(first.section);
  const [method, setMethod] = useState<VpsMethod>(first.method ?? "amnezia");
  const [part, setPart] = useState<OsPart>(first.part ?? "tz");

  // Реагируем на смену цели или повторную навигацию (navKey) от вызывающего.
  useEffect(markUrlGuideUsed, []);
  const lastTarget = useRef<string | undefined>(initialGuide);
  const lastNavKey = useRef<number | undefined>(navKey);
  useEffect(() => {
    if (lastTarget.current === initialGuide && lastNavKey.current === navKey) return;
    lastTarget.current = initialGuide;
    lastNavKey.current = navKey;
    const target = resolveGuide(initialGuide);
    setSection(target.section);
    if (target.method) setMethod(target.method);
    if (target.part) setPart(target.part);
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

  const openSupport = () => {
    onToast?.(copy.toast.support, copy.toast.supportText, "info");
    openTelegramSupport();
  };

  return (
    <GuideContext.Provider value={ctx}>
      <div className="zs-stack">
        <div data-tour="guides-nav">
          <Segmented<GuideSection>
            aria-label={copy.nav.label}
            value={section}
            onChange={setSection}
            options={[
              { value: "vps", label: copy.nav.vps },
              { value: "payment", label: copy.nav.payment },
              { value: "os", label: copy.nav.os },
            ]}
          />
        </div>

        {section === "vps" && <VpsGuide method={method} onMethodChange={setMethod} />}
        {section === "payment" && <PaymentGuide onOpenPaymentTools={onOpenPaymentTools} />}
        {section === "os" && <OsGuide part={part} onPartChange={setPart} />}

        <div data-tour="guides-tools">
          <CatalogAndToolsCard />
        </div>

        <Card>
          <Rows>
            <Row icon="info" tone="neutral" title={copy.support.title} sub={<Rich text={copy.support.text} />} onClick={openSupport} />
          </Rows>
        </Card>
      </div>
    </GuideContext.Provider>
  );
}
