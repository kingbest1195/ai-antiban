import { useEffect, useState } from "react";
import { Button, Card, Segmented, cx } from "../../ui";
import type { SegmentedOption } from "../../ui";
import { sosCopy as copy } from "../../shared/copy/ru/sos";
import type { ShowToast } from "../../shared/hooks";
import { WatchdogMascot, WatchdogPaws } from "../mascot";
import { BugReportV4Modal } from "../popups";
import { BannedBranch } from "./BannedBranch";
import { Gemini403Card } from "./Gemini403Card";
import { PaymentBranch } from "./PaymentBranch";
import { PersonaBranch } from "./PersonaBranch";
import { SmsBranch } from "./SmsBranch";
import { TurnkeyHelpCard } from "./TurnkeyHelpCard";
import type { SosBranchId } from "./SosScreen";
import "../../styles/za-v51-sections.css";
import "./sos.css";

const SOS_V4_TABS: SegmentedOption<SosBranchId>[] = [
  { value: "persona", label: "Проверка личности" },
  { value: "sms", label: "СМС" },
  { value: "payment", label: "Оплата" },
  { value: "banned", label: "Бан" },
];

const SOS_HERO_COPY: Record<SosBranchId, { title: string; sub: string }> = {
  persona: {
    title: "Сначала\nсохраните чаты",
    sub: "Потом спокойно прочитайте, что именно просит сервис",
  },
  sms: {
    title: "Нужен номер\nдля кода",
    sub: "Выберите проверенный способ принять СМС без риска потери аккаунта",
  },
  payment: {
    title: "Оплата\nне прошла",
    sub: "Проверьте страну IP, карту и подтверждение 3DS перед повтором",
  },
  banned: {
    title: "Аккаунт\nзаблокирован",
    sub: "Начните с обжалования, новый аккаунт не поможет",
  },
};

export interface SosV4ScreenProps {
  initialBranch?: SosBranchId;
  navKey?: number;
  currentCountry?: string;
  onNavigateToCleanRoom?: (step?: number) => void;
  onNavigateToPaymentGuide?: () => void;
  onNavigateToSmsGuide?: () => void;
  onNavigateToBunker?: () => void;
  onBackupCreated?: () => void;
  onOpenBugReport?: () => void;
  onToast?: ShowToast;
}

/** Экран «Помощь при бане» DS v5.1: цветной верх `.is-wrn`/`.is-bad` со стражем на краю листа + 4 сценария. */
export function SosV4Screen({
  initialBranch = "persona",
  navKey,
  currentCountry,
  onNavigateToCleanRoom,
  onNavigateToPaymentGuide,
  onNavigateToSmsGuide,
  onNavigateToBunker,
  onBackupCreated,
  onOpenBugReport,
  onToast,
}: SosV4ScreenProps) {
  const [branch, setBranch] = useState<SosBranchId>(initialBranch);
  const [bugModalOpen, setBugModalOpen] = useState(false);

  useEffect(() => {
    setBranch(initialBranch);
  }, [initialBranch, navKey]);

  const hero = SOS_HERO_COPY[branch];
  const isBan = branch === "banned";

  return (
    <div className="za5-scr" data-testid="sos-v4-screen">
      <section className={cx("za5-hero za5-ton za5-sos-hero", isBan ? "is-bad" : "is-wrn")} aria-label="Помощь при бане">
        <div className="za5-hero-in">
          <h1 className="za5-d2">{hero.title}</h1>
          <p className="za5-sub za5-sos-hero__sub">{hero.sub}</p>
        </div>
        <div className="za5-hdog za5-sos-hero__dog" aria-hidden="true">
          <WatchdogMascot state="alert" variant="v51" mood={isBan ? "m-bad" : "m-ask"} size={180} decorative />
        </div>
      </section>

      <div className="za5-sheet za-page za5-sos-sheet">
        <div className="za5-hpw za5-sos-hero__paws" aria-hidden="true">
          <WatchdogPaws mood="m-on" />
        </div>

        <Segmented<SosBranchId>
          aria-label="Что случилось"
          className="zs-sos__tabs"
          options={SOS_V4_TABS}
          value={branch}
          onChange={setBranch}
        />

        {branch === "persona" && (
          <PersonaBranch
            ctaVariant="primary"
            onToast={onToast}
            onBackupCreated={onBackupCreated}
            onNavigateToBunker={onNavigateToBunker}
          />
        )}

        {branch === "sms" && (
          <SmsBranch ctaVariant="primary" onNavigateToSmsGuide={onNavigateToSmsGuide} />
        )}

        {branch === "payment" && (
          <PaymentBranch
            currentCountry={currentCountry}
            ctaVariant="primary"
            onToast={onToast}
            onNavigateToPaymentGuide={onNavigateToPaymentGuide}
          />
        )}

        {branch === "banned" && (
          <BannedBranch
            ctaVariant="primary"
            onToast={onToast}
            onNavigateToCleanRoom={onNavigateToCleanRoom}
          />
        )}

        {(branch === "persona" || branch === "banned") && (
          <Gemini403Card onToast={onToast} />
        )}

        <Card>
          <div className="zs-sos__diag-bar">
            <div className="zs-sos__diag-copy">
              <p className="zs-sos__wizard-title">{copy.supportReport.title}</p>
              <p className="zs-sos__wizard-note">{copy.supportReport.desc}</p>
            </div>
            <Button
              variant="secondary"
              size="sm"
              icon="shield"
              onClick={() => {
                if (onOpenBugReport) onOpenBugReport();
                else setBugModalOpen(true);
              }}
            >
              {copy.supportReport.btn}
            </Button>
          </div>
        </Card>

        <TurnkeyHelpCard />
      </div>

      {!onOpenBugReport && (
        <BugReportV4Modal
          open={bugModalOpen}
          onClose={() => setBugModalOpen(false)}
          onToast={onToast}
        />
      )}
    </div>
  );
}
