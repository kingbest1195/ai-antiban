import { useEffect, useState } from "react";
import { Button, Card, Segmented } from "../../ui";
import type { SegmentedOption } from "../../ui";
import { sosCopy as copy } from "../../shared/copy/ru/sos";
import type { ShowToast } from "../../shared/hooks";
import { BugReportV4Modal } from "../popups";
import { BannedBranch } from "./BannedBranch";
import { Gemini403Card } from "./Gemini403Card";
import { PaymentBranch } from "./PaymentBranch";
import { PersonaBranch } from "./PersonaBranch";
import { SmsBranch } from "./SmsBranch";
import { TurnkeyHelpCard } from "./TurnkeyHelpCard";
import type { SosBranchId } from "./SosScreen";
import "./sos.css";

const SOS_V4_TABS: SegmentedOption<SosBranchId>[] = [
  { value: "persona", label: "Проверка личности" },
  { value: "sms", label: "СМС" },
  { value: "payment", label: "Оплата" },
  { value: "banned", label: "Бан" },
];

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

/** Экран DS v4 «Помощь при бане»: 4 сценария через Segmented + 100% Zero-Regression (§11.5 #23). */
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

  return (
    <div className="za-page">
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
