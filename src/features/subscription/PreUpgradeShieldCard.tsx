import { useEffect, useState } from "react";
import { subscription } from "../../shared/copy/ru";
import type {
  AiPaymentService,
  PassportChannel,
  SubscriptionPlan,
} from "../../types";
import { Banner, Button, Card } from "../../ui";
import {
  getPostPaymentQuarantineStatus,
  getStartupProof,
  verifyPaymentPassport,
} from "../../utils/api";
import {
  evaluatePreUpgradeShield,
  type PreUpgradeShieldEvaluation,
} from "./preUpgradeShield";

const copy = subscription.preUpgrade;

export interface PreUpgradeShieldCardProps {
  profileId?: string | null;
  currentBin?: string | null;
  currentCardCountry?: string | null;
  currentBillingCountry?: string | null;
  currentChannel?: PassportChannel | null;
  currentExitIp?: string | null;
  currentExitAsn?: number | null;
  currentExitCountry?: string | null;
  plan?: SubscriptionPlan;
  targetService?: AiPaymentService;
  /** Принудительно запускает проверку при монтировании (например, для повторной оплаты). */
  autoTrigger?: boolean;
  /** Режим без внешней Card-обёртки (при встраивании в PaymentReadinessCard). */
  embedded?: boolean;
  refreshTrigger?: number;
  /** Предзагруженный результат (для тестов и SSR). */
  initialCheck?: PreUpgradeShieldEvaluation | null;
}

/** Автоматическая сверка перед апгрейдом $20 → $100 и повторной оплатой с красным стоп-сигналом. */
export function PreUpgradeShieldCard({
  profileId,
  currentBin,
  currentCardCountry,
  currentBillingCountry,
  currentChannel,
  currentExitIp,
  currentExitAsn,
  currentExitCountry,
  plan = "pro",
  targetService = "claude_pro",
  autoTrigger = false,
  embedded = false,
  refreshTrigger = 0,
  initialCheck,
}: PreUpgradeShieldCardProps) {
  const effectiveProfileId = profileId?.trim() || "default";
  const isUpgradeTariff = plan === "max" || targetService === "claude_max";
  const [manualRepeatRequested, setManualRepeatRequested] = useState<boolean>(false);
  const [evaluation, setEvaluation] = useState<PreUpgradeShieldEvaluation | null>(
    initialCheck ?? null,
  );
  const [loading, setLoading] = useState<boolean>(false);

  const active = isUpgradeTariff || autoTrigger || manualRepeatRequested;

  useEffect(() => {
    if (initialCheck !== undefined) {
      setEvaluation(initialCheck);
      return;
    }
    if (!active) return;

    let cancelled = false;
    setLoading(true);

    const runCheck = async () => {
      let verification = null;
      let passportMissing = false;
      try {
        verification = await verifyPaymentPassport(effectiveProfileId, {
          binPrefix: currentBin ?? null,
          cardCountry: currentCardCountry || null,
          billingCountry: currentBillingCountry || null,
          channel: currentChannel ?? null,
          exitIp: currentExitIp || null,
          exitAsn: currentExitAsn ?? null,
        });
      } catch {
        passportMissing = true;
      }

      const [quarantineRes, proofRes] = await Promise.allSettled([
        getPostPaymentQuarantineStatus(effectiveProfileId),
        getStartupProof(),
      ]);

      if (cancelled) return;

      const next = evaluatePreUpgradeShield({
        verification,
        passportMissing,
        quarantine: quarantineRes.status === "fulfilled" ? quarantineRes.value : null,
        startupProof: proofRes.status === "fulfilled" ? proofRes.value : null,
        currentCardCountry,
        currentBillingCountry,
        currentExitCountry,
        currentExitIp,
        currentExitAsn,
      });
      setEvaluation(next);
      setLoading(false);
    };

    void runCheck();
    return () => {
      cancelled = true;
    };
  }, [
    active,
    initialCheck,
    effectiveProfileId,
    currentBin,
    currentCardCountry,
    currentBillingCountry,
    currentChannel,
    currentExitIp,
    currentExitAsn,
    currentExitCountry,
    refreshTrigger,
  ]);

  const body = !active && initialCheck === undefined ? (
    <div className="subs-preupgrade-idle">
      <p className="zs-t-caption subs-lead">{copy.idleHint}</p>
      <Button
        size="sm"
        variant="secondary"
        icon="shield"
        onClick={() => setManualRepeatRequested(true)}
      >
        {copy.checkBtn}
      </Button>
    </div>
  ) : loading && !evaluation ? (
    <p className="zs-t-caption subs-lead">{copy.checking}</p>
  ) : evaluation ? (
    evaluation.stopSignal ? (
      <Banner tone="danger" icon="alert" role="alert" title={copy.stopTitle}>
        <span>{copy.stopConsequence}</span>
        {evaluation.stopReasons.map((reason) => (
          <span key={reason} className="subs-preupgrade-reason">
            {`• ${reason}`}
          </span>
        ))}
      </Banner>
    ) : evaluation.passportMissing ? (
      <Banner tone="info" icon="info" title={copy.noPassportTitle}>
        {copy.noPassportText}
      </Banner>
    ) : evaluation.warnings.length > 0 ? (
      <Banner tone="warn" icon="alert" title={copy.warnTitle}>
        {evaluation.warnings[0]}
      </Banner>
    ) : (
      <Banner tone="ok" icon="check" title={copy.okTitle}>
        {copy.okText}
      </Banner>
    )
  ) : null;

  if (!body) return null;

  if (embedded) {
    return <div className="subs-block-gap">{body}</div>;
  }

  return <Card title={copy.title}>{body}</Card>;
}
