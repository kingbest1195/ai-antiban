import type { ReactNode } from "react";
import type { RiskInterceptPayload } from "../../types";
import { formatIp, maskIpsInText } from "../../shared/lib/format";
import { formatCountryWithCode } from "../../shared/lib/country";
import { alertDialog as copy, providers as providerCopy } from "../../shared/copy/ru";
import { COOLDOWN_OVERRIDE_COPY, type CooldownOverrideInfo } from "../../shared/errors";
import { Button, type DialogAction } from "../../ui";
import { formatAffectedServices, isDetecting, isFailed, isHighRiskAlert } from "./alertState";
import type { AlertState } from "./alertState";
import { isRedundantAlertReason, sanitizeGateReason } from "./alertReason";

export function buildAlertCooldownActions(
  cooldownPrompt: CooldownOverrideInfo,
  resolving: boolean,
  onWait: () => void,
  onConfirmOverride: () => void,
): { title: string; text: string; actions: [DialogAction, DialogAction] } {
  return {
    title: COOLDOWN_OVERRIDE_COPY.title,
    text: COOLDOWN_OVERRIDE_COPY.body(cooldownPrompt.remainingSecs),
    actions: [
      { label: COOLDOWN_OVERRIDE_COPY.waitButton, disabled: resolving, onSelect: onWait },
      {
        label: resolving ? COOLDOWN_OVERRIDE_COPY.confirmingButton : COOLDOWN_OVERRIDE_COPY.confirmButton,
        variant: "danger",
        disabled: resolving,
        onSelect: onConfirmOverride,
      },
    ],
  };
}

export interface AlertPresentation {
  detecting: boolean;
  highRisk: boolean;
  previousIp: string | null;
  previousCountry: string;
  currentIpNode: ReactNode;
  currentCountryCode: string | null;
  countryNode: ReactNode;
  service: string;
  text: ReactNode;
  rawDetailLines: string;
}

/** Собирает отображаемые поля диалога и сырые детали для ErrorDetailsSpoiler. */
export function buildAlertPresentation(
  state: AlertState,
  payload: RiskInterceptPayload,
  effectiveHideIpMode: boolean,
  isDemo: boolean,
  demoFeedback: string | null,
  allowError: string | null,
): AlertPresentation {
  const { report, network_change } = payload;
  const detecting = isDetecting(state);
  const failed = isFailed(state);
  const highRisk = isHighRiskAlert(payload);
  const previousIpRaw = network_change?.old_ip;
  const previousCountry = formatCountryWithCode(network_change?.old_country) || copy.unknownCountry;
  const currentIpRaw = network_change?.new_ip || report?.telemetry?.ip;
  const currentIpNode: ReactNode = currentIpRaw
    ? formatIp(currentIpRaw, effectiveHideIpMode)
    : detecting
      ? <span className="zp-shimmer">{copy.detectingIp}</span>
      : copy.unknownIp;
  const previousIp = previousIpRaw ? formatIp(previousIpRaw, effectiveHideIpMode) : null;
  const currentCountryCode = network_change?.new_country || report?.telemetry?.country_code || null;
  const service = formatAffectedServices(payload, providerCopy);
  const countryNode: ReactNode = currentCountryCode
    ? formatCountryWithCode(currentCountryCode) || currentCountryCode
    : detecting
      ? copy.detectingBadge
      : copy.unknownCountry;

  const reason = isDemo
    ? copy.textDemo
    : previousIp
      ? copy.textDrop
      : currentCountryCode === "RU" || currentCountryCode === "BY"
        ? copy.textRegion
        : copy.textRisk;

  const incomplete = !detecting && !failed && Boolean(report?.incomplete);
  const base = failed ? copy.failedText : detecting ? copy.textDetecting : reason;
  const textBody = incomplete ? `${base} ${copy.textIncomplete}` : base;
  const gateReasonRaw = !failed && !detecting && payload.gate_reason?.trim() ? payload.gate_reason.trim() : null;
  const gateReasonSanitized = gateReasonRaw ? sanitizeGateReason(maskIpsInText(gateReasonRaw, effectiveHideIpMode)) : null;
  const gateReason =
    gateReasonSanitized && !isRedundantAlertReason(gateReasonSanitized, textBody) ? gateReasonSanitized : null;
  const text: ReactNode =
    demoFeedback ??
    (gateReason ? (
      <>
        <span className="zs-alert-reason">
          {copy.gateReasonPrefix} {gateReason}
        </span>
        {textBody}
      </>
    ) : (
      textBody
    ));

  const rawDetailLines = [
    `provider: ${payload.provider} (${payload.scope})`,
    previousIpRaw ? `prev: ${previousIpRaw} (${network_change?.old_country ?? "?"})` : null,
    currentIpRaw ? `now: ${currentIpRaw} (${currentCountryCode ?? "?"})` : null,
    gateReasonRaw ? `gate: ${gateReasonRaw}` : null,
    allowError ? `error: ${allowError}` : null,
  ]
    .filter(Boolean)
    .join("\n");

  return {
    detecting,
    highRisk,
    previousIp,
    previousCountry,
    currentIpNode,
    currentCountryCode,
    countryNode,
    service,
    text,
    rawDetailLines,
  };
}

export interface AlertConfirmProps {
  persistException: boolean;
  locked: boolean;
  onTogglePersist: (next: boolean) => void;
  onCancel: () => void;
  onConfirm: () => void;
}

/** Встроенное подтверждение при высоком риске (RU/BY/red) с опцией постоянного исключения. */
export function AlertInlineConfirm({
  persistException,
  locked,
  onTogglePersist,
  onCancel,
  onConfirm,
}: AlertConfirmProps) {
  return (
    <>
      <p className="zs-dialog__confirm-text">{copy.confirmForceText}</p>
      <label className="zs-dialog__confirm-text mt-2 flex items-start gap-2 cursor-pointer">
        <input
          type="checkbox"
          checked={persistException}
          disabled={locked}
          onChange={(e) => onTogglePersist(e.target.checked)}
        />
        <span>{copy.persistExceptionLabel}</span>
      </label>
      <div className="zs-dialog__confirm-actions">
        <Button size="md" onClick={onCancel} disabled={locked}>
          {copy.confirmForceCancel}
        </Button>
        <Button variant="danger-solid" size="md" disabled={locked} onClick={onConfirm}>
          {copy.confirmForceAccept}
        </Button>
      </div>
    </>
  );
}
