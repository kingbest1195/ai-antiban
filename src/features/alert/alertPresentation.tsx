import type { ReactNode } from "react";
import type { RiskInterceptPayload } from "../../types";
import { formatIp, maskIpsInText } from "../../shared/lib/format";
import { countryName, formatCountryWithCode, normalizeCountryCode } from "../../shared/lib/country";
import { alertDialog as copy, providers as providerCopy } from "../../shared/copy/ru";
import { COOLDOWN_OVERRIDE_COPY, type CooldownOverrideInfo } from "../../shared/errors";
import { Button, Flag, type DialogAction } from "../../ui";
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
  previousCountry: ReactNode;
  currentIpNode: ReactNode;
  currentCountryCode: string | null;
  countryNode: ReactNode;
  service: string;
  text: ReactNode;
  headerTitle: string;
  headerSubtitle: string;
  toneClass: "is-bad" | "is-wrn" | "is-ok" | "";
  mascotMood: "m-scan" | "m-bad" | "m-ask";
  rawDetailLines: string;
}

function compactCountryLabel(code: string): string {
  if (code === "US") return "США (US)";
  const label = formatCountryWithCode(code) || countryName(code) || code;
  return label.replace(/^Соедин[её]нные Штаты\b/i, "США");
}

function renderCountryWithFlag(code: string | null | undefined, fallback: string): ReactNode {
  const norm = normalizeCountryCode(code);
  if (!norm) return fallback;
  const label = compactCountryLabel(norm);
  return (
    <span className="za5-fln" title={label}>
      <Flag code={norm} size={20} />
      <span>{label}</span>
    </span>
  );
}

/** Собирает отображаемые поля диалога DS v5.1 и сырые детали для ErrorDetailsSpoiler. */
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
  const previousCountry = renderCountryWithFlag(network_change?.old_country, copy.unknownCountry);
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
    ? renderCountryWithFlag(currentCountryCode, currentCountryCode)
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
  const isRawGateKey = Boolean(gateReasonSanitized && /^[a-z0-9_.:-]+$/i.test(gateReasonSanitized));
  const gateReason =
    gateReasonSanitized && !isRawGateKey && !isRedundantAlertReason(gateReasonSanitized, textBody)
      ? gateReasonSanitized
      : null;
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

  const headerTitle = detecting
    ? "Проверяем\nновый IP"
    : failed
      ? "Проверка не удалась.\nИИ на паузе"
      : "Связь упала.\nИИ на паузе";
  const headerSubtitle = detecting
    ? "Запросы ждут. В обход не уйдут"
    : isDemo
      ? "Демонстрация. Сеть не заблокирована"
      : "Ваш настоящий IP остался скрыт";
  const toneClass = detecting ? "" : highRisk || failed ? "is-bad" : "is-wrn";
  const mascotMood = detecting ? "m-scan" : highRisk || failed ? "m-bad" : "m-ask";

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
    headerTitle,
    headerSubtitle,
    toneClass,
    mascotMood,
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
      <b className="za5-cf-title">Запросы пойдут без защиты</b>
      <p className="zs-dialog__confirm-text">
        ИИ увидят ваш настоящий IP. Чаще всего блокируют именно так. Действует до смены сети или перезапуска Заставы.
      </p>
      <label className="zs-dialog__confirm-text za5-cf-check">
        <input
          type="checkbox"
          checked={persistException}
          disabled={locked}
          onChange={(e) => onTogglePersist(e.target.checked)}
        />
        <span>Запомнить для этого IP. Отменить можно в «Настройках»</span>
      </label>
      <div className="zs-dialog__confirm-actions">
        <Button variant="primary" size="md" onClick={onCancel} disabled={locked}>
          Оставить на паузе
        </Button>
        <Button variant="secondary" size="md" disabled={locked} onClick={onConfirm}>
          Разрешить
        </Button>
      </div>
    </>
  );
}
