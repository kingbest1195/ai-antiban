import { subscription } from "../../shared/copy/ru";
import { countryName } from "../../shared/lib/country";
import type {
  PassportChannel,
  PassportVerificationResult,
  PaymentChannel,
  PostPaymentQuarantineStatus,
} from "../../types";
import type { StartupProof } from "../../utils/api/startupProof";

export function toPassportChannel(channel: PaymentChannel): PassportChannel {
  if (channel === "appleIAP") return "appleIAP";
  if (channel === "googlePlayIap") return "googlePlayIap";
  if (channel === "api") return "api";
  return "directCard";
}

const copy = subscription.preUpgrade;

/** Известные ASN датацентров, VPS и массовых VPN из `rules/dangerous_asns.json`. */
export const DATACENTER_VPS_ASNS: ReadonlySet<number> = new Set([
  9009, 212238, 60068, 13335, 136787, 13678, 39351, 216025, 209854, 209103, 44477,
  20473, 24940, 14061, 16509, 14618, 396982, 8075, 16276, 63949, 51167, 12876,
  197540, 60781, 31898, 8560, 47583, 210644, 137409, 62240, 396356, 49981, 36352,
]);

export function isDatacenterOrVpsAsn(asn: number | null | undefined): boolean {
  return typeof asn === "number" && Number.isFinite(asn) && DATACENTER_VPS_ASNS.has(asn);
}

export interface PreUpgradeShieldInput {
  verification: PassportVerificationResult | null;
  passportMissing: boolean;
  quarantine: PostPaymentQuarantineStatus | null;
  startupProof: StartupProof | null;
  currentCardCountry?: string | null;
  currentBillingCountry?: string | null;
  currentExitCountry?: string | null;
  currentExitIp?: string | null;
  currentExitAsn?: number | null;
}

export interface PreUpgradeShieldEvaluation {
  stopSignal: boolean;
  stopReasons: string[];
  warnings: string[];
  passportMissing: boolean;
  verification: PassportVerificationResult | null;
  startupProof: StartupProof | null;
}

function normCc(cc?: string | null): string {
  const clean = (cc ?? "").trim().toUpperCase();
  return clean && clean !== "--" ? clean : "";
}

function ccLabel(cc: string): string {
  return countryName(cc) || cc;
}

function isDatacenterWarning(text: string): boolean {
  const low = text.toLowerCase();
  return (
    low.includes("датацентров") ||
    low.includes("vps-пул") ||
    low.includes("datacenter") ||
    low.includes("хостинг")
  );
}

/**
 * Вычисляет итоговый стоп-сигнал перед апгрейдом $20 -> $100 или повторной оплатой:
 * 1) смена страны карты или адреса оплаты относительно первого паспорта профиля;
 * 2) смена страны выходного IP;
 * 3) выходной узел в датацентровом / VPS-пуле;
 * 4) приложение ИИ запущено до включения защиты (`before_protection`).
 */
export function evaluatePreUpgradeShield(
  input: PreUpgradeShieldInput,
): PreUpgradeShieldEvaluation {
  const stopReasons: string[] = [];
  const warnings: string[] = [];
  const passport = input.verification?.passport ?? null;

  if (input.verification && !input.verification.matched) {
    for (const item of input.verification.mismatches) {
      if (item && !stopReasons.includes(item)) stopReasons.push(item);
    }
  }

  if (passport) {
    const curCard = normCc(input.currentCardCountry);
    const passCard = normCc(passport.cardCountry);
    if (curCard && passCard && curCard !== passCard) {
      const hasCardMsg = stopReasons.some((r) => r.toLowerCase().includes("страна карты"));
      if (!hasCardMsg) {
        stopReasons.push(copy.reasons.cardCountryChanged(ccLabel(curCard), ccLabel(passCard)));
      }
    }

    const curBill = normCc(input.currentBillingCountry);
    const passBill = normCc(passport.billingCountry);
    if (curBill && passBill && curBill !== passBill) {
      const hasBillMsg = stopReasons.some((r) =>
        r.toLowerCase().includes("страна адреса оплаты"),
      );
      if (!hasBillMsg) {
        stopReasons.push(copy.reasons.billingCountryChanged(ccLabel(curBill), ccLabel(passBill)));
      }
    }
  }

  const curExitCc = normCc(input.currentExitCountry);
  const pinnedCc = normCc(input.quarantine?.quarantine?.pinnedCountry);
  const passportCc = normCc(passport?.billingCountry || passport?.cardCountry);
  const curIp = (input.currentExitIp ?? "").trim();
  const passIp = (passport?.exitIp ?? "").trim();
  const ipChanged = Boolean(curIp && passIp && curIp !== passIp);

  if (curExitCc) {
    if (pinnedCc && curExitCc !== pinnedCc) {
      stopReasons.push(copy.reasons.exitCountryChanged(ccLabel(curExitCc), ccLabel(pinnedCc)));
    } else if (
      !pinnedCc &&
      passport &&
      passportCc &&
      curExitCc !== passportCc &&
      (ipChanged || passport.channel === "directCard" || !curIp)
    ) {
      stopReasons.push(copy.reasons.exitCountryChanged(ccLabel(curExitCc), ccLabel(passportCc)));
    }
  }

  let flaggedDatacenterFromWarning = false;
  for (const warn of input.verification?.warnings ?? []) {
    if (!warn) continue;
    if (isDatacenterWarning(warn)) {
      flaggedDatacenterFromWarning = true;
      if (!stopReasons.includes(warn)) stopReasons.push(warn);
    } else if (!warnings.includes(warn)) {
      warnings.push(warn);
    }
  }

  if (!flaggedDatacenterFromWarning && isDatacenterOrVpsAsn(input.currentExitAsn)) {
    const msg =
      typeof input.currentExitAsn === "number"
        ? copy.reasons.datacenterAsn(input.currentExitAsn)
        : copy.reasons.datacenterPoolGeneric;
    if (!stopReasons.includes(msg)) stopReasons.push(msg);
  }

  const beforeApps = (input.startupProof?.apps ?? []).filter(
    (app) => app.verdict === "before_protection",
  );
  if (beforeApps.length > 0) {
    const names = beforeApps.map((app) => app.name).join(", ");
    stopReasons.push(copy.reasons.startupBeforeProtection(names));
  }

  return {
    stopSignal: stopReasons.length > 0,
    stopReasons,
    warnings,
    passportMissing: input.passportMissing,
    verification: input.verification,
    startupProof: input.startupProof,
  };
}
