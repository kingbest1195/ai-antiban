import type { RiskReport } from "../../types";
import type { PreflightStepResult } from "../../utils/api/preflight";
import { normalizeCountryCode } from "../../shared/lib/country";
import { isSanctionedOrBlockedCountry } from "../overview/overviewVerdictHelpers";

export interface PreflightLiveState {
  auditReport?: RiskReport | null;
  countryCode?: string | null;
  osTzSynced?: boolean;
  osTzLabel?: string | null;
  vpnConflict?: string | null;
  ownFullVpnActive?: boolean;
}

/**
 * Синхронизирует шаги Pre-Flight («Зелёный свет») с живым результатом текущего аудита
 * и живыми данными покрытия (сторонние VPN/прокси вроде `singbox_tun`/`v2rayN`),
 * чтобы кэшированный отчёт (напр. `BE` / `DNS защищён` / `конфликтов нет`) никогда
 * не противоречил красным провалам `IR`, утечке IPv6 или активному конфликту VPN прямо под ним.
 */
export function reconcilePreflightSteps(
  steps: ReadonlyArray<PreflightStepResult>,
  live: PreflightLiveState,
): PreflightStepResult[] {
  const { auditReport, countryCode, osTzSynced, osTzLabel, vpnConflict, ownFullVpnActive } = live;
  const trimmedVpnConflict = vpnConflict?.trim() || null;
  if (!auditReport && !countryCode && osTzSynced === undefined && !trimmedVpnConflict) {
    return [...steps];
  }
  const liveCc = normalizeCountryCode(countryCode ?? auditReport?.telemetry?.country_code) || null;
  const sanctioned = isSanctionedOrBlockedCountry(liveCc);
  const geoFailed = auditReport?.geo_result?.status === "critical" || auditReport?.geo_result?.status === "red";
  const checks = auditReport?.checks ?? [];
  const dnsFailed = checks.find(
    (c) =>
      (c.status === "critical" || c.status === "red" || c.status === "warning" || c.status === "yellow") &&
      /dns|ipv6|webrtc|stun/i.test(`${c.code ?? ""} ${c.message ?? ""}`),
  );
  const isDnsCrit = dnsFailed?.status === "critical" || dnsFailed?.status === "red";

  return steps.map((step) => {
    if (step.id === "connection_exit") {
      if (sanctioned || geoFailed) {
        return {
          ...step,
          status: "blocked" as const,
          summary: liveCc
            ? `Страна выхода ${liveCc} не поддерживается — смените сервер.`
            : "Текущая страна выхода не поддерживается — смените сервер.",
        };
      }
      if (auditReport?.overall_status === "red") {
        return {
          ...step,
          status: "blocked" as const,
          summary: liveCc
            ? `Опасный адрес выхода (${liveCc}) — проверьте детали ниже.`
            : "Обнаружен опасный адрес выхода — проверьте детали ниже.",
        };
      }
      if (liveCc && (step.status === "ok" || step.status === "fixed")) {
        const match = step.summary.match(/:\s*([A-Z]{2})\b/);
        if (match && match[1] !== liveCc) {
          return {
            ...step,
            summary: step.summary.replace(/:\s*[A-Z]{2}\b/, `: ${liveCc}`),
          };
        }
      }
    }
    if (step.id === "dns_webrtc" && dnsFailed) {
      return {
        ...step,
        status: isDnsCrit ? ("blocked" as const) : ("warning" as const),
        summary: dnsFailed.message?.trim() || "Обнаружена утечка DNS, IPv6 или WebRTC — проверьте детали ниже.",
      };
    }
    if (step.id === "os_tz_locale" && osTzSynced === false && (step.status === "ok" || step.status === "fixed")) {
      return {
        ...step,
        status: "warning" as const,
        summary: osTzLabel
          ? `Часовой пояс ОС (${osTzLabel}) не совпадает с регионом выхода.`
          : "Синхронизируйте часовой пояс с регионом выхода.",
      };
    }
    if (
      step.id === "vpn_conflict" &&
      !ownFullVpnActive &&
      trimmedVpnConflict &&
      (step.status === "ok" || step.status === "fixed") &&
      !/через ваш vpn/i.test(step.summary)
    ) {
      return {
        ...step,
        status: "warning" as const,
        summary: `Обнаружен активный сторонний VPN или прокси (${trimmedVpnConflict}).`,
        action_hint: `Отключите «${trimmedVpnConflict}» или переключитесь в режим «Через ваш VPN» — Застава не закрывает чужие программы.`,
      };
    }
    return step;
  });
}
