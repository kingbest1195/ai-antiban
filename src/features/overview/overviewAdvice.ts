import type { AppStateData, OsTzSyncStatus, ProviderId, RiskReport } from "../../types";
import type { HeroTone } from "../../ui";
import type { ClaudeAutostartStatus } from "../../utils/api/autostart";
import { isClaudeAutostartDismissed } from "../../shared/lib/claudeAutostartDismiss";
import { failedChecks, pickWorstReport } from "../checks/checksModel";
import type { OverviewAdviceItem } from "./OverviewCardsV4";

export interface BuildOverviewAdviceInput {
  osTzStatus: Pick<OsTzSyncStatus, "synced" | "already_matches_target" | "target_tz"> | null | undefined;
  state: AppStateData | null;
  activeReport: RiskReport | null;
  reports?: Partial<Record<ProviderId, RiskReport>>;
  tone: HeroTone;
  sysproxyActive: boolean;
  startupPending?: boolean;
  killswitchFrozen?: boolean;
  claudeAutostart?: ClaudeAutostartStatus | null;
  zastavaAutostartEnabled?: boolean;
  onSyncOsTimezone: () => void;
  onOpenClaudeSection?: () => void;
  onDisableClaudeAutostart?: () => void;
  onOpenOsLoginItems?: () => void;
  onOpenChecks: () => void;
}

/**
 * Собирает список советов для карточки «Советы» на Обзоре.
 * При `tone !== "ok"` карточка никогда не остаётся пустой («Всё в порядке — Всё настроено»),
 * а подтягивает реальные замечания из `failedChecks` или общий переход в «Проверки».
 */
export function buildOverviewAdviceItems({
  osTzStatus,
  state,
  activeReport,
  reports,
  tone,
  sysproxyActive,
  startupPending = false,
  killswitchFrozen = false,
  claudeAutostart = null,
  zastavaAutostartEnabled = true,
  onSyncOsTimezone,
  onOpenClaudeSection,
  onDisableClaudeAutostart,
  onOpenOsLoginItems,
  onOpenChecks,
}: BuildOverviewAdviceInput): OverviewAdviceItem[] {
  const items: OverviewAdviceItem[] = [];

  const hasKnownTargetTz = Boolean(osTzStatus?.target_tz?.trim());
  const startupTzUnknown = startupPending && !activeReport?.telemetry?.timezone?.trim();
  if (
    osTzStatus &&
    !osTzStatus.synced &&
    !osTzStatus.already_matches_target &&
    hasKnownTargetTz &&
    !startupTzUnknown
  ) {
    items.push({
      id: "tz",
      icon: "alert",
      title: "Часовой пояс не совпадает со страной",
      sub: "Сервисы могут заметить расхождение времени компьютера и страны выхода.",
      action: "Исправить",
      onAction: onSyncOsTimezone,
    });
  }

  if (onOpenClaudeSection && state && !state.onboarding_v3_done) {
    items.push({
      id: "claude",
      icon: "shield",
      title: "Проверьте тишину Claude",
      sub: "Отчёты и аналитика отключаются одной кнопкой без поломки Remote Control.",
      action: "Открыть тишину Claude",
      onAction: onOpenClaudeSection,
    });
  }

  if (
    claudeAutostart?.installed &&
    claudeAutostart.startup_proof !== "after_protection" &&
    !isClaudeAutostartDismissed(claudeAutostart)
  ) {
    if (claudeAutostart.platform === "windows" && claudeAutostart.enabled === true) {
      const canOneClick = claudeAutostart.can_disable_one_click && !claudeAutostart.policy_locked;
      items.push({
        id: "claude-autostart",
        icon: "alert",
        title: canOneClick
          ? "Claude Desktop запускается при входе в систему"
          : "Автозапуск Claude зафиксирован политикой",
        sub: canOneClick
          ? "Может стартовать до VPN и Заставы. Отключите в один клик."
          : "Управляется политикой администратора. Проверьте параметры автозапуска Windows.",
        action: canOneClick ? "Отключить" : "Параметры ОС",
        onAction: canOneClick
          ? (onDisableClaudeAutostart ?? onOpenOsLoginItems ?? onOpenChecks)
          : (onOpenOsLoginItems ?? onOpenChecks),
      });
    } else if (
      claudeAutostart.platform === "macos" &&
      (claudeAutostart.startup_proof === "before_protection" || !zastavaAutostartEnabled)
    ) {
      items.push({
        id: "claude-autostart",
        icon: "shield",
        title: "Claude Desktop может запуститься до Заставы",
        sub: "Проверьте «Объекты входа» в настройках macOS, чтобы Застава стартовала первой.",
        action: "Открыть Объекты входа",
        onAction: onOpenOsLoginItems ?? onOpenChecks,
      });
    }
  }

  if (tone !== "ok" && items.length === 0) {
    const activeIssues = activeReport ? failedChecks(activeReport, state) : [];
    const fallbackReport =
      activeIssues.length > 0
        ? activeReport
        : (reports ? pickWorstReport(reports, state?.disabled_providers)?.report : null) ?? activeReport;
    const rawIssues = fallbackReport
      ? fallbackReport === activeReport
        ? activeIssues
        : failedChecks(fallbackReport, state)
      : [];
    const prioritized = [
      ...rawIssues.filter((i) => i.cls === "crit"),
      ...rawIssues.filter((i) => i.cls === "warn"),
      ...rawIssues.filter((i) => i.cls === "unknown"),
    ].slice(0, 3);

    for (const check of prioritized) {
      items.push({
        id: `check:${check.id}`,
        icon: "alert",
        title: check.title,
        sub: check.advice || check.result.message || check.what,
        action: "Открыть «Проверки»",
        onAction: onOpenChecks,
      });
    }

    if (items.length === 0) {
      const offOnly = !sysproxyActive && !startupPending && !killswitchFrozen;
      items.push({
        id: "checks-attention",
        icon: "alert",
        title: offOnly
          ? "Защита выключена"
          : startupPending
            ? "Застава запускается"
            : "Есть замечания в проверках",
        sub: offOnly
          ? "Запросы к ИИ сейчас не защищены. Включите защиту или откройте раздел «Проверки»."
          : startupPending
            ? "Идёт первичная проверка сети и маршрутов."
            : "Проверьте детали и рекомендации в разделе «Проверки».",
        action: "Открыть «Проверки»",
        onAction: onOpenChecks,
      });
    }
  }

  return items;
}
