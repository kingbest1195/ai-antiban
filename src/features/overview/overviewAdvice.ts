import type { AppStateData, OsTzSyncStatus, ProviderId, RiskReport } from "../../types";
import type { HeroTone } from "../../ui";
import { failedChecks, pickWorstReport } from "../checks/checksModel";
import type { OverviewAdviceItem } from "./OverviewCardsV4";

export interface BuildOverviewAdviceInput {
  osTzStatus: Pick<OsTzSyncStatus, "synced" | "already_matches_target"> | null | undefined;
  state: AppStateData | null;
  activeReport: RiskReport | null;
  reports?: Partial<Record<ProviderId, RiskReport>>;
  tone: HeroTone;
  sysproxyActive: boolean;
  startupPending?: boolean;
  killswitchFrozen?: boolean;
  onSyncOsTimezone: () => void;
  onOpenClaudeSection?: () => void;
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
  onSyncOsTimezone,
  onOpenClaudeSection,
  onOpenChecks,
}: BuildOverviewAdviceInput): OverviewAdviceItem[] {
  const items: OverviewAdviceItem[] = [];

  if (osTzStatus && !osTzStatus.synced && !osTzStatus.already_matches_target) {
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
