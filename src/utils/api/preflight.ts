import { isTauri, tauriInvoke } from "./client";

export type PreflightTargetAi = "claude" | "antigravity" | "codex" | "all";

export type PreflightStepStatus =
  | "ok"
  | "fixed"
  | "needs_user_action"
  | "warning"
  | "blocked";

export interface PreflightStepResult {
  step: number;
  id: string;
  title: string;
  status: PreflightStepStatus;
  summary: string;
  action_hint?: string | null;
  auto_fixed: boolean;
}

export interface PreflightReport {
  target: PreflightTargetAi;
  checked_at: number;
  duration_ms: number;
  green_light: boolean;
  auto_fix_applied: boolean;
  can_rollback: boolean;
  steps: PreflightStepResult[];
}

export interface PreflightRollbackResult {
  restored: boolean;
  summary: string;
  restored_items: string[];
}

export type AddressPurity = "residential" | "hosting" | "datacenter_risk" | "unknown";

/**
 * Сводка выживаемости и Zero-Leak стрика (`get_survival_summary`).
 * Контракт: `last_xray_score` и `zero_leak_streak_days` питают `GuardBridge` heartbeat
 * и внутреннюю диагностику, и НЕ дублируют `trustScore` в `OverviewHeroV4` / `PreFlightHeroCard`.
 */
export interface SurvivalSummary {
  protection_score: number;
  zero_leak_streak_days: number;
  blocked_leaks_count: number;
  failover_events_count: number;
  last_xray_score: number | null;
  last_xray_at: number | null;
  address_purity: AddressPurity;
  address_purity_label: string;
  dns_webrtc_clean: boolean;
  timezone_aligned: boolean;
  ru_sites_direct: boolean;
  claude_silence_active: boolean;
  antigravity_shield_active: boolean;
  has_backup_route: boolean;
  active_ai_shields_count: number;
  guardian_active: boolean;
}

let mockRollbackAvailable = false;

/** Запустить 5-шаговый Pre-Flight Guard («Зелёный свет») с опциональным автофиксом (<= 3 с). */
export async function runPreflightGuard(
  target: PreflightTargetAi = "claude",
  autoFix = false,
  syncOsTz = autoFix,
): Promise<PreflightReport> {
  if (isTauri()) {
    return await tauriInvoke<PreflightReport>("run_preflight_guard", {
      target,
      autoFix,
      syncOsTz,
    });
  }
  if (autoFix) {
    mockRollbackAvailable = true;
  }
  const st = (): PreflightStepStatus => (autoFix ? "fixed" : "ok");
  return {
    target,
    checked_at: Math.floor(Date.now() / 1000),
    duration_ms: 420,
    green_light: true,
    auto_fix_applied: autoFix,
    can_rollback: mockRollbackAvailable,
    steps: [
      {
        step: 1,
        id: "connection_exit",
        title: "Подключение и страна выхода",
        status: st(),
        summary: "Выбран чистый маршрут выхода (US).",
        action_hint: null,
        auto_fixed: autoFix,
      },
      {
        step: 2,
        id: "dns_webrtc",
        title: "Скрытие DNS и звонков браузера",
        status: "ok",
        summary: "DNS, IPv6 и WebRTC/STUN защищены от утечки.",
        action_hint: null,
        auto_fixed: false,
      },
      {
        step: 3,
        id: "os_tz_locale",
        title: "Время и язык системы",
        status: autoFix && syncOsTz ? "fixed" : "ok",
        summary: "Часовой пояс и локаль согласованы с выходом.",
        action_hint: null,
        auto_fixed: autoFix && syncOsTz,
      },
      {
        step: 4,
        id: "vpn_conflict",
        title: "Конфликт других VPN / прокси",
        status: "ok",
        summary: "Конфликтующих сторонних VPN и прокси-хвостов не обнаружено.",
        action_hint: null,
        auto_fixed: false,
      },
      {
        step: 5,
        id: "client_privacy",
        title: "Приватность клиента",
        status: autoFix ? "fixed" : "ok",
        summary: "Включена «Безопасная тишина» в settings.json без поломки Remote Control.",
        action_hint: null,
        auto_fixed: autoFix,
      },
    ],
  };
}

/** Откатить последние автонастройки Pre-Flight в 1 клик (`preflight_rollback.json`). */
export async function rollbackLastPreflight(): Promise<PreflightRollbackResult> {
  if (isTauri()) {
    return await tauriInvoke<PreflightRollbackResult>("rollback_last_preflight");
  }
  mockRollbackAvailable = false;
  return {
    restored: true,
    summary: "Возвращены в исходное состояние: Часовой пояс системы, Настройки приватности Claude.",
    restored_items: ["Часовой пояс системы", "Настройки приватности Claude (settings.json)"],
  };
}

/** Проверить, доступен ли откат последней автонастройки Pre-Flight. */
export async function getPreflightRollbackAvailable(): Promise<boolean> {
  if (isTauri()) {
    return await tauriInvoke<boolean>("get_preflight_rollback_available");
  }
  return mockRollbackAvailable;
}

/**
 * Получить сводку уровня защиты и Zero-Leak стрика (`F1`).
 * Кормит `GuardBridge` heartbeat и внутреннюю диагностику; не дублирует `trustScore` в `OverviewHeroV4` / `PreFlightHeroCard`.
 */
export async function getSurvivalSummary(): Promise<SurvivalSummary> {
  if (isTauri()) {
    return await tauriInvoke<SurvivalSummary>("get_survival_summary");
  }
  return {
    protection_score: 95,
    zero_leak_streak_days: 14,
    blocked_leaks_count: 3,
    failover_events_count: 0,
    last_xray_score: 95,
    last_xray_at: Math.floor(Date.now() / 1000),
    address_purity: "hosting",
    address_purity_label: "Серверный адрес (возможна проверка)",
    dns_webrtc_clean: true,
    timezone_aligned: true,
    ru_sites_direct: true,
    claude_silence_active: true,
    antigravity_shield_active: true,
    has_backup_route: true,
    active_ai_shields_count: 2,
    guardian_active: false,
  };
}
