/** Типы модуля квот, Reset Radar и Plan ROI (v5.1.0). */

export type QuotaDisplayMode = "used" | "remaining";
export type QuotaApiProvider = "deepseek" | "openrouter";

export interface QuotaApiKeyStatusView {
  provider: string;
  configured: boolean;
  keyHint: string | null;
  updatedAt: number | null;
}

/** Подтверждённое раннее обнуление окна квоты (совпадает с `core::reset_radar::ResetRadarEvent`). */
export interface ResetRadarEvent {
  id: string;
  provider: string;
  windowKind: string;
  sourceHash: string;
  prevUsedPct: number;
  currUsedPct: number;
  scheduledResetAtUtc: number;
  detectedAtUtc: number;
}

/** Вердикт честной окупаемости тарифа (совпадает с `core::plan_roi::PlanRoiVerdict`). */
export type PlanRoiVerdict =
  | "collecting_data"
  | "hitting_ceiling"
  | "overpaying_reserve"
  | "optimal";

/** Сводка окупаемости тарифа по 30-дневной истории 5ч-окон (`core::plan_roi::PlanRoiSummary`). */
export interface PlanRoiSummary {
  provider: string;
  verdict: PlanRoiVerdict;
  label: string;
  observedDays: number;
  completedWindows: number;
  ceilingHits: number;
  avgPeakUsedPct: number;
  avgUnusedPct: number;
  idleSharePct: number;
  sampleCount: number;
}
