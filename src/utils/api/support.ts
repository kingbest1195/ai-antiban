import { isTauri, tauriInvoke } from "./client";

export interface GoalProgress {
  goal_id: string;
  target_rub: number;
  raised_rub: number;
  carryover_rub?: number;
  supporters: number;
  guardians_count: number;
  percent: number;
  goal1_completed?: boolean;
  goal1_target_rub?: number;
  goal1_raised_rub?: number;
  updated_at: number;
  updated_at_utc: string;
}

/**
 * Загружает Zero-PII статус Цели #2 (`https://zastava.site/status/goal2.json`)
 * через Rust-бэкенд (direct с таймаутом 8с, при сбое сети — fallback через активный Route).
 */
export async function fetchGoalProgressViaBackend(): Promise<GoalProgress> {
  if (isTauri()) {
    return await tauriInvoke<GoalProgress>("fetch_goal_progress");
  }
  return {
    goal_id: "goal2_win_signing",
    target_rub: 15000,
    raised_rub: 0,
    carryover_rub: 0,
    supporters: 0,
    guardians_count: 0,
    percent: 0,
    goal1_completed: true,
    goal1_target_rub: 10000,
    goal1_raised_rub: 10000,
    updated_at: 1797852600,
    updated_at_utc: "2026-12-21T11:30:00Z",
  };
}
