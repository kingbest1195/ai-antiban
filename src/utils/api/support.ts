import { isTauri, tauriInvoke } from "./client";

export interface GoalProgress {
  goal_id: string;
  target_rub: number;
  raised_rub: number;
  supporters: number;
  guardians_count: number;
  percent: number;
  updated_at: number;
  updated_at_utc: string;
}

/**
 * Загружает Zero-PII статус Цели #1 (`https://zastava.site/status/goal1.json`)
 * через Rust-бэкенд (direct с таймаутом 8с, при сбое сети — fallback через активный Route).
 */
export async function fetchGoalProgressViaBackend(): Promise<GoalProgress> {
  if (isTauri()) {
    return await tauriInvoke<GoalProgress>("fetch_goal_progress");
  }
  return {
    goal_id: "goal1_apple_dev",
    target_rub: 10000,
    raised_rub: 7000,
    supporters: 0,
    guardians_count: 0,
    percent: 70,
    updated_at: 1796900400,
    updated_at_utc: "2026-12-10T11:00:00Z",
  };
}
