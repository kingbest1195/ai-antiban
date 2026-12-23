import { invoke } from "@tauri-apps/api/core";
import { isTauri } from "./client";

export type AiProductId = "claude" | "antigravity" | "chatgpt" | "gemini" | "cursor" | "codex" | (string & {});

export interface ProductUsageItem {
  product: AiProductId;
  hits: number;
  share_pct: number;
}

export interface AiRhythmSummary {
  window_days: number;
  product_totals: ProductUsageItem[];
  top_product: AiProductId | null;
  top_stack: AiProductId[];
  peak_local_hour: number | null;
  hours_local: number[];
  weekday_hits?: number[];
  total_ai_hits: number;
  active_days: number;
  estimated_ai_hours: number;
  longest_session_mins?: number;
  night_hours_count?: number;
  total_intercepted_leaks: number;
  window_intercepted_leaks: number;
  leak_free_streak_days: number;
  payments_without_kyc: number;
  is_first_session: boolean;
}

export interface SupporterState {
  v: number;
  kid: string;
  tier: string;
  goal_id: string;
  issued_at: number;
  activated_at: number;
  nonce: string;
  tg_hash: string;
}

export interface V33State {
  star_prompt_dismissed: boolean;
  ai_dna_hide_vpn: boolean;
  supporter: SupporterState | null;
}

const mockV33State: V33State = {
  star_prompt_dismissed: false,
  ai_dna_hide_vpn: false,
  supporter: null,
};

function buildMockAiRhythmSummary(windowDays = 7): AiRhythmSummary {
  const days = Math.max(1, Math.round(windowDays));
  const scale = days >= 30 ? 4 : 1;
  const hours = [
    24 * scale, 38 * scale, 18 * scale, 6 * scale, 0, 0,
    0, 2 * scale, 6 * scale, 10 * scale, 14 * scale, 12 * scale,
    9 * scale, 11 * scale, 15 * scale, 13 * scale, 8 * scale, 7 * scale,
    12 * scale, 16 * scale, 20 * scale, 22 * scale, 27 * scale, 31 * scale,
  ];
  return {
    window_days: days,
    product_totals: [
      { product: "claude", hits: 142 * scale, share_pct: 52 },
      { product: "antigravity", hits: 76 * scale, share_pct: 28 },
      { product: "codex", hits: 55 * scale, share_pct: 20 },
    ],
    top_product: "claude",
    top_stack: ["claude", "antigravity", "codex"],
    peak_local_hour: 1,
    hours_local: hours,
    weekday_hits: [42 * scale, 48 * scale, 56 * scale, 44 * scale, 39 * scale, 24 * scale, 20 * scale],
    total_ai_hits: 273 * scale,
    active_days: days >= 30 ? 19 : 6,
    estimated_ai_hours: days >= 30 ? 42 : 14,
    longest_session_mins: days >= 30 ? 225 : 200,
    night_hours_count: days >= 30 ? 11 : 4,
    total_intercepted_leaks: 3,
    window_intercepted_leaks: days >= 30 ? 3 : 2,
    leak_free_streak_days: 12,
    payments_without_kyc: 2,
    is_first_session: days < 7,
  };
}

/** Получить агрегированную локальную статистику AI-ритма за окно (7 или 30 дней). */
export async function getAiRhythmStats(windowDays?: number): Promise<AiRhythmSummary> {
  if (isTauri()) {
    return await invoke<AiRhythmSummary>("get_ai_rhythm_stats", { windowDays });
  }
  return buildMockAiRhythmSummary(windowDays);
}

/** Прочитать персистентные флаги v3.3 (скрытие упоминаний VPN, статус Star-баннера и Стража). */
export async function getV33State(): Promise<V33State> {
  if (isTauri()) {
    return await invoke<V33State>("get_v33_state");
  }
  return { ...mockV33State, supporter: mockV33State.supporter ? { ...mockV33State.supporter } : null };
}

/** Сохранить настройку «Скрыть упоминание VPN/страны» для карточек AI-ритма. */
export async function setAiDnaHideVpn(hide: boolean): Promise<V33State> {
  if (isTauri()) {
    return await invoke<V33State>("set_ai_dna_hide_vpn", { hide });
  }
  mockV33State.ai_dna_hide_vpn = hide;
  return { ...mockV33State, supporter: mockV33State.supporter ? { ...mockV33State.supporter } : null };
}

/** Навсегда скрыть одноразовое предложение поставить звезду на GitHub. */
export async function dismissStarPrompt(): Promise<V33State> {
  if (isTauri()) {
    return await invoke<V33State>("dismiss_star_prompt");
  }
  mockV33State.star_prompt_dismissed = true;
  return { ...mockV33State, supporter: mockV33State.supporter ? { ...mockV33State.supporter } : null };
}

/** Сохранить PNG-карточку (base64) в ~/Downloads через нативную команду Tauri. */
export async function saveShareCardPng(filename: string, pngBase64: string): Promise<string | null> {
  if (!isTauri()) return null;
  const cleanBase64 = pngBase64.replace(/^data:image\/[^;]+;base64,/i, "");
  return await invoke<string>("save_share_card_png", { filename, pngBase64: cleanBase64 });
}
