import { fetchGoalProgressViaBackend } from "../../utils/api/support";
import {
  GOAL1_FETCH_TIMEOUT_MS,
  GOAL1_STATUS_URL,
  SUPPORT_GOAL1_BOT_URL,
  parseGoal1Status,
  type Goal1Status,
} from "../supporter/SupporterModal";

export const GOAL1_CACHE_KEY = "zastava.goal1_cache_v1";
export const GOAL1_CACHE_TTL_MS = 5 * 60 * 1000;

interface Goal1CacheEntry {
  data: Goal1Status;
  cachedAt: number;
}

export interface Goal1CacheSnapshot {
  data: Goal1Status;
  fresh: boolean;
}

/** Читает кеш прогресса Цели #1 из localStorage и проверяет свежесть TTL. */
export function readGoal1Cache(now = Date.now()): Goal1CacheSnapshot | null {
  try {
    if (typeof localStorage === "undefined") return null;
    const raw = localStorage.getItem(GOAL1_CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<Goal1CacheEntry> | null;
    if (!parsed || typeof parsed !== "object") return null;
    const data = parseGoal1Status(parsed.data);
    if (!data) return null;
    const cachedAt = typeof parsed.cachedAt === "number" && Number.isFinite(parsed.cachedAt) ? parsed.cachedAt : -1;
    const age = now - cachedAt;
    return {
      data,
      fresh: cachedAt >= 0 && age >= 0 && age < GOAL1_CACHE_TTL_MS,
    };
  } catch {
    return null;
  }
}

/** Сохраняет последний валидный снимок Цели #1 в localStorage. */
export function writeGoal1Cache(data: Goal1Status, now = Date.now()): void {
  try {
    if (typeof localStorage === "undefined") return;
    const entry: Goal1CacheEntry = { data, cachedAt: now };
    localStorage.setItem(GOAL1_CACHE_KEY, JSON.stringify(entry));
  } catch {
    // Игнорируем переполнение или запрет localStorage.
  }
}

/** Формирует диплинк Telegram-бота для доната с выбранной суммой в рублях. */
export function buildSupportGoal1BotUrl(amountRub: number): string {
  if (Number.isFinite(amountRub) && amountRub > 0) {
    return `${SUPPORT_GOAL1_BOT_URL}_${Math.round(amountRub)}`;
  }
  return SUPPORT_GOAL1_BOT_URL;
}

async function fetchDirectGoal1(timeoutMs: number, externalSignal?: AbortSignal): Promise<Goal1Status | null> {
  if (typeof fetch !== "function" || externalSignal?.aborted) return null;
  const ctrl = typeof AbortController === "function" ? new AbortController() : null;
  const onExternalAbort = () => ctrl?.abort();
  externalSignal?.addEventListener("abort", onExternalAbort, { once: true });
  const timer = setTimeout(() => ctrl?.abort(), timeoutMs);
  try {
    const resp = await fetch(GOAL1_STATUS_URL, {
      cache: "no-store",
      ...(ctrl ? { signal: ctrl.signal } : {}),
    });
    if (!resp.ok || externalSignal?.aborted) return null;
    const json: unknown = await resp.json();
    return parseGoal1Status(json);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
    externalSignal?.removeEventListener("abort", onExternalAbort);
  }
}

/**
 * Ленивая Zero-PII загрузка Цели #1: сначала прямой браузерный fetch (с таймаутом),
 * при сбое сети/DPI — автоматический fallback через активный Route (Tauri backend),
 * при провале обоих — тихий возврат null без ошибок и телеметрии.
 */
export async function fetchGoal1WithFallback(
  options: { timeoutMs?: number; signal?: AbortSignal } = {},
): Promise<Goal1Status | null> {
  const { timeoutMs = GOAL1_FETCH_TIMEOUT_MS, signal } = options;
  if (signal?.aborted) return null;

  const direct = await fetchDirectGoal1(timeoutMs, signal);
  if (direct) {
    if (!signal?.aborted) writeGoal1Cache(direct);
    return direct;
  }

  if (signal?.aborted) return null;

  try {
    const backendRaw = await fetchGoalProgressViaBackend();
    if (signal?.aborted) return null;
    const parsed = parseGoal1Status(backendRaw);
    if (parsed) {
      writeGoal1Cache(parsed);
      return parsed;
    }
  } catch {
    // Тихий fallback на последний кеш / базовый текст без красных ошибок.
  }

  return null;
}
