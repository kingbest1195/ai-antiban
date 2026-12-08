import { MAX_VISIBLE_TOASTS } from "./types";

export interface DedupableToast {
  id: string;
  title: string;
  description?: string;
  dedupKey?: string;
  count?: number;
}

/**
 * Склеивает повторяющиеся тосты по `dedupKey` со счётчиком `×N` и ограничивает размер очереди.
 */
export function mergeToastWithDedup<T extends DedupableToast>(
  prev: T[],
  incoming: Omit<T, "id" | "count">,
  makeId: () => string,
  maxQueue: number,
): T[] {
  if (incoming.dedupKey) {
    const idx = prev.findIndex((t) => t.dedupKey === incoming.dedupKey);
    if (idx !== -1) {
      const existing = prev[idx];
      const updated: T = {
        ...existing,
        ...incoming,
        count: (existing.count ?? 1) + 1,
      };
      const rest = prev.filter((_, i) => i !== idx);
      return [...rest, updated];
    }
  }
  const created = { ...incoming, id: makeId(), count: 1 } as T;
  const next = [...prev, created];
  return next.length > maxQueue ? next.slice(next.length - maxQueue) : next;
}

/** Возвращает видимые тосты (новые сверху, строго <= 3 по §8.1). */
export function selectVisibleToasts<T>(toasts: T[], limit = MAX_VISIBLE_TOASTS): T[] {
  if (toasts.length === 0) return [];
  return [...toasts].reverse().slice(0, limit);
}

/** Подавляет повторные уведомления об одном и том же эпизоде в пределах окна cooldownMs. */
export function shouldSuppressEpisodeNotification(
  key: string,
  lastShownMap: Map<string, number>,
  cooldownMs: number,
  now = Date.now(),
): boolean {
  const lastAt = lastShownMap.get(key);
  if (lastAt !== undefined && now - lastAt < cooldownMs) {
    return true;
  }
  lastShownMap.set(key, now);
  return false;
}
