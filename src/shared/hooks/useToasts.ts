import { useCallback, useEffect, useRef, useState } from "react";
import type { ToastTone } from "../../ui";
import { MAX_VISIBLE_TOASTS, TOAST_CALM_AUTO_HIDE_MS, TOAST_ERROR_AUTO_HIDE_MS, mergeToastWithDedup } from "../errors";

/** Тип уведомления в прежнем API: так вызывают showToast старые вкладки. */
export type ToastKind = "success" | "warning" | "error" | "info";

export interface ToastAction {
  label: string;
  onClick: () => void;
}

export interface ToastItem {
  id: string;
  tone: ToastTone;
  title: string;
  description?: string;
  action?: ToastAction;
  dedupKey?: string;
  count?: number;
}

export type ShowToast = (
  title: string,
  description?: string,
  type?: ToastKind,
  action?: ToastAction,
  dedupKey?: string,
) => void;

export const MAX_TOAST_QUEUE = 20;
export { MAX_VISIBLE_TOASTS, TOAST_CALM_AUTO_HIDE_MS };

const TONE: Record<ToastKind, ToastTone> = {
  success: "ok",
  warning: "warn",
  error: "danger",
  info: "info",
};

/** Стопка уведомлений: склейка дублей по `dedupKey` (`×N`), автоскрытие спокойных тостов (5.2с), cap очереди (20). */
export function useToasts() {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const timersRef = useRef<Map<string, { timer: ReturnType<typeof setTimeout>; count: number }>>(new Map());

  const clearTimer = useCallback((id: string) => {
    const entry = timersRef.current.get(id);
    if (entry !== undefined) {
      clearTimeout(entry.timer);
      timersRef.current.delete(id);
    }
  }, []);

  const clearAllTimers = useCallback(() => {
    for (const entry of timersRef.current.values()) {
      clearTimeout(entry.timer);
    }
    timersRef.current.clear();
  }, []);

  const dismissToast = useCallback(
    (id: string) => {
      clearTimer(id);
      setToasts((prev) => prev.filter((t) => t.id !== id));
    },
    [clearTimer],
  );

  const dismissByPrefix = useCallback((prefix: string) => {
    if (!prefix) return;
    setToasts((prev) => {
      for (const t of prev) {
        if (t.dedupKey?.startsWith(prefix) || t.id.startsWith(prefix)) {
          clearTimer(t.id);
        }
      }
      return prev.filter((t) => !(t.dedupKey?.startsWith(prefix) || t.id.startsWith(prefix)));
    });
  }, [clearTimer]);

  const clearAll = useCallback(() => {
    clearAllTimers();
    setToasts([]);
  }, [clearAllTimers]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const activeIds = new Set(toasts.map((t) => t.id));
    for (const id of timersRef.current.keys()) {
      if (!activeIds.has(id)) {
        clearTimer(id);
      }
    }
    for (const toast of toasts) {
      const count = toast.count ?? 1;
      const existing = timersRef.current.get(toast.id);
      if (existing && existing.count === count) continue;
      if (existing) clearTimeout(existing.timer);
      const delay = toast.tone === "danger" ? TOAST_ERROR_AUTO_HIDE_MS : TOAST_CALM_AUTO_HIDE_MS;
      const timer = setTimeout(() => {
        timersRef.current.delete(toast.id);
        setToasts((prev) => prev.filter((t) => t.id !== toast.id));
      }, delay);
      timersRef.current.set(toast.id, { timer, count });
    }
  }, [toasts, clearTimer]);

  useEffect(() => clearAllTimers, [clearAllTimers]);

  const showToast = useCallback<ShowToast>((title, description, type = "info", action, dedupKey) => {
    setToasts((prev) =>
      mergeToastWithDedup(
        prev,
        { title, description, tone: TONE[type], action, dedupKey },
        () => Date.now().toString() + Math.random().toString(36).substring(2, 6),
        MAX_TOAST_QUEUE,
      ),
    );
  }, []);

  return { toasts, showToast, dismissToast, dismissByPrefix, clearAll };
}
