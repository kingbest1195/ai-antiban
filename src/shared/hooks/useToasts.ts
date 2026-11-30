import { useCallback, useState } from "react";
import type { ToastTone } from "../../ui";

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
}

export type ShowToast = (title: string, description?: string, type?: ToastKind, action?: ToastAction) => void;

const TONE: Record<ToastKind, ToastTone> = {
  success: "ok",
  warning: "warn",
  error: "danger",
  info: "info",
};

/** Стопка уведомлений. Подпись showToast расширена опциональным action для кнопок прямо в тосте. */
export function useToasts() {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const showToast = useCallback<ShowToast>((title, description, type = "info", action) => {
    const id = Date.now().toString() + Math.random().toString(36).substring(2, 6);
    setToasts((prev) => [...prev, { id, title, description, tone: TONE[type], action }]);
  }, []);

  return { toasts, showToast, dismissToast };
}
