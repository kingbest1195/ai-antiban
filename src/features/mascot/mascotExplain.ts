import { createElement, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { EX_TEXTS, getExplainEntry } from "../../shared/copy/ru/exTexts";
import type { ExplainContextState, ExplainEntry, ExplainKey } from "../../shared/copy/ru/exTexts";

export type MascotV42FeatureKey = "protectionCheck" | "setupCode" | "telegramGuard";

export type ActiveAppPillStatus = "protected" | "needs_reopen" | "bypass_suspected";

export const ACTIVE_APP_STATUS_EXPLAIN_KEY: Record<ActiveAppPillStatus, ExplainKey> = {
  protected: "appStatusProtected",
  needs_reopen: "appStatusNeedsReopen",
  bypass_suspected: "appStatusBypassSuspected",
};

/** Возвращает ключ подсказки маскота для статуса активного приложения в `ActiveAppsStrip`. */
export function getActiveAppStatusExplainKey(status: ActiveAppPillStatus): ExplainKey {
  return ACTIVE_APP_STATUS_EXPLAIN_KEY[status];
}

/** Возвращает пропсы `[data-explain]` для пилюли статуса активного приложения. */
export function getActiveAppExplainProps(
  status: ActiveAppPillStatus,
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps,
): ExplainTargetProps | { "data-explain": ExplainKey } {
  const key = getActiveAppStatusExplainKey(status);
  return getExplainProps ? getExplainProps(key) : { "data-explain": key };
}

/** Возвращает живую подсказку маскота для новых функций v4.2.0 без жаргона. */
export function getFeatureMascotHint(feature: MascotV42FeatureKey): ExplainEntry {
  return EX_TEXTS[feature];
}

export const EXPLAIN_SHOW_DELAY_MS = 650;
export const EXPLAIN_HIDE_DELAY_MS = 160;
export const GUARDIAN_REPLY_DURATION_MS = 4500;

/** Эксклюзивные тёплые и чуть ироничные реплики-пасхалки маскота при клике для «Стража Заставы». */
export const GUARDIAN_EASTER_REPLIES: readonly ExplainEntry[] = [
  {
    tone: "ok",
    title: "Страж Заставы",
    text: "Золотой плащ сидит как влитой. Спасибо, что помогаешь Заставе оставаться бесплатной — я на посту и держу шлюз под присмотром.",
  },
  {
    tone: "ok",
    title: "Свой человек",
    text: "Твоя поддержка пошла прямо на подпись macOS, чтобы новички открывали Заставу без пугающих предупреждений системы. Жму лапу!",
  },
  {
    tone: "ok",
    title: "Ночной дозор",
    text: "Пока ты ждёшь ответ нейросети, я сторожу соединение и не пускаю лишние отчёты наружу. У Стражей тут особый уют.",
  },
  {
    tone: "ok",
    title: "Честный бартер",
    text: "Вокруг продают воздух в подписках, а тут вся защита бесплатна, а плащ золотой просто по доброй воле. Респект!",
  },
  {
    tone: "ok",
    title: "Талисман на посту",
    text: "Погладил маскота — плюс к спокойным сессиям. Но 72 часа после оплаты подписки маршрут всё равно не меняй!",
  },
  {
    tone: "ok",
    title: "Гардероб Стража",
    text: "Спасибо за доверие! Наскучит блеск золота — в «Поддержать» или «Настройках» можно примерить изумруд или ночной обсидиан.",
  },
] as const;

/** Возвращает благодарную/ироничную реплику маскота при клике, если активен статус «Стража Заставы». */
export function getGuardianEasterReply(guardian: boolean, clickIndex?: number): ExplainEntry | null {
  if (!guardian) return null;
  const len = GUARDIAN_EASTER_REPLIES.length;
  const idx =
    typeof clickIndex === "number" && Number.isFinite(clickIndex)
      ? ((Math.trunc(clickIndex) % len) + len) % len
      : Math.floor(Math.random() * len);
  return GUARDIAN_EASTER_REPLIES[idx];
}

export interface ExplainTimerApi {
  setTimeout: (fn: () => void, ms: number) => ReturnType<typeof setTimeout>;
  clearTimeout: (id: ReturnType<typeof setTimeout>) => void;
}

export interface ExplainControllerOptions {
  showDelayMs?: number;
  hideDelayMs?: number;
  timers?: ExplainTimerApi;
  onChange?: (activeKey: ExplainKey | null) => void;
}

export interface ExplainController {
  getActiveKey: () => ExplainKey | null;
  scheduleShow: (key: ExplainKey) => void;
  scheduleHide: () => void;
  clear: () => void;
  destroy: () => void;
}

/**
 * Чистый контроллер задержек облачка `.za-say` (показ ≥ 650 мс, скрытие 160 мс).
 * Изолирован от DOM/window для детерминированных Node SSR-тестов.
 */
export function createExplainController(options: ExplainControllerOptions = {}): ExplainController {
  const showDelayMs = Math.max(EXPLAIN_SHOW_DELAY_MS, options.showDelayMs ?? EXPLAIN_SHOW_DELAY_MS);
  const hideDelayMs = options.hideDelayMs ?? EXPLAIN_HIDE_DELAY_MS;
  const timers: ExplainTimerApi = options.timers ?? {
    setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
    clearTimeout: (id) => globalThis.clearTimeout(id),
  };

  let activeKey: ExplainKey | null = null;
  let timerId: ReturnType<typeof setTimeout> | null = null;
  let destroyed = false;

  const cancelTimer = () => {
    if (timerId !== null) {
      timers.clearTimeout(timerId);
      timerId = null;
    }
  };

  const setActive = (next: ExplainKey | null) => {
    if (destroyed || activeKey === next) return;
    activeKey = next;
    options.onChange?.(next);
  };

  return {
    getActiveKey: () => activeKey,
    scheduleShow(key: ExplainKey) {
      if (destroyed) return;
      cancelTimer();
      timerId = timers.setTimeout(() => {
        timerId = null;
        setActive(key);
      }, showDelayMs);
    },
    scheduleHide() {
      if (destroyed) return;
      cancelTimer();
      timerId = timers.setTimeout(() => {
        timerId = null;
        setActive(null);
      }, hideDelayMs);
    },
    clear() {
      cancelTimer();
      setActive(null);
    },
    destroy() {
      destroyed = true;
      cancelTimer();
    },
  };
}

export interface ExplainTargetProps {
  "data-explain": ExplainKey;
  onMouseEnter: () => void;
  onMouseLeave: () => void;
  onFocus: () => void;
  onBlur: () => void;
}

export interface UseMascotExplainResult {
  activeKey: ExplainKey | null;
  entry: ExplainEntry | null;
  isTalking: boolean;
  showExplain: (key: ExplainKey) => void;
  hideExplain: () => void;
  clearExplain: () => void;
  getExplainProps: (key: ExplainKey) => ExplainTargetProps;
  triggerGuardianReply: () => ExplainEntry | null;
}

export const MODAL_OPEN_EVENT = "zastava:modal-open";

function isDocumentHidden(): boolean {
  return typeof document !== "undefined" && document.visibilityState === "hidden";
}

/** Хук управления подсказками маскота `.za-say` по наведению и фокусу на `[data-explain]`. */
export function useMascotExplain(
  ctx: ExplainContextState & { suppressed?: boolean } = {},
): UseMascotExplainResult {
  const [activeKey, setActiveKey] = useState<ExplainKey | null>(null);
  const [easterEntry, setEasterEntry] = useState<ExplainEntry | null>(null);
  const controllerRef = useRef<ExplainController | null>(null);
  const easterClickRef = useRef<number>(0);
  const easterTimerRef = useRef<ReturnType<typeof globalThis.setTimeout> | null>(null);
  const suppressedRef = useRef(Boolean(ctx.suppressed));
  suppressedRef.current = Boolean(ctx.suppressed);

  const clearEasterTimer = useCallback(() => {
    if (easterTimerRef.current !== null) {
      globalThis.clearTimeout(easterTimerRef.current);
      easterTimerRef.current = null;
    }
  }, []);

  if (!controllerRef.current) {
    controllerRef.current = createExplainController({
      onChange: (next) => {
        if (next !== null) {
          clearEasterTimer();
          setEasterEntry(null);
        }
        setActiveKey(next);
      },
    });
  }

  useEffect(() => {
    if (!controllerRef.current) {
      controllerRef.current = createExplainController({
        onChange: (next) => {
          if (next !== null) {
            clearEasterTimer();
            setEasterEntry(null);
          }
          setActiveKey(next);
        },
      });
    }
    const ctrl = controllerRef.current;
    return () => {
      ctrl.destroy();
      controllerRef.current = null;
      clearEasterTimer();
    };
  }, [clearEasterTimer]);

  useEffect(() => {
    if (!ctx.guardian) {
      clearEasterTimer();
      setEasterEntry(null);
    }
  }, [ctx.guardian, clearEasterTimer]);

  const showExplain = useCallback((key: ExplainKey) => {
    if (suppressedRef.current || isDocumentHidden()) return;
    controllerRef.current?.scheduleShow(key);
  }, []);

  const hideExplain = useCallback(() => {
    controllerRef.current?.scheduleHide();
  }, []);

  const clearExplain = useCallback(() => {
    clearEasterTimer();
    setEasterEntry(null);
    controllerRef.current?.clear();
  }, [clearEasterTimer]);

  useEffect(() => {
    if (ctx.suppressed) {
      clearExplain();
    }
  }, [ctx.suppressed, clearExplain]);

  const isTalking = !ctx.suppressed && (activeKey !== null || easterEntry !== null);

  useEffect(() => {
    if (typeof document === "undefined" || typeof window === "undefined") return;
    const onVisibility = () => {
      if (isDocumentHidden()) clearExplain();
    };
    const onModalOpen = () => {
      clearExplain();
    };
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener(MODAL_OPEN_EVENT, onModalOpen);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener(MODAL_OPEN_EVENT, onModalOpen);
    };
  }, [clearExplain]);

  useEffect(() => {
    if (!isTalking || typeof document === "undefined") return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        clearExplain();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [isTalking, clearExplain]);

  const triggerGuardianReply = useCallback((): ExplainEntry | null => {
    if (suppressedRef.current || isDocumentHidden()) return null;
    const reply = getGuardianEasterReply(Boolean(ctx.guardian), easterClickRef.current);
    if (!reply) {
      clearEasterTimer();
      setEasterEntry(null);
      return null;
    }
    easterClickRef.current += 1;
    controllerRef.current?.clear();
    clearEasterTimer();
    setEasterEntry(reply);
    easterTimerRef.current = globalThis.setTimeout(() => {
      easterTimerRef.current = null;
      setEasterEntry(null);
    }, GUARDIAN_REPLY_DURATION_MS);
    return reply;
  }, [ctx.guardian, clearEasterTimer]);

  const getExplainProps = useCallback(
    (key: ExplainKey): ExplainTargetProps => ({
      "data-explain": key,
      onMouseEnter: () => showExplain(key),
      onMouseLeave: hideExplain,
      onFocus: () => showExplain(key),
      onBlur: hideExplain,
    }),
    [showExplain, hideExplain],
  );

  const entry = useMemo(
    () => (ctx.suppressed ? null : activeKey ? getExplainEntry(activeKey, ctx) : easterEntry),
    [ctx.suppressed, activeKey, easterEntry, ctx.offConfirm, ctx.pinned, ctx.protectionOn],
  );

  return {
    activeKey: ctx.suppressed ? null : activeKey,
    entry,
    isTalking,
    showExplain,
    hideExplain,
    clearExplain,
    getExplainProps,
    triggerGuardianReply,
  };
}

export interface MascotSayBubbleProps {
  entry: ExplainEntry | null;
  compact?: boolean;
  className?: string;
  topOffset?: number;
}

/** Облачко подсказки маскота `.za-say` (появляется рядом с сайдбаром при наведении на `[data-explain]`). */
export function MascotSayBubble({ entry, compact = false, className, topOffset }: MascotSayBubbleProps) {
  if (!entry) return null;

  const classes = ["za-say", compact ? "za-say--compact" : "", className ?? ""]
    .filter(Boolean)
    .join(" ");

  const style = compact && typeof topOffset === "number" && topOffset > 0
    ? { top: `${topOffset}px` }
    : undefined;

  return createElement(
    "div",
    { className: classes, style, role: "status", "aria-live": "polite" },
    createElement(
      "p",
      { className: "za-say__title" },
      createElement("span", { className: `za-dot za-dot--${entry.tone}`, "aria-hidden": "true" }),
      entry.title,
    ),
    createElement("p", { className: "za-say__text" }, entry.text),
  );
}
