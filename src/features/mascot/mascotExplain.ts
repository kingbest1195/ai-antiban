import { createElement, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { EX_TEXTS, getExplainEntry } from "../../shared/copy/ru/exTexts";
import type { ExplainContextState, ExplainEntry, ExplainKey } from "../../shared/copy/ru/exTexts";
import { cmdOrCtrlShortcut } from "../../shared/lib/platform";
import type { FloodTone } from "../shell-v4/types";
import { WatchdogPaws, WatchdogV51Svg } from "./WatchdogV51Svg";
import type { GuardianCloak } from "./mascotModel";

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
export const PET_HAPPY_DURATION_MS = 1100;
export const PET_HINT_DURATION_MS = 5200;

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
  petMood: "m-happy" | null;
  showExplain: (key: ExplainKey) => void;
  hideExplain: () => void;
  clearExplain: () => void;
  getExplainProps: (key: ExplainKey) => ExplainTargetProps;
  triggerGuardianReply: () => ExplainEntry | null;
  triggerPet: () => void;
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
  const [petMood, setPetMood] = useState<"m-happy" | null>(null);
  const controllerRef = useRef<ExplainController | null>(null);
  const easterClickRef = useRef<number>(0);
  const easterTimerRef = useRef<ReturnType<typeof globalThis.setTimeout> | null>(null);
  const petTimerRef = useRef<ReturnType<typeof globalThis.setTimeout> | null>(null);
  const suppressedRef = useRef(Boolean(ctx.suppressed));
  suppressedRef.current = Boolean(ctx.suppressed);

  const clearEasterTimer = useCallback(() => {
    if (easterTimerRef.current !== null) {
      globalThis.clearTimeout(easterTimerRef.current);
      easterTimerRef.current = null;
    }
  }, []);

  const clearPetTimer = useCallback(() => {
    if (petTimerRef.current !== null) {
      globalThis.clearTimeout(petTimerRef.current);
      petTimerRef.current = null;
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
      clearPetTimer();
    };
  }, [clearEasterTimer, clearPetTimer]);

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
    clearPetTimer();
    setPetMood(null);
    setEasterEntry(null);
    controllerRef.current?.clear();
  }, [clearEasterTimer, clearPetTimer]);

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
    clearPetTimer();
    setPetMood(null);
    setEasterEntry(reply);
    easterTimerRef.current = globalThis.setTimeout(() => {
      easterTimerRef.current = null;
      setEasterEntry(null);
    }, GUARDIAN_REPLY_DURATION_MS);
    return reply;
  }, [ctx.guardian, clearEasterTimer, clearPetTimer]);

  const triggerPet = useCallback(() => {
    if (suppressedRef.current || isDocumentHidden()) return;
    controllerRef.current?.clear();
    clearEasterTimer();
    clearPetTimer();
    setEasterEntry(null);
    setPetMood("m-happy");
    petTimerRef.current = globalThis.setTimeout(() => {
      petTimerRef.current = null;
      setPetMood(null);
      if (suppressedRef.current || isDocumentHidden()) return;
      const guardianReply = getGuardianEasterReply(Boolean(ctx.guardian), easterClickRef.current);
      if (guardianReply) easterClickRef.current += 1;
      const nextEntry: ExplainEntry = guardianReply ?? {
        tone: "ok",
        title: "На посту",
        text: ctx.protectionOn === false
          ? "Я сплю, пока защита выключена. Разбудите меня большой кнопкой."
          : `Всё спокойно. Нажмите ${cmdOrCtrlShortcut("K")}, если что-то ищете.`,
      };
      setEasterEntry(nextEntry);
      easterTimerRef.current = globalThis.setTimeout(() => {
        easterTimerRef.current = null;
        setEasterEntry(null);
      }, PET_HINT_DURATION_MS);
    }, PET_HAPPY_DURATION_MS);
  }, [ctx.guardian, ctx.protectionOn, clearEasterTimer, clearPetTimer]);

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
    petMood: ctx.suppressed ? null : petMood,
    showExplain,
    hideExplain,
    clearExplain,
    getExplainProps,
    triggerGuardianReply,
    triggerPet,
  };
}

export interface MascotSayBubbleProps {
  entry: ExplainEntry | null;
  compact?: boolean;
  nearHero?: boolean;
  tone?: FloodTone;
  cloak?: GuardianCloak;
  className?: string;
  topOffset?: number;
}

function bubbleToneClass(tone?: FloodTone): string {
  if (tone === "ok") return "is-ok";
  if (tone === "warn") return "is-wrn";
  if (tone === "danger") return "is-bad";
  if (tone === "room") return "is-pap";
  return "";
}

/** Облачко подсказки стража DS v5.1 (`.za5-say`, `.is-nh` рядом с героем Обзора или с выглядывающим псом справа снизу). */
export function MascotSayBubble({
  entry,
  compact = false,
  nearHero = false,
  tone = "quiet",
  cloak,
  className,
}: MascotSayBubbleProps) {
  if (!entry) return null;

  const cloakCls = cloak === "gold" ? "is-gold" : cloak === "obsidian" ? "is-obsidian" : "";
  const classes = [
    "za-say",
    compact ? "za-say--compact" : "",
    "za5-say",
    "za5-ton",
    bubbleToneClass(tone),
    cloakCls,
    nearHero ? "is-nh" : "",
    className ?? "",
  ]
    .filter(Boolean)
    .join(" ");

  return createElement(
    "div",
    { className: classes, role: "status", "aria-live": "polite" },
    createElement(
      "div",
      { className: ["za5-sdg", cloakCls].filter(Boolean).join(" "), "aria-hidden": "true" },
      createElement(WatchdogV51Svg, { mood: "m-talk", decorative: true }),
    ),
    createElement(
      "div",
      { className: "za5-sdp", "aria-hidden": "true" },
      createElement(WatchdogPaws, { mood: "m-on" }),
    ),
    createElement(
      "p",
      { className: "za-say__title za5-t1" },
      createElement("span", { className: `za-dot za-dot--${entry.tone}`, "aria-hidden": "true" }),
      entry.title,
    ),
    createElement("p", { className: "za-say__text za5-s" }, entry.text),
  );
}
