import { useEffect, useState } from "react";
import type { MascotMoodV51 } from "../shell-v4/types";
import { WatchdogV51Svg } from "./WatchdogV51Svg";
import { useMascotPause } from "./useMascotPause";
import {
  DEFAULT_MASCOT_LABELS,
  GUARDIAN_CLOAK_CHANGED_EVENT,
  GUARDIAN_CLOAK_STORAGE_KEY,
  MASCOT_REACTIONS,
  badgeClassName,
  isGuardianCloak,
  paletteForMascot,
  readStoredGuardianCloak,
  resolveMascotReactions,
  resolveV4CapeColors,
} from "./mascotModel";
import type {
  GuardianCloak,
  MascotBadgeTone,
  MascotExpressiveMood,
  MascotReaction,
  MascotSize,
  MascotState,
} from "./mascotModel";
import "./mascot.css";

export { MASCOT_REACTIONS, resolveMascotReactions };
export type {
  GuardianCloak,
  MascotBadgeTone,
  MascotExpressiveMood,
  MascotReaction,
  MascotSize,
  MascotState,
};

export interface WatchdogMascotProps {
  state: MascotState;
  size?: MascotSize;
  /** Принудительная пауза анимаций (дополняет авто-паузу в фоне). */
  paused?: boolean;
  /** true, если рядом уже есть текстовый статус и маскот носит декоративный характер. */
  decorative?: boolean;
  /** Отображать золотой щит «Стража Заставы» (добровольная поддержка). */
  guardian?: boolean;
  /** Облик плаща Стража (`"gold" | "emerald" | "obsidian"`). По умолчанию читается из `localStorage`. */
  cloak?: GuardianCloak;
  /** Выразительное настроение персонажа (для подсказок и диалогов). */
  expressive?: MascotExpressiveMood;
  /** Вариант рендера: `v51` использует Стража v5.1, `v4` компактный силуэт `mascot.svg`; по умолчанию `v3`. */
  variant?: "v3" | "v4" | "v51";
  /** Настроение Стража v5.1 (`m-on`…`m-talk`). Используется при `variant="v51"`. */
  mood?: MascotMoodV51;
  /** Дополнительные реакции DS v4 (`warn`, `scan`, `off`, `alert`, `happy`, `perk`, `look`, `talk`, `gold`). */
  reactions?: readonly MascotReaction[];
  /** Текст бейджа проверок на маскоте (например, `12/13` или `—`). */
  badgeText?: string;
  /** Тон бейджа проверок. */
  badgeTone?: MascotBadgeTone;
  label?: string;
  className?: string;
}

/**
 * Плоский геометрический векторный маскот Заставы (сторожевой корги/лайка в плаще-щите).
 * Цвета задаются исключительно через CSS-переменные токенов (`--mascot-*`); анимации — только на transform/opacity.
 */
export function WatchdogMascot({
  state,
  size,
  paused = false,
  decorative = false,
  guardian = false,
  cloak,
  expressive,
  variant = "v3",
  mood,
  reactions,
  badgeText,
  badgeTone,
  label,
  className,
}: WatchdogMascotProps) {
  const { paused: autoPaused } = useMascotPause(paused);
  const [storedCloak, setStoredCloak] = useState<GuardianCloak>(() => readStoredGuardianCloak());

  useEffect(() => {
    if (!guardian || cloak !== undefined || typeof window === "undefined") return;
    setStoredCloak(readStoredGuardianCloak());
    if (typeof window.addEventListener !== "function") return;

    const onCloakChanged = (event: Event) => {
      const detail = (event as CustomEvent<unknown>).detail;
      if (isGuardianCloak(detail)) setStoredCloak(detail);
      else setStoredCloak(readStoredGuardianCloak());
    };
    const onStorage = (event: StorageEvent) => {
      if (!event.key || event.key === GUARDIAN_CLOAK_STORAGE_KEY) {
        setStoredCloak(readStoredGuardianCloak());
      }
    };

    window.addEventListener(GUARDIAN_CLOAK_CHANGED_EVENT, onCloakChanged);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener(GUARDIAN_CLOAK_CHANGED_EVENT, onCloakChanged);
      window.removeEventListener("storage", onStorage);
    };
  }, [guardian, cloak]);

  const resolvedCloak: GuardianCloak = cloak ?? storedCloak;
  const p = paletteForMascot(state, guardian, resolvedCloak);
  const activeReactions = resolveMascotReactions(state, guardian, expressive, reactions, resolvedCloak);
  const v4Cape = resolveV4CapeColors(state, guardian, activeReactions, resolvedCloak);
  const cloakClass = guardian && resolvedCloak !== "gold" ? `za-mascot--${resolvedCloak}` : "";

  const rootClass = [
    "za-mascot",
    "zs-mascot",
    `zs-mascot--${state}`,
    ...activeReactions.map((r) => `za-mascot--${r}`),
    cloakClass,
    guardian ? "zs-mascot--guardian" : "",
    expressive ? `zs-mascot--expressive zs-mascot--expressive-${expressive}` : "",
    autoPaused ? "zs-mascot--paused" : "",
    className ?? "",
  ]
    .filter(Boolean)
    .join(" ");

  const ariaLabel = decorative ? undefined : (label ?? DEFAULT_MASCOT_LABELS[state]);
  const earsUp = state === "alert" ? -3 : 0;
  const isV4 = variant === "v4";
  const resolvedSize = size ?? 64;

  if (variant === "v51") {
    const resolvedMood: MascotMoodV51 =
      mood ??
      (expressive === "happy"
        ? "m-happy"
        : expressive === "talking"
          ? "m-talk"
          : expressive === "curious"
            ? "m-ask"
            : state === "scanning"
              ? "m-scan"
              : state === "alert"
                ? "m-bad"
                : state === "sleep"
                  ? "m-off"
                  : state === "warmup"
                    ? "m-cool"
                    : "m-on");
    const v51CloakClass =
      guardian && resolvedCloak === "gold"
        ? "is-gold"
        : guardian && resolvedCloak === "obsidian"
          ? "is-obsidian"
          : "";
    const v51RootClass = [
      "za-v51-mascot",
      v51CloakClass,
      guardian ? "zs-mascot--guardian" : "",
      autoPaused ? "zs-mascot--paused" : "",
      className ?? "",
    ]
      .filter(Boolean)
      .join(" ");

    return (
      <span
        className={v51RootClass}
        style={size !== undefined ? { width: size, height: size } : undefined}
        data-mascot-state={state}
        data-mascot-mood={resolvedMood}
        data-mascot-guardian={guardian ? "true" : undefined}
        data-mascot-cloak={guardian ? resolvedCloak : undefined}
        data-mascot-paused={autoPaused ? "true" : "false"}
        role={decorative ? undefined : "img"}
        aria-label={ariaLabel}
        aria-hidden={decorative ? true : undefined}
      >
        <WatchdogV51Svg mood={resolvedMood} decorative />
        {badgeText !== undefined && <span className={badgeClassName(badgeTone)}>{badgeText}</span>}
      </span>
    );
  }

  return (
    <span
      className={rootClass}
      style={{ width: resolvedSize, height: resolvedSize }}
      data-mascot-state={state}
      data-mascot-guardian={guardian ? "true" : undefined}
      data-mascot-cloak={guardian ? resolvedCloak : undefined}
      data-mascot-expressive={expressive}
      data-mascot-paused={autoPaused ? "true" : "false"}
      role={decorative ? undefined : "img"}
      aria-label={ariaLabel}
      aria-hidden={decorative ? true : undefined}
    >
      <svg
        className="zs-mascot__svg"
        viewBox={isV4 ? "14 14 68 72" : "0 0 96 96"}
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        {!isV4 && (
          <path
            className="zs-mascot__halo"
            d="M48 8L82 20V47C82 67.5 67.5 82.8 48 88C28.5 82.8 14 67.5 14 47V20L48 8Z"
            fill={p.shieldFill}
            stroke={p.shieldStroke}
            strokeWidth={guardian ? "3" : "2.5"}
            strokeLinejoin="round"
          />
        )}

        {!isV4 && state === "sleep" ? (
          <g className="zs-mascot__sleep-pose">
            <path d="M26 62C26 50 36 44 49 44C63 44 72 52 72 64C72 72 62 76 48 76C34 76 26 71 26 62Z" fill={p.cloak} />
            <ellipse cx="48" cy="60" rx="18" ry="12" fill={p.fur} />
            <path d="M33 56L29 48L39 52Z" fill={p.furShade} />
            <path d="M60 56L65 49L55 52Z" fill={p.furShade} />
            <ellipse cx="47" cy="63" rx="10" ry="7" fill={p.muzzle} />
            <path d="M39 58Q42 60 45 58" stroke="var(--mascot-eye)" strokeWidth="2" strokeLinecap="round" />
            <path d="M50 58Q53 60 56 58" stroke="var(--mascot-eye)" strokeWidth="2" strokeLinecap="round" />
            <circle cx="47.5" cy="63" r="2.3" fill="var(--mascot-eye)" />
          </g>
        ) : (
          <>
            <g className="zs-mascot__chest">
              <path
                className="m-cape"
                d="M27 76L34 52H62L69 76C63 80 55.5 82.5 48 83.5C40.5 82.5 33 80 27 76Z"
                fill={isV4 ? v4Cape.cape : p.cloak}
              />
              <path
                className="m-cape-shade"
                d="M48 52H62L69 76C63 80 55.5 82.5 48 83.5V52Z"
                fill={isV4 ? v4Cape.shade : p.cloakShade}
                opacity="0.45"
              />
              <path d="M40 55L48 74L56 55H40Z" fill={isV4 ? "var(--mascot-muzzle)" : p.muzzle} />
              <path
                className="zs-mascot__guardian-shield"
                d="M48 56L53 58.5V62.5C53 65.5 50.8 67.6 48 68.5C45.2 67.6 43 65.5 43 62.5V58.5L48 56Z"
                fill={isV4 ? (guardian ? "var(--mascot-gold)" : "var(--mascot-cloak)") : p.badge}
                stroke={guardian ? "var(--warn-text)" : "none"}
                strokeWidth={guardian ? "1.1" : undefined}
              />
              {guardian && (
                <path
                  d="M48 58.6L49.1 61.1L51.7 61.4L49.7 63.1L50.3 65.6L48 64.2L45.7 65.6L46.3 63.1L44.3 61.4L46.9 61.1Z"
                  fill="var(--on-warn)"
                />
              )}
            </g>

            <g transform={!isV4 && earsUp !== 0 ? `translate(0 ${earsUp})` : undefined}>
              <g className="m-head zs-mascot__head">
                <g className="m-ear-l zs-mascot__ear-l">
                  <path d="M32 36L28 19L41 28Z" fill={isV4 ? "var(--mascot-fur-shade)" : p.furShade} />
                  <path d="M33 34L30.5 23L39 29Z" fill={isV4 ? "var(--mascot-muzzle)" : p.muzzle} opacity="0.7" />
                </g>
                <g className="zs-mascot__ear-r">
                  <path d="M64 36L68 19L55 28Z" fill={isV4 ? "var(--mascot-fur-shade)" : p.furShade} />
                  <path d="M63 34L65.5 23L57 29Z" fill={isV4 ? "var(--mascot-muzzle)" : p.muzzle} opacity="0.7" />
                </g>

                <path
                  d="M30 40C30 30 38 25 48 25C58 25 66 30 66 40C66 50 58 56 48 56C38 56 30 50 30 40Z"
                  fill={isV4 ? "var(--mascot-fur)" : p.fur}
                />
                <path
                  d="M36 44C36 39.5 41 37 48 37C55 37 60 39.5 60 44C60 51 55 55.5 48 55.5C41 55.5 36 51 36 44Z"
                  fill={isV4 ? "var(--mascot-muzzle)" : p.muzzle}
                />
                <path d="M46 27H50L49 41H47L46 27Z" fill={isV4 ? "var(--mascot-muzzle)" : p.muzzle} />

                {expressive && (
                  <g className="zs-mascot__brows">
                    <path d="M38 35Q41 32.8 44 34.5" stroke="var(--mascot-eye)" strokeWidth="1.5" strokeLinecap="round" opacity="0.75" />
                    <path d="M52 34.5Q55 32.8 58 35" stroke="var(--mascot-eye)" strokeWidth="1.5" strokeLinecap="round" opacity="0.75" />
                  </g>
                )}

                <g className="m-eyes zs-mascot__eyes">
                  <circle cx="41" cy="39.5" r="2.5" fill="var(--mascot-eye)" />
                  <circle cx="55" cy="39.5" r="2.5" fill="var(--mascot-eye)" />
                  <g className="zs-mascot__pupils">
                    <circle cx="41.7" cy="38.8" r="0.8" fill="var(--ink)" />
                    <circle cx="55.7" cy="38.8" r="0.8" fill="var(--ink)" />
                  </g>
                </g>

                <path d="M45.5 44.5H50.5L48 48Z" fill="var(--mascot-eye)" />
                <g className="zs-mascot__mouth">
                  {state === "alert" && !isV4 ? (
                    <path d="M44 51.5L48 49.5L52 51.5" stroke="var(--mascot-eye)" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
                  ) : expressive === "happy" ? (
                    <>
                      <path d="M43.5 49.5Q48 54.5 52.5 49.5Z" fill="var(--mascot-eye)" />
                      <path d="M45.5 51.2Q48 53.3 50.5 51.2" stroke="var(--danger-text)" strokeWidth="1.3" strokeLinecap="round" />
                    </>
                  ) : expressive === "talking" ? (
                    <ellipse cx="48" cy="50.8" rx="2.6" ry="1.8" fill="var(--mascot-eye)" />
                  ) : expressive === "curious" ? (
                    <path d="M44.5 50.8Q48 52.3 51.5 49.8" stroke="var(--mascot-eye)" strokeWidth="1.6" strokeLinecap="round" />
                  ) : (
                    <path d="M45 50.5Q48 52.5 51 50.5" stroke="var(--mascot-eye)" strokeWidth="1.6" strokeLinecap="round" />
                  )}
                </g>
                <text className="m-zz" x="66" y="26" fill="var(--ink-3)" fontSize="11" fontWeight="700" fontFamily="var(--font-sans)">
                  z
                </text>
              </g>
            </g>

            {!isV4 && state === "scanning" && (
              <rect className="zs-mascot__scan-beam" x="46" y="18" width="3" height="62" rx="1.5" fill="var(--brand-text)" />
            )}

            {!isV4 && state === "warmup" && (
              <g className="zs-mascot__warmup-ring">
                <circle cx="76" cy="72" r="9" fill="var(--bg-1)" stroke="var(--brand)" strokeWidth="2" />
                <path d="M76 67V72L79.5 74" stroke="var(--brand-text)" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
              </g>
            )}

            {!isV4 && state === "night" && (
              <g className="zs-mascot__night-badge">
                <circle cx="76" cy="72" r="9" fill="var(--bg-1)" stroke={guardian ? "var(--warn-text)" : "var(--mascot-night-shield-stroke)"} strokeWidth="2" />
                <path d="M74.5 67.2A4.8 4.8 0 1 0 80.3 75.1A3.9 3.9 0 1 1 74.5 67.2Z" fill="var(--warn-text)" />
                <circle cx="79.5" cy="68.5" r="1" fill="var(--info-text)" />
              </g>
            )}
          </>
        )}
      </svg>
      {badgeText !== undefined && <span className={badgeClassName(badgeTone)}>{badgeText}</span>}
    </span>
  );
}
