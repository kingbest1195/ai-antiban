export type MascotState = "protected" | "scanning" | "alert" | "sleep" | "warmup" | "night";
export type MascotSize = 44 | 48 | 52 | 56 | 64 | 96 | number;
export type MascotExpressiveMood = "curious" | "happy" | "talking";

/** Все 9 реакций маскота DS v4 (`.za-mascot--*` в `src/styles/za-mascot.css`). */
export type MascotReaction =
  | "warn"
  | "scan"
  | "off"
  | "alert"
  | "happy"
  | "perk"
  | "look"
  | "talk"
  | "gold";

export const MASCOT_REACTIONS: readonly MascotReaction[] = [
  "warn",
  "scan",
  "off",
  "alert",
  "happy",
  "perk",
  "look",
  "talk",
  "gold",
] as const;

export type MascotBadgeTone = "ok" | "warn" | "danger" | "run";

export const DEFAULT_MASCOT_LABELS: Record<MascotState, string> = {
  protected: "Сторожевой пёс Заставы: защита включена",
  scanning: "Сторожевой пёс Заставы: проверка среды",
  alert: "Сторожевой пёс Заставы: обнаружена угроза или перехват",
  sleep: "Сторожевой пёс Заставы: защита выключена",
  warmup: "Сторожевой пёс Заставы: прогрев и сохранение данных",
  night: "Сторожевой пёс Заставы: ночное дежурство",
};

export interface MascotPalette {
  shieldFill: string;
  shieldStroke: string;
  cloak: string;
  cloakShade: string;
  fur: string;
  furShade: string;
  muzzle: string;
  badge: string;
}

export function paletteForMascot(state: MascotState, guardian: boolean): MascotPalette {
  if (state === "alert") {
    return {
      shieldFill: "var(--danger-soft)",
      shieldStroke: "var(--danger)",
      cloak: "var(--danger)",
      cloakShade: "var(--danger-soft)",
      fur: "var(--mascot-fur)",
      furShade: "var(--mascot-fur-shade)",
      muzzle: "var(--mascot-muzzle)",
      badge: guardian ? "var(--warn)" : "var(--danger-text)",
    };
  }
  if (state === "sleep") {
    return {
      shieldFill: guardian ? "var(--warn-soft)" : "var(--bg-2)",
      shieldStroke: guardian ? "var(--warn-text)" : "var(--line-strong)",
      cloak: "var(--mascot-sleep-cloak)",
      cloakShade: "var(--bg-2)",
      fur: "var(--mascot-sleep-fur)",
      furShade: "var(--bg-3)",
      muzzle: "var(--mascot-sleep-muzzle)",
      badge: guardian ? "var(--warn)" : "var(--ink-3)",
    };
  }
  if (state === "night") {
    return {
      shieldFill: guardian ? "var(--warn-soft)" : "var(--mascot-night-shield-bg)",
      shieldStroke: guardian ? "var(--warn-text)" : "var(--mascot-night-shield-stroke)",
      cloak: "var(--mascot-night-cloak)",
      cloakShade: "var(--mascot-night-cloak-shade)",
      fur: "var(--mascot-fur)",
      furShade: "var(--mascot-fur-shade)",
      muzzle: "var(--mascot-muzzle)",
      badge: guardian ? "var(--warn)" : "var(--info-text)",
    };
  }
  return {
    shieldFill: guardian ? "var(--warn-soft)" : "var(--mascot-shield-bg)",
    shieldStroke: guardian ? "var(--warn-text)" : "var(--mascot-shield-stroke)",
    cloak: "var(--mascot-cloak)",
    cloakShade: "var(--mascot-cloak-shade)",
    fur: "var(--mascot-fur)",
    furShade: "var(--mascot-fur-shade)",
    muzzle: "var(--mascot-muzzle)",
    badge: guardian ? "var(--warn)" : state === "warmup" ? "var(--brand-text)" : "var(--brand)",
  };
}

/** Вычисляет набор CSS-классов реакций DS v4 из состояния, `guardian`, `expressive` и явных реакций. */
export function resolveMascotReactions(
  state: MascotState,
  guardian: boolean,
  expressive?: MascotExpressiveMood,
  explicit?: readonly MascotReaction[],
): MascotReaction[] {
  const set = new Set<MascotReaction>(explicit ?? []);
  if (state === "sleep") set.add("off");
  if (state === "alert") set.add("alert");
  if (state === "scanning") set.add("scan");
  if (state === "warmup") set.add("warn");
  if (guardian) set.add("gold");
  if (expressive === "happy") set.add("happy");
  if (expressive === "talking") set.add("talk");
  if (expressive === "curious") set.add("perk");
  return Array.from(set);
}

export function badgeClassName(tone?: MascotBadgeTone): string {
  if (!tone || tone === "ok") return "za-mascot__badge";
  return `za-mascot__badge za-mascot__badge--${tone}`;
}
