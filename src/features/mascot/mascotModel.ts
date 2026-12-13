export type MascotState = "protected" | "scanning" | "alert" | "sleep" | "warmup" | "night";
export type MascotSize = 44 | 48 | 52 | 56 | 64 | 96 | number;
export type MascotExpressiveMood = "curious" | "happy" | "talking";
export type GuardianCloak = "gold" | "emerald" | "obsidian";

export const GUARDIAN_CLOAK_STORAGE_KEY = "zastava.guardian_cloak";
export const GUARDIAN_CLOAK_CHANGED_EVENT = "zastava:guardian-cloak-changed";

export function isGuardianCloak(value: unknown): value is GuardianCloak {
  return value === "gold" || value === "emerald" || value === "obsidian";
}

/** Безопасно читает выбранный облик плаща Стража из `localStorage` (по умолчанию `"gold"`). */
export function readStoredGuardianCloak(): GuardianCloak {
  try {
    const storage =
      typeof window !== "undefined" && window.localStorage
        ? window.localStorage
        : typeof localStorage !== "undefined"
          ? localStorage
          : undefined;
    const raw = storage?.getItem(GUARDIAN_CLOAK_STORAGE_KEY);
    return isGuardianCloak(raw) ? raw : "gold";
  } catch {
    return "gold";
  }
}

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

function guardianCapeTokens(cloak: GuardianCloak): { cape: string; shade: string } {
  if (cloak === "obsidian") {
    return { cape: "var(--mascot-obsidian)", shade: "var(--mascot-obsidian-shade)" };
  }
  if (cloak === "emerald") {
    return { cape: "var(--mascot-cloak)", shade: "var(--mascot-cloak-shade)" };
  }
  return { cape: "var(--mascot-gold)", shade: "var(--mascot-gold-shade)" };
}

export function resolveV4CapeColors(
  state: MascotState,
  guardian: boolean,
  activeReactions: readonly MascotReaction[],
  cloak: GuardianCloak = "gold",
): { cape: string; shade: string } {
  if (state === "alert" || activeReactions.includes("alert")) {
    return { cape: "var(--danger)", shade: "var(--danger-soft)" };
  }
  if (state === "sleep" || activeReactions.includes("off")) {
    return { cape: "var(--mascot-sleep-cloak)", shade: "var(--bg-2)" };
  }
  if (guardian) {
    return guardianCapeTokens(cloak);
  }
  if (state === "night") {
    return { cape: "var(--mascot-night-cloak)", shade: "var(--mascot-night-cloak-shade)" };
  }
  return { cape: "var(--mascot-cloak)", shade: "var(--mascot-cloak-shade)" };
}

export function paletteForMascot(
  state: MascotState,
  guardian: boolean,
  cloak: GuardianCloak = "gold",
): MascotPalette {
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
    const cape = guardian ? guardianCapeTokens(cloak) : null;
    return {
      shieldFill: guardian ? "var(--warn-soft)" : "var(--mascot-night-shield-bg)",
      shieldStroke: guardian ? "var(--warn-text)" : "var(--mascot-night-shield-stroke)",
      cloak: cape ? cape.cape : "var(--mascot-night-cloak)",
      cloakShade: cape ? cape.shade : "var(--mascot-night-cloak-shade)",
      fur: "var(--mascot-fur)",
      furShade: "var(--mascot-fur-shade)",
      muzzle: "var(--mascot-muzzle)",
      badge: guardian ? "var(--warn)" : "var(--info-text)",
    };
  }
  const cape = guardian ? guardianCapeTokens(cloak) : null;
  return {
    shieldFill: guardian ? "var(--warn-soft)" : "var(--mascot-shield-bg)",
    shieldStroke: guardian ? "var(--warn-text)" : "var(--mascot-shield-stroke)",
    cloak: cape ? cape.cape : "var(--mascot-cloak)",
    cloakShade: cape ? cape.shade : "var(--mascot-cloak-shade)",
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
  cloak: GuardianCloak = "gold",
): MascotReaction[] {
  const set = new Set<MascotReaction>(explicit ?? []);
  if (state === "sleep") set.add("off");
  if (state === "alert") set.add("alert");
  if (state === "scanning") set.add("scan");
  if (state === "warmup") set.add("warn");
  if (guardian && cloak === "gold") set.add("gold");
  if (expressive === "happy") set.add("happy");
  if (expressive === "talking") set.add("talk");
  if (expressive === "curious") set.add("perk");
  return Array.from(set);
}

export function badgeClassName(tone?: MascotBadgeTone): string {
  if (!tone || tone === "ok") return "za-mascot__badge";
  return `za-mascot__badge za-mascot__badge--${tone}`;
}

/** Форматирует живую строку статуса защиты маскота без технического жаргона. */
export function formatMascotProtectionStatus(
  score?: number | null,
  streakDays?: number | null,
): string {
  const parts: string[] = [];
  if (typeof score === "number" && Number.isFinite(score)) {
    parts.push(`Уровень защиты: ${Math.max(0, Math.min(100, Math.round(score)))} из 100`);
  }
  if (typeof streakDays === "number" && Number.isFinite(streakDays)) {
    parts.push(`${Math.max(0, Math.trunc(streakDays))} дн. без утечек`);
  }
  return parts.length > 0 ? parts.join(" · ") : DEFAULT_MASCOT_LABELS.protected;
}
