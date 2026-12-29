import type { FloodTone, MascotMoodV51, ShellV4Status } from "../shell-v4/types";
import {
  isSanctionedOrBlockedCountry,
  normalizeIsoCountry,
  type UnifiedVerdictKind,
} from "./overviewVerdict";

export interface ShellVerdictCopy {
  kind: UnifiedVerdictKind | "ask";
  tone: FloodTone;
  mood: MascotMoodV51;
  capsuleTitle: string;
  capsuleSub: string;
  topbarText: string;
  topbarTone: "ok" | "warn" | "danger" | "quiet";
  showFlag: boolean;
  countryCode?: string;
}

/** Восстанавливает согласованный текст и тон для `Sidebar` и `Topbar` из `ShellV4Status`. */
export function deriveShellVerdictCopy(status: ShellV4Status, isCompact = false): ShellVerdictCopy {
  const h = status.heroState;
  const cc =
    normalizeIsoCountry(status.compactLocationLabel) ??
    normalizeIsoCountry(status.countryCode) ??
    undefined;
  const loc = isCompact
    ? (status.compactLocationLabel || status.locationLabel || "")
    : (status.locationLabel || status.compactLocationLabel || "");
  const lat = status.latencyMs !== undefined ? `, ${status.latencyMs} мс` : "";
  const topLat = status.latencyMs !== undefined ? ` · ${status.latencyMs} мс` : "";

  if (h === "stopped" || (status.protectionOn && status.aiPaused)) {
    return {
      kind: "stopped",
      tone: "quiet",
      mood: "m-off",
      capsuleTitle: "ИИ на паузе",
      capsuleSub: "Остановили вы",
      topbarText: "ИИ на паузе",
      topbarTone: "quiet",
      showFlag: false,
    };
  }
  if ((h === "drop" && status.vpnDropped) || (status.protectionOn && status.vpnDropped)) {
    return {
      kind: "drop",
      tone: "danger",
      mood: "m-bad",
      capsuleTitle: "ИИ на паузе",
      capsuleSub: "Связь упала",
      topbarText: "Связь упала",
      topbarTone: "danger",
      showFlag: false,
    };
  }
  if (h === "off" || !status.protectionOn) {
    return {
      kind: "off",
      tone: "quiet",
      mood: "m-off",
      capsuleTitle: "Защита выключена",
      capsuleSub: "ИИ видят ваш IP",
      topbarText: "Защита выключена",
      topbarTone: "quiet",
      showFlag: false,
    };
  }
  if (h === "wait") {
    return {
      kind: "wait",
      tone: "quiet",
      mood: "m-scan",
      capsuleTitle: "Включаем…",
      capsuleSub: "Проверяем сервер",
      topbarText: "Проверяем…",
      topbarTone: "quiet",
      showFlag: false,
    };
  }
  if (h === "ask") {
    return {
      kind: "ask",
      tone: "warn",
      mood: "m-ask",
      capsuleTitle: "Точно выключить?",
      capsuleSub: "Нажмите ещё раз",
      topbarText: "Выключение…",
      topbarTone: "warn",
      showFlag: false,
    };
  }
  if (h === "force" || status.forceOverrideActive) {
    return {
      kind: "force",
      tone: "warn",
      mood: "m-bad",
      capsuleTitle: "Без защиты",
      capsuleSub: "Вы разрешили сами",
      topbarText: "Без защиты",
      topbarTone: "warn",
      showFlag: false,
    };
  }
  if (status.floodTone === "danger" || isSanctionedOrBlockedCountry(cc)) {
    if (isSanctionedOrBlockedCountry(cc)) {
      return {
        kind: "sanctioned",
        tone: "danger",
        mood: "m-bad",
        capsuleTitle: "Регион запрещён",
        capsuleSub: cc ? `${cc} · ИИ на паузе` : "ИИ на паузе",
        topbarText: cc ? `${cc} · Опасно` : "Опасная страна",
        topbarTone: "danger",
        showFlag: false,
      };
    }
    return {
      kind: "blocked",
      tone: "danger",
      mood: "m-bad",
      capsuleTitle: "Опасный адрес",
      capsuleSub: "ИИ на паузе",
      topbarText: "Опасный адрес",
      topbarTone: "danger",
      showFlag: false,
    };
  }
  if (status.guardPaused || (h === "cool" && !status.cooldownActive && status.floodTone === "warn")) {
    return {
      kind: "paused",
      tone: "warn",
      mood: status.mascotMood ?? "m-cool",
      capsuleTitle: "ИИ на паузе",
      capsuleSub: "Нужна проверка",
      topbarText: "ИИ на паузе",
      topbarTone: "warn",
      showFlag: false,
    };
  }
  if (h === "cool" || status.cooldownActive) {
    return {
      kind: "cool",
      tone: "warn",
      mood: "m-cool",
      capsuleTitle: "Подождите",
      capsuleSub: "Не входите и не платите",
      topbarText: "Подождите",
      topbarTone: "warn",
      showFlag: false,
    };
  }
  if (status.floodTone === "warn") {
    const isIssues = (status.attentionCount ?? 0) > 0;
    const capsuleTitle = isIssues ? "Есть замечания" : "Частично";
    const partialLabel = isIssues ? "Есть замечания" : "Проверено частично";
    const topbarText = loc
      ? `${loc}${topLat} · ${isIssues ? "Замечания" : "Частично"}`
      : partialLabel;
    return {
      kind: "partial",
      tone: "warn",
      mood: status.mascotMood ?? "m-ask",
      capsuleTitle,
      capsuleSub: loc ? `${loc}${lat}` : "Проверьте детали",
      topbarText,
      topbarTone: "warn",
      showFlag: false,
    };
  }
  return {
    kind: "on",
    tone: status.floodTone ?? "ok",
    mood: status.mascotMood ?? "m-on",
    capsuleTitle: "ИИ под защитой",
    capsuleSub: loc ? `${loc}${lat}` : "Всё в порядке",
    topbarText: loc ? `${loc}${topLat}` : "Защита активна",
    topbarTone: "ok",
    showFlag: Boolean(cc),
    countryCode: cc,
  };
}
