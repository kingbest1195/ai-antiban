import type { AiProductId, AiRhythmSummary } from "../../utils/api/aiDna";

export type AiArchetypeId =
  | "night_shift"
  | "early_bird"
  | "model_juggler"
  | "loyal_partner"
  | "steady_rhythm";

export interface AiArchetypeInfo {
  id: AiArchetypeId;
  title: string;
  tagline: string;
}

export interface AiRhythmMetric {
  id: "peak" | "session" | "consistency";
  label: string;
  value: string;
  hint: string;
}

export interface AiProductBalanceItem {
  product: AiProductId;
  name: string;
  hits: number;
  sharePct: number;
}

export interface AiRhythmViewModel {
  windowDays: 7 | 30;
  windowLabel: string;
  title: string;
  subtitle: string;
  isFirstSession: boolean;
  sessionBadge: string | null;
  hasData: boolean;
  hideVpn: boolean;
  archetype: AiArchetypeInfo;
  stackLine: string;
  /** Ровно 3 честные метрики через hairline-разделители. */
  metrics: [AiRhythmMetric, AiRhythmMetric, AiRhythmMetric];
  products: AiProductBalanceItem[];
  calmProtectionLine: string;
  hourlyActivity: number[];
  peakHour: number | null;
  weekdayActivity: number[];
  peakWeekday: number | null;
  totalAiHits: number;
  estimatedAiHours: number;
  longestSessionMins: number;
  windowInterceptedLeaks: number;
  leakFreeStreakDays: number;
}

export interface VpnBetrayalsViewModel {
  visible: boolean;
  hideVpn: boolean;
  totalInterceptedLeaks: number;
  title: string;
  subtitle: string;
  summaryLine: string;
  triggers: string[];
  trustBadge: string;
  calmFooter: string;
}

const PRODUCT_NAMES: Record<string, string> = {
  claude: "Claude",
  antigravity: "Antigravity",
  chatgpt: "ChatGPT",
  gemini: "Gemini",
  cursor: "Cursor",
  codex: "Codex",
};

const ARCHETYPES: Record<AiArchetypeId, AiArchetypeInfo> = {
  night_shift: {
    id: "night_shift",
    title: "Ночная смена",
    tagline: "Главные идеи, тексты и рабочие задачи рождаются после полуночи, когда чаты и уведомления наконец стихают.",
  },
  early_bird: {
    id: "early_bird",
    title: "Ранняя пташка",
    tagline: "Разбираешь рабочие задачи, исследования и заметки на свежую голову с утра, пока остальные ещё просыпаются.",
  },
  model_juggler: {
    id: "model_juggler",
    title: "Жонглёр моделей",
    tagline: "Не привязываешься к одному сервису — под каждую задачу, текст или исследование подбираешь своего помощника.",
  },
  loyal_partner: {
    id: "loyal_partner",
    title: "Верный напарник",
    tagline: "Нашёл основной ИИ-сервис под свои проекты и держишь фокус без лишних переключений.",
  },
  steady_rhythm: {
    id: "steady_rhythm",
    title: "Ровный ритм",
    tagline: "Спокойный дневной темп для рабочих задач и проектов — без ночных авралов и резких скачков.",
  },
};

export const WEEKDAY_LABELS = ["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"] as const;

export function formatProductName(product: AiProductId): string {
  return PRODUCT_NAMES[product.toLowerCase()] ?? product;
}

export function pluralRu(n: number, one: string, few: string, many: string): string {
  const abs = Math.abs(Math.trunc(n)) % 100;
  const mod10 = abs % 10;
  if (abs >= 11 && abs <= 14) return many;
  if (mod10 === 1) return one;
  if (mod10 >= 2 && mod10 <= 4) return few;
  return many;
}

export function formatRequestsCount(count: number): string {
  const rounded = Math.max(0, Math.round(count));
  return `${rounded} ${pluralRu(rounded, "запрос", "запроса", "запросов")}`;
}

export function formatAiHours(hours?: number | null): string {
  if (typeof hours !== "number" || !Number.isFinite(hours) || hours <= 0) return "—";
  if (hours < 1) return `${Math.max(1, Math.round(hours * 60))} мин`;
  return `${Math.round(hours)} ч`;
}

export const isNightPeakHour = (hour: number | null): boolean =>
  hour !== null && Number.isFinite(hour) && (hour >= 22 || hour <= 4);

export const isEarlyBirdHour = (hour: number | null): boolean =>
  hour !== null && Number.isFinite(hour) && hour >= 5 && hour <= 9;

export function resolveAiArchetype(summary: AiRhythmSummary): AiArchetypeInfo {
  const activeProducts = summary.product_totals.filter((item) => item.hits > 0);
  const topShare = summary.product_totals[0]?.share_pct ?? 100;
  const nightHours =
    summary.night_hours_count ?? summary.hours_local.slice(0, 6).filter((hits) => hits > 0).length;

  if (isNightPeakHour(summary.peak_local_hour) || (summary.peak_local_hour === 5 && nightHours >= 2)) {
    return ARCHETYPES.night_shift;
  }
  if (isEarlyBirdHour(summary.peak_local_hour)) {
    return ARCHETYPES.early_bird;
  }
  if (activeProducts.length >= 3 && (topShare < 60 || activeProducts.length >= 4)) {
    return ARCHETYPES.model_juggler;
  }
  if (activeProducts.length >= 1 && topShare >= 70) {
    return ARCHETYPES.loyal_partner;
  }
  return ARCHETYPES.steady_rhythm;
}

export function formatPeakHour(hour: number | null): string {
  if (hour === null || !Number.isFinite(hour)) return "—";
  return `${String(Math.max(0, Math.min(23, Math.trunc(hour)))).padStart(2, "0")}:00`;
}

export function formatLongestSession(minutes?: number | null): string {
  if (typeof minutes !== "number" || !Number.isFinite(minutes) || minutes <= 0) {
    return "—";
  }
  const rounded = Math.round(minutes);
  const hours = Math.floor(rounded / 60);
  const rem = rounded % 60;
  if (hours > 0 && rem > 0) return `${hours}ч ${rem}м`;
  if (hours > 0) return `${hours}ч`;
  return `${rounded} мин`;
}

export function buildAiRhythmViewModel(summary: AiRhythmSummary, hideVpn: boolean): AiRhythmViewModel {
  const windowDays: 7 | 30 = summary.window_days >= 20 ? 30 : 7;
  const windowLabel = windowDays === 30 ? "за 30 дней" : "за 7 дней";
  const archetype = resolveAiArchetype(summary);
  const activeDays = Math.max(0, summary.active_days ?? 0);
  const hasData = summary.total_ai_hits > 0 || activeDays > 0;
  const isFirstSession = summary.is_first_session;
  const sessionBadge = isFirstSession ? (activeDays <= 1 ? "Первая сессия" : "Первые шаги") : null;

  const products: AiProductBalanceItem[] = summary.product_totals
    .filter((item) => item.hits > 0)
    .slice(0, 4)
    .map((item) => ({
      product: item.product,
      name: formatProductName(item.product),
      hits: item.hits,
      sharePct: item.share_pct,
    }));

  const stackNames = summary.top_stack.map(formatProductName);
  const stackLine = stackNames.length > 0 ? stackNames.join(" + ") : "Пока без связки";

  const nightHoursCount = Math.max(
    0,
    summary.night_hours_count ?? summary.hours_local.slice(0, 6).filter((hits) => hits > 0).length,
  );
  const peakHint = !hasData
    ? "Появится после сессии"
    : nightHoursCount > 0
      ? `${nightHoursCount} ${pluralRu(nightHoursCount, "ночной час", "ночных часа", "ночных часов")} после 00:00`
      : isEarlyBirdHour(summary.peak_local_hour)
        ? "Утренний фокус"
        : "Дневной поток";

  const longestMins = summary.longest_session_mins ?? 0;
  const sessionValue = formatLongestSession(longestMins);
  const sessionHint = longestMins > 0 ? "Непрерывный поток" : "Замер появится после сессии";

  const streakDays = Math.max(0, summary.leak_free_streak_days ?? 0);
  const totalHits = Math.max(0, summary.total_ai_hits ?? 0);
  const consistencyMetric: AiRhythmMetric = hideVpn
    ? {
        id: "consistency",
        label: "Активных дней",
        value: `${activeDays} из ${windowDays}`,
        hint: totalHits > 0 ? `${totalHits} ${pluralRu(totalHits, "сессия", "сессии", "сессий")} в ИИ` : "Данные собираются",
      }
    : {
        id: "consistency",
        label: "Дней без сбоев",
        value: `${streakDays} ${pluralRu(streakDays, "день", "дня", "дней")}`,
        hint: activeDays > 0 ? `${activeDays} из ${windowDays} активных дн.` : "Ровная связь",
      };

  const title = windowDays === 30 ? "Твой месяц в ИИ" : "Твоя неделя в ИИ";
  const subtitle = isFirstSession
    ? "Первый заход — уже собираем твой ритм в нейронках"
    : `Ритм работы и баланс инструментов ${windowLabel}`;

  const calmProtectionLine = hideVpn
    ? `Локальный ритм ${windowLabel}`
    : `Локальный ритм ${windowLabel} · без сбоев сети`;

  const weekdayActivity = Array.from({ length: 7 }, (_, idx) => Math.max(0, summary.weekday_hits?.[idx] ?? 0));
  let peakWeekday: number | null = null;
  let peakWeekdayHits = 0;
  weekdayActivity.forEach((hits, idx) => {
    if (hits > peakWeekdayHits) {
      peakWeekdayHits = hits;
      peakWeekday = idx;
    }
  });

  return {
    windowDays,
    windowLabel,
    title,
    subtitle,
    isFirstSession,
    sessionBadge,
    hasData,
    hideVpn,
    archetype,
    stackLine,
    metrics: [
      { id: "peak", label: "Пик ритма", value: formatPeakHour(summary.peak_local_hour), hint: peakHint },
      { id: "session", label: "Самая длинная сессия", value: sessionValue, hint: sessionHint },
      consistencyMetric,
    ],
    products,
    calmProtectionLine,
    hourlyActivity: Array.from({ length: 24 }, (_, idx) => summary.hours_local[idx] ?? 0),
    peakHour: summary.peak_local_hour,
    weekdayActivity,
    peakWeekday,
    totalAiHits: totalHits,
    estimatedAiHours: Math.max(0, summary.estimated_ai_hours ?? 0),
    longestSessionMins: Math.max(0, longestMins),
    windowInterceptedLeaks: Math.max(0, summary.window_intercepted_leaks ?? 0),
    leakFreeStreakDays: streakDays,
  };
}

export function buildVpnBetrayalsViewModel(summary: AiRhythmSummary, hideVpn: boolean): VpnBetrayalsViewModel {
  const total = Math.max(0, summary.total_intercepted_leaks);
  const visible = total >= 2;
  const streak = Math.max(0, summary.leak_free_streak_days);
  const timesWord = pluralRu(total, "раз", "раза", "раз");
  const streakWord = pluralRu(streak, "день", "дня", "дней");

  const trustBadge = hideVpn
    ? `${streak} ${streakWord} ровной работы`
    : `${streak} ${streakWord} без единого сбоя`;

  if (hideVpn) {
    return {
      visible,
      hideVpn,
      totalInterceptedLeaks: total,
      title: "Спасённые сессии",
      subtitle: "Сколько раз автопауза не дала работе слететь",
      summaryLine: `За время работы защита ${total} ${timesWord} подхватила сессию в последний момент — ничего не слетело.`,
      triggers: [
        "Ноутбук проснулся, сеть моргнула — поставил запрос на паузу до возврата связи",
        "Отсёк случайную лишнюю вкладку в браузере, чтобы не сбить рабочую сессию",
      ],
      trustBadge,
      calmFooter: "Ни одного вылета — всё ровно.",
    };
  }

  return {
    visible,
    hideVpn,
    totalInterceptedLeaks: total,
    title: "Предательства моего VPN",
    subtitle: "Сколько раз VPN подводил в работе, а Застава успела прикрыть",
    summaryLine: `Пока работал, мой VPN отваливался ${total} ${timesWord}. Застава поймала все ${total} — домашний IP не ушёл в сеть.`,
    triggers: [
      "Открыл крышку Mac: Wi-Fi проснулся раньше VPN — Застава тормознула запрос",
      "Забыл закрыть Авито/Озон рядом с Клодом — вкладка не спалила реальный регион",
    ],
    trustBadge,
    calmFooter: "Домашний IP ни разу не ушёл наружу — акк не спалился.",
  };
}
