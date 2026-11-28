import type { AiProductId, AiRhythmSummary } from "../../utils/api/aiDna";

export type AiArchetypeId =
  | "night_strategist"
  | "claude_editor"
  | "limit_hunter"
  | "multi_model_maniac";

export interface AiArchetypeInfo {
  id: AiArchetypeId;
  title: string;
  tagline: string;
}

export interface AiRhythmMetric {
  id: "stack" | "peak_hour" | "streak" | "shields";
  label: string;
  value: string;
  hint: string;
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
  /** Ровно 4 сочные метрики (80% про AI-ритм и связку). */
  metrics: [AiRhythmMetric, AiRhythmMetric, AiRhythmMetric, AiRhythmMetric];
  calmProtectionLine: string;
  hourlyActivity: number[];
  peakHour: number | null;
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
  night_strategist: {
    id: "night_strategist",
    title: "Ночной стратег",
    tagline: "Главные идеи, тексты и решения рождаются после заката, когда шум наконец стихает.",
  },
  claude_editor: {
    id: "claude_editor",
    title: "Монтажёр с Клодом",
    tagline: "Держишь Claude как главного соавтора: сценарии, правки и смыслы без лишней суеты.",
  },
  limit_hunter: {
    id: "limit_hunter",
    title: "Охотник за лимитами",
    tagline: "Выжимаешь максимум из каждой подписки и точно знаешь цену каждого запроса.",
  },
  multi_model_maniac: {
    id: "multi_model_maniac",
    title: "Мульти-модельный маньяк",
    tagline: "Переключаешься между нейросетями быстрее, чем остывает кофе — под каждую задачу свой движок.",
  },
};

export function formatProductName(product: AiProductId): string {
  return PRODUCT_NAMES[product.toLowerCase()] ?? product;
}

function pluralRu(n: number, one: string, few: string, many: string): string {
  const abs = Math.abs(Math.trunc(n)) % 100;
  const mod10 = abs % 10;
  if (abs >= 11 && abs <= 14) return many;
  if (mod10 === 1) return one;
  if (mod10 >= 2 && mod10 <= 4) return few;
  return many;
}

const isNightHour = (hour: number | null): boolean =>
  hour !== null && Number.isFinite(hour) && (hour >= 22 || hour <= 5);

export function resolveAiArchetype(summary: AiRhythmSummary): AiArchetypeInfo {
  const activeProducts = summary.product_totals.filter((item) => item.hits > 0);
  const topShare = summary.product_totals[0]?.share_pct ?? 100;

  if (activeProducts.length >= 3 && (topShare < 60 || activeProducts.length >= 4)) {
    return ARCHETYPES.multi_model_maniac;
  }
  if (isNightHour(summary.peak_local_hour)) return ARCHETYPES.night_strategist;
  if (summary.top_product?.toLowerCase() === "claude") return ARCHETYPES.claude_editor;
  return ARCHETYPES.limit_hunter;
}

function formatPeakHour(hour: number | null): string {
  if (hour === null || !Number.isFinite(hour)) return "—";
  return `${String(Math.max(0, Math.min(23, Math.trunc(hour)))).padStart(2, "0")}:00`;
}

function formatEstimatedHours(hours: number): string {
  const rounded = Math.max(0, Math.round(hours));
  return rounded === 0 && hours > 0 ? "< 1 ч в ИИ" : `≈ ${rounded} ч в ИИ`;
}

export function buildAiRhythmViewModel(summary: AiRhythmSummary, hideVpn: boolean): AiRhythmViewModel {
  const windowDays: 7 | 30 = summary.window_days >= 20 ? 30 : 7;
  const windowLabel = windowDays === 30 ? "за 30 дней" : "за 7 дней";
  const archetype = resolveAiArchetype(summary);
  const hasData = summary.total_ai_hits > 0 || summary.active_days > 0;
  const isFirstSession = summary.is_first_session;
  const sessionBadge = isFirstSession ? (summary.active_days <= 1 ? "Первая сессия" : "Первые шаги") : null;

  const stackNames = summary.top_stack.map(formatProductName);
  const stackLine = stackNames.length > 0 ? stackNames.join(" + ") : "Пока без связки";
  const topProductName = summary.top_product ? formatProductName(summary.top_product) : "Собирается";
  const stackHint = stackNames.length > 1
    ? `Связка: ${stackLine}`
    : summary.product_totals[0]
      ? `Доля в ритме: ${summary.product_totals[0].share_pct}%`
      : "Открой Claude, Gemini или ChatGPT";

  const peakLabel = isNightHour(summary.peak_local_hour) ? "Пиковый ночной час" : "Пиковый час в ИИ";
  const hoursHint = hasData ? `${formatEstimatedHours(summary.estimated_ai_hours)} ${windowLabel}` : "Данные появятся после сессии";

  const streakDays = Math.max(0, summary.leak_free_streak_days);
  const payments = Math.max(0, summary.payments_without_kyc);
  const streakValue = `${streakDays} ${pluralRu(streakDays, "день", "дня", "дней")}`;
  const streakHint = payments > 0
    ? `${payments} ${pluralRu(payments, "оплата", "оплаты", "оплат")} без проверки и бана`
    : "Тихо, без проверок";

  const winLeaks = Math.max(0, summary.window_intercepted_leaks);
  const totalLeaks = Math.max(0, summary.total_intercepted_leaks);
  const metric4: AiRhythmMetric = hideVpn
    ? {
        id: "shields",
        label: "Поймано сбоев",
        value: String(winLeaks),
        hint: winLeaks > 0 ? "Тормознул в фоне — сессия цела" : "Сеть не подводила",
      }
    : {
        id: "shields",
        label: "Поймано отвалов VPN",
        value: String(winLeaks),
        hint: winLeaks > 0
          ? (totalLeaks > winLeaks ? `Всего спасено: ${totalLeaks}` : "Домашний IP не засветился")
          : "VPN не отваливался",
      };

  const title = windowDays === 30 ? "Твой месяц в ИИ" : "Твоя неделя в ИИ";
  const subtitle = hideVpn
    ? (isFirstSession ? "Первый заход — уже собираем твой ритм в нейронках" : `Когда ты в потоке и какие модели в связке ${windowLabel}`)
    : (isFirstSession ? "Первый заход — ритм в нейронках и страховка от вылетов VPN" : `Твой AI-ритм и сколько раз не подвёл VPN ${windowLabel}`);

  const calmProtectionLine = hideVpn
    ? "Застава страхует в фоне — сессия не рвётся, лишних проверок нет."
    : "Застава на страже: при отвале VPN домашний IP не утечёт, работа идёт без банов.";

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
      { id: "stack", label: "Топ-модель и связка", value: topProductName, hint: stackHint },
      { id: "peak_hour", label: peakLabel, value: formatPeakHour(summary.peak_local_hour), hint: hoursHint },
      { id: "streak", label: "Дней без проверок", value: streakValue, hint: streakHint },
      metric4,
    ],
    calmProtectionLine,
    hourlyActivity: Array.from({ length: 24 }, (_, idx) => summary.hours_local[idx] ?? 0),
    peakHour: summary.peak_local_hour,
  };
}

export function buildVpnBetrayalsViewModel(summary: AiRhythmSummary, hideVpn: boolean): VpnBetrayalsViewModel {
  const total = Math.max(0, summary.total_intercepted_leaks);
  const visible = total >= 2;
  const streak = Math.max(0, summary.leak_free_streak_days);
  const payments = Math.max(0, summary.payments_without_kyc);
  const timesWord = pluralRu(total, "раз", "раза", "раз");
  const streakWord = pluralRu(streak, "день", "дня", "дней");

  const trustBadge = payments > 0
    ? `${streak} ${streakWord} · ${payments} ${pluralRu(payments, "оплата", "оплаты", "оплат")} без паспорта и бана`
    : `${streak} ${streakWord} без проверки паспорта`;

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
      calmFooter: "Ни одного вылета и лишней проверки — всё ровно.",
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
