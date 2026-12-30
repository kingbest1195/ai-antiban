import { cmdOrCtrlShortcut } from "../../lib/platform";

/**
 * Копирайт каркаса v4 (навигация 12 разделов, шапка, палитра команд, маскот, тарифы и ссылки бота).
 * Перенесено из `design/v4-prototype/source/` и актуализировано по `spec-v4.0.0.md` (§11.2, §11.3, §11.6).
 */

export type V4SectionKey =
  | "overview"
  | "apps"
  | "claude"
  | "antigravity"
  | "connect"
  | "cleanroom"
  | "accounts"
  | "bunker"
  | "checks"
  | "settings"
  | "guides"
  | "sos";

export const V4_SECTION_TITLES: Record<V4SectionKey, string> = {
  overview: "Обзор",
  apps: "Программы",
  claude: "Claude",
  antigravity: "Antigravity",
  connect: "Подключение",
  cleanroom: "Чистая комната",
  accounts: "Аккаунты и риск",
  bunker: "Бункер",
  checks: "Проверки",
  settings: "Настройки",
  guides: "Гайды",
  sos: "Помощь при бане",
};

export const V4_NAV_LABELS: Record<V4SectionKey, string> = {
  ...V4_SECTION_TITLES,
  apps: "Программы",
};

export const V4_NAV_TIPS: Record<V4SectionKey | "search" | "support" | "github", string> = {
  overview: "всё ли сейчас в порядке",
  apps: "какие программы под защитой",
  claude: "тишина и профили Claude",
  antigravity: "вход в Antigravity из РФ",
  connect: "ваш VPN, прокси и ключи",
  cleanroom: "новый аккаунт без следов",
  accounts: "риск блокировки и следы",
  bunker: "копии чатов и правил",
  checks: "14 проверок окружения",
  settings: "поведение и система",
  guides: "где арендовать и чем оплатить",
  sos: "что делать при бане",
  search: "любое действие по слову",
  support: "Застава бесплатна, помогите ей",
  github: "исходный код и звезда",
};

export const V4_TIP_NAMES: Record<V4SectionKey | "search" | "support" | "github", string> = {
  ...V4_SECTION_TITLES,
  search: `Поиск ${cmdOrCtrlShortcut("K")}`,
  support: "Поддержать",
  github: "GitHub",
};

export const V4_SHELL_COPY = {
  brandName: "Застава",
  sidebarAria: "Разделы",
  mainNavAria: "Основные разделы",
  searchPlaceholder: "Найти действие",
  searchAria: "Найти действие или настройку",
  searchKbd: cmdOrCtrlShortcut("K"),
  searchTipTitle: `Поиск ${cmdOrCtrlShortcut("K")}`,
  searchTipText: "любое действие по слову",
  refreshBtn: "Обновить",
  refreshBusyBtn: "Проверяем…",
  bugReportBtn: "Нашли баг?",
  tourBtn: "Тур",
  tourAria: "Интерактивный тур по Заставе",
  supportBtn: "Поддержать",
  supportAria: "Поддержать проект",
  githubBtn: "GitHub",
  githubAria: "GitHub",
  freeClientFooterNote: "Застава бесплатна",
  localRuntimeNote: "Работает локально",
  compactFooterNote: "Бесплатно · локально",
  defaultVersion: "5.1.2",
  settingsFreeNoteTitle: "Застава всегда бесплатна",
  settingsFreeNoteText: "Вся защита открыта без подписок — денег за клиент не берём. Работает локально: чаты не читаются, трафик не уходит на наши серверы.",
  supportFreeNoteTitle: "Застава всегда бесплатна",
  supportFreeNoteText: "Вся защита открыта без подписок. Цель #1 (Apple Developer) собрана — сейчас открыта Цель #2: сертификат подписи Windows (15 000 ₽).",
  hints: {
    yourVpn: "Ваш VPN",
    warmup: "Прогрев",
    notConfigured: "Не настроен",
    needsAttention: "нужно внимание",
  },
} as const;

export const V4_MASCOT_COPY = {
  allProtected: "Можно работать",
  protectionOff: "Защита выключена",
  vpnDropped: "VPN пропал, держу",
  aiPaused: "Трафик к ИИ на паузе",
  scanning: "Проверяю окружение",
  oneAdvice: "Есть один совет",
  manyAdvice: (count: number) => `Есть ${count} совета`,
  ariaLabel: (says: string) => `Застава: ${says}. Открыть проверки`,
  topBadge: {
    off: "Защита выключена",
    dropped: "VPN пропал",
    paused: "ИИ на паузе",
    active: "Можно работать",
  },
} as const;

export const V4_PALETTE_COPY = {
  ariaLabel: "Найти действие",
  placeholder: "Что сделать? Например, «добавить сайт»",
  emptyText: "Ничего не нашлось. Попробуйте «сайт», «бэкап» или «часовой пояс».",
  escLabel: "Esc",
  quickActions: {
    recheck: { title: "Проверить всё ещё раз", where: "Проверки" },
    addSite: { title: "Добавить свой сайт через защиту", where: "Программы" },
    claudeSilence: { title: "Включить тишину Claude", where: "Claude" },
    proxyTariffs: { title: "Прокси для ИИ — тарифы", where: "Подключение" },
    pasteKey: { title: "Вставить ключ или прокси", where: "Подключение" },
    openSandbox: { title: "Открыть песочницу браузера", where: "Чистая комната" },
    checkCard: { title: "Проверить карту перед оплатой", where: "Чистая комната" },
    backupChats: { title: "Сделать копию чатов", where: "Бункер" },
    rentVps: { title: "Где арендовать сервер", where: "Гайды" },
    fixTimezone: { title: "Исправить часовой пояс", where: "Проверки" },
    sosBan: { title: "Claude заблокировал аккаунт", where: "Помощь" },
    checkUpdates: { title: "Проверить обновления", where: "Настройки" },
    tour: { title: "Запустить интерактивный тур", where: "Обучение" },
    bugReport: { title: "Нашли баг / отправить диагностику", where: "Поддержка" },
    support: { title: "Поддержать проект", where: "Сообщество" },
  },
} as const;

/** Актуальные тарифы, ссылки и диплинки `zastava-bot` (§11.6, v4.2.0). */
export const V4_TARIFFS_COPY = {
  botHandle: "@zastava_app_bot",
  botUrl: "https://t.me/zastava_app_bot",
  supportUrl: "https://t.me/nomadnocode",
  githubUrl: "https://github.com/kingbest1195/ai-antiban/releases/latest",
  downloadBaseUrl: "https://payment.nomadnocode.com/dl/",
  deepLinks: {
    trial72h: "https://t.me/zastava_app_bot?start=trial_72h",
    proxyIproyal: "https://t.me/zastava_app_bot?start=proxy_iproyal",
    zastavaPro: "https://t.me/zastava_app_bot?start=zastava_pro",
    antigravityUnlock: "https://t.me/zastava_app_bot?start=antigravity_unlock",
    conciergeSetup: "https://t.me/zastava_app_bot?start=concierge_setup",
    supportGoal2: "https://t.me/zastava_app_bot?start=support_goal2",
    supportGoal1: "https://t.me/zastava_app_bot?start=support_goal2",
    giftCreate: "https://t.me/zastava_app_bot?start=gift_create",
  },
  proxyForAi: {
    title: "Прокси для ИИ",
    subtitle: "Домашние IP · IP нет в спам-базах · 10–12 стран",
    bullets: [
      "Домашние IP, соседей мало или нет",
      "10–12 стран на выбор: 🇺🇸 🇳🇱 🇩🇪 🇬🇧 🇫🇮 🇸🇪 🇵🇱 🇫🇷 🇨🇦 🇸🇬 (+ 🇯🇵 🇪🇪)",
      "Сайты .ru и банки идут напрямую — экономит трафик",
      "Включается в 1 клик на Mac и Windows",
    ] as const,
    afterChoiceFootnote:
      "После выбора в боте придёт ключ — вставьте в Заставу в 1 клик (IP сохраняется при продлении, сайты .ru напрямую).",
    plans: [
      {
        id: "start",
        name: "Старт 5 ГБ",
        price: "590 ₽/мес",
        note: "Общий до 5 человек · 10–12 стран",
        hint: "Хватит на активную переписку и задачи с кодом.",
      },
      {
        id: "pro",
        name: "Оптимум 15 ГБ",
        price: "890 ₽/мес",
        note: "Общий до 3 человек · 10–12 стран",
        hint: "Оптимально для ежедневной работы в Cursor и Claude.",
      },
      {
        id: "own",
        name: "Личный IP 50 ГБ",
        price: "1 490 ₽/мес",
        note: "Личный домашний IP (только для вас, без соседей) · Zastava Pro бесплатно",
        hint: "Личный домашний IP (только для вас, без соседей · 50 ГБ, 10–12 стран) + Zastava Pro бесплатно.",
      },
      {
        id: "team",
        name: "Для команды (3–5 чел.)",
        price: "от 4 990 ₽",
        note: "3 или 5 мест × 50 ГБ · пульт в Telegram",
        hint: "Отдельный чистый IP на 50 ГБ, уведомления в Telegram и код настройки каждому: 3 места — 4 990 ₽, 5 мест — 6 990 ₽.",
      },
    ],
  },
  zastavaPro: {
    title: "Zastava Pro",
    price: "199 ₽/мес",
    priceQuarter: "490 ₽ / 3 мес",
    badge: "490 ₽ / 3 мес · 3 дня бесплатно · до 3 ПК",
    summary:
      "Полный пульт в Telegram (маршруты по ИИ, рестарт программ, бэкап), трекер прогрева 72–96 ч и тревога при обрыве VPN — даже с телефона. В «Личном домашнем IP» включён бесплатно.",
  },
  giftForFriend: {
    title: "Подарить другу 5 дней",
    ctaLabel: "Подарить 5 дней в Telegram",
    summary:
      "Друг получит 5 дней и 2 ГБ чистого прокси без карты",
  },
  conciergeSetup: {
    title: "Настройка под ключ · 4 990 ₽",
    description:
      "Созвон 45 минут с мастером под ваши задачи + 1 мес Личный домашний IP (только для вас, без соседей) + 1 мес уведомлений в Telegram + один код настройки без передачи паролей и доступа к компьютеру. Для команды: 3 места — 4 990 ₽, 5 мест — 6 990 ₽.",
  },
  supporterTiers: [
    {
      amount: 190,
      label: "190 ₽",
      title: "Кофе команде",
      reward: "+7 дн. Zastava Pro",
      compactReward: "+7 дн. Pro",
    },
    {
      amount: 490,
      label: "490 ₽",
      title: "Страж Заставы",
      reward: "Золотой плащ + 1 мес. Pro",
      compactReward: "Золотой плащ + 1 мес. Pro",
    },
    {
      amount: 990,
      label: "990 ₽",
      title: "Страж + прокси",
      reward: "Изумрудный плащ + прокси-бонус + 3 мес. Pro",
      compactReward: "Изумруд + прокси + 3 мес. Pro",
    },
    {
      amount: 2490,
      label: "2 490 ₽",
      title: "Покровитель",
      reward: "Все плащи + 2 инвайта + 6 мес. Pro",
      compactReward: "Все плащи + 2 инвайта + 6 мес. Pro",
    },
  ] as const,
  zastavaVpn: {
    title: "VPN Заставы",
    subtitle: "Для всех зарубежных сайтов · личный сервер · 9 стран · до 3 устройств",
    priceMonth: "769 ₽",
    priceQuarter: "1 949 ₽",
  },
} as const;
