import { browserListSummary } from "../../lib/platform";

export const providers = {
  anthropic: { name: "Claude", domains: "claude.ai · api.anthropic.com" },
  openai: { name: "ChatGPT", domains: "chatgpt.com · openai.com · vscode.dev" },
  gemini: { name: "Gemini", domains: "gemini.google.com · aistudio" },
  antigravity: { name: "Antigravity", domains: "antigravity.google · cloudcode-pa" },
} as const;

export const overview = {
  sectionServices: "Сервисы ИИ",
  sectionProtected: "Под защитой",
  sectionToday: "Сегодня",
  verdict: {
    ok: "Можно работать",
    attention: "Есть замечания",
    paused: "ИИ на паузе",
    stopped: "Доступ к ИИ остановлен",
    frozen: "ИИ на паузе",
    off: "Защита выключена",
    partial: "Проверено частично",
    checking: "Проверяем подключение…",
    routeUnavailable: "Маршрут недоступен",
    /** Шлюз запускается в фоне: защита ещё не включена, вывода нет. */
    starting: "Запускаем защиту…",
  },
  /** Пока данных нет: не «Опасно» и не «Защищены», а ожидание. */
  checking: {
    title: "Проверяем сеть и защиту…",
    startingTitle: "Запускаем защиту…",
    text: "Это займёт несколько секунд. Пока проверка не закончилась, вывода нет.",
    startingText: "Включаем защиту и проверяем сеть. Это займёт несколько секунд.",
    progress: (done: number, total: number) => `Проверено ${done} из ${total}`,
  },
  facts: {
    checks: (passed: number, total: number, word: string) => `${passed} из ${total} ${word}`,
    /** Часть проверок не выполнена: «9 из 13 · 3 не удалось проверить». */
    checksPartial: (passed: number, total: number, unknown: number) =>
      `${passed} из ${total} · ${unknown} не удалось проверить`,
    pinned: "IP закреплён",
    pinChanged: "IP сменился",
    key: "VPN Заставы",
  },
  guard: {
    title: "Защита",
    /** Тумблер недоступен, пока защита запускается. */
    startingText: "Включаем защиту…",
    onText: "Запросы к ИИ идут только через чистый IP",
    offText: "Запросы к ИИ идут напрямую, без защиты",
    label: "Защита",
  },
  ipMenu: {
    label: "Действия с IP",
    copy: "Скопировать IP",
    pin: "Закрепить текущий IP",
    unpin: "Открепить IP",
    strictOn: "Включить строгий режим",
    strictOff: "Выключить строгий режим",
    strictBadge: "Строгий",
    strictBadgeTitle: "Строгий режим закреплённого IP включён",
    copied: "Скопировано",
    copyHint: "нажмите, чтобы скопировать",
  },
  service: {
    session: "Разрешён для текущего IP (исключение в Настройках)",
    sessionOnly: "Разрешён только для текущей сессии",
    pinnedTravel: "Доступен (закреплённый IP)",
    review: "Подробности — в «Проверках»",
    warnBadge: "Есть замечания",
    warnNote: "Есть замечания — сервис работает и не заблокирован",
    blocked: "Запросы удерживаются шлюзом",
    unblock: "Снять блок",
    unblockHint: "Проверим текущий адрес и снимем блокировку",
    allow: "Разрешить на сессию",
    detailLabel: "Подробности по сервису",
    fix: "Что исправить",
    forceAllow: "Разрешить принудительно",
    forceHint: "Откроет доступ только на эту сессию; постоянное исключение сохраняется отдельно (управляется в Настройках)",
    acceptWarn: "Принять замечание",
    warnAllowHint: "Сервис уже работает и не заблокирован. Нажмите, чтобы скрыть предупреждение на эту сессию.",
    noReason: "Подробности — в «Проверках».",
    confirm: {
      title: (name: string) => `Разрешить ${name} принудительно?`,
      text: (name: string) =>
        `Запросы к ${name} пойдут без проверки, реальный IP может раскрыться. По умолчанию доступ откроется только на эту сессию; постоянное исключение сохраняется отдельно (управляется в Настройках).`,
      persistLabel: "Запомнить постоянное исключение для этого IP (управляется в Настройках)",
      action: "Разрешить без проверки",
    },
    missing: "Данных пока нет",
    checking: "Проверяем…",
    monitoringDisabled: "Мониторинг отключён",
    monitoringDisabledNote: "Перехват, проверки и уведомления отключены в Настройках",
    unprotected: "Без защиты",
    unprotectedNote: "Защита выключена — запросы к ИИ идут напрямую, минуя Заставу.",
    stopped: "Остановлен",
  },
  linkedProxy: {
    label: "Общий системный прокси · переключаются вместе",
    tooltipTitle: "Браузеры и десктопные приложения",
    tooltipText:
      "Оба пункта используют общий системный прокси Заставы. Переключение любого из них включает или выключает защиту сразу для браузеров и десктопных приложений (а при выключении снимает и защиту редакторов и терминала).",
  },
  browsers: { title: "Браузеры", sub: browserListSummary() },
  desktopApps: { title: "Десктопные приложения", sub: "Claude Desktop, ChatGPT Desktop" },
  editors: { title: "Редакторы и терминал", sub: "Antigravity, Cursor, VS Code, Windsurf, Claude Code, Gemini CLI, OpenCode" },
  stats: {
    requests: "запросов к ИИ проверено",
    leaks: "утечек остановлено",
    direct: "обычных — напрямую",
  },
  events: {
    open: "Открыть ленту событий",
    title: "Лента событий шлюза",
    tunnels: (n: number) => `Активных туннелей ИИ: ${n}`,
    last: "Последний запрос",
    waiting: "Ждём первых запросов к Claude, ChatGPT и Gemini.",
    close: "Закрыть",
    copyLog: "Скопировать лог",
    copiedLog: "Лог скопирован",
    copyLogError: "Не удалось скопировать",
    emptyFiltered: "Событий по выбранному фильтру пока нет.",
    filters: {
      all: "Все",
      failures: "Сбои",
      protected: "Защищено",
      direct: "Напрямую",
    },
    statsCards: {
      protected: "Защищено",
      failures: "Остановлено",
      direct: "Напрямую",
    },
  },
  actions: {
    crashTest: "Тест обрыва VPN",
    stopNetwork: "Остановить ИИ",
    resumeNetwork: "Возобновить",
    stopTooltipTitle: "Аварийная остановка ИИ",
    stopTooltipText:
      "Мгновенно блокирует запросы к Claude, ChatGPT и Gemini через шлюз Заставы (например, если вы не уверены в VPN). Работает при включённой защите.",
    resumeTooltipTitle: "Сеть ИИ остановлена",
    resumeTooltipText: "Все запросы к Claude, ChatGPT и Gemini заморожены. Нажмите «Возобновить сеть», чтобы снова их пропускать.",
  },
  banner: {
    openChecks: "Открыть проверки",
    stopped: {
      title: "Запросы к ИИ удерживаются",
      text: "Найден небезопасный адрес или утечка. Подробности — в разделе «Проверки и гайды».",
    },
    frozen: {
      title: "ИИ на паузе",
      text: "Все запросы к Claude, ChatGPT и Gemini на паузе, пока вы не нажмёте «Возобновить».",
    },
    leak: {
      title: "Возможна утечка адреса",
      text: "Часть трафика может идти мимо защиты. Подробности — в разделе «Проверки и гайды».",
    },
    timezone: {
      title: "Часовой пояс не совпадает со страной IP",
      cliOnlyTitle: "Часовой пояс системы отличается от IP",
      text: "Это повышает риск дополнительных проверок у ИИ-сервисов.",
      cliOnlyText:
        "Редакторы и терминал уже синхронизированы, но браузеры и Claude Desktop по-прежнему видят часовой пояс системы.",
      restartHint: "Перезапустите браузер и Claude Desktop, чтобы они применили новый часовой пояс.",
      syncedBannerTitle: "Часовой пояс системы синхронизирован",
      syncedBannerText: (orig: string | null, target: string | null) =>
        orig && target
          ? `Пояс системы изменён (${orig} -> ${target}). Перезапустите браузер и Claude Desktop, чтобы они применили новый часовой пояс.`
          : "Перезапустите браузер и Claude Desktop, чтобы они применили новый часовой пояс.",
      syncOs: "Синхронизировать пояс системы",
      syncingOs: "Синхронизируем…",
      restoreOs: "Вернуть пояс системы",
      action: "Настроить часовой пояс",
    },
    review: {
      title: "У адреса есть замечания",
      text: "Доступ к ИИ открыт, но сервис может запросить дополнительную проверку. Подробности — в разделе «Проверки и гайды».",
    },
    incomplete: {
      title: "Проверено частично",
      text: "Часть проверок не удалось выполнить. Это не значит, что всё хорошо: повторите проверку.",
      action: "Повторить проверку",
    },
    update: {
      title: (version: string) => `Доступно обновление v${version}`,
      text: "Новая версия Заставы готова к установке.",
      action: "Что нового",
    },
    expiringKey: {
      titleSoon: "Срок VPN Заставы заканчивается",
      titleExpired: "Срок VPN Заставы истёк",
      trialTitleSoon: "Пробный ключ заканчивается",
      trialTitleExpired: "Пробный ключ истёк",
      text: (label: string, remaining: string) =>
        `Ключ «${label}» (${remaining}). Продлите его в @zastava_app_bot, чтобы ИИ-сервисы не остановились.`,
      trialText: (label: string, remaining: string) =>
        `Ключ «${label}» (${remaining}). Если уже прогреваете аккаунт на этом IP — не меняйте адрес, чтобы не попасть на верификацию/бан.`,
      renew: "Продлить",
      getPermanent: "Оформить постоянный",
      keepIp: "🔒 Оставить этот IP",
      keepIpRenew: "🔒 Оставить этот IP (продлить)",
      refreshSub: "Обновить статус",
      refreshingSub: "Обновляем…",
      openConnect: "Маршруты",
    },
    cooldown: {
      title: "Пауза смены сети активна",
      text: (countdown: string) =>
        `Осталось ${countdown}. Не открывайте Claude до окончания таймера, чтобы избежать лишней проверки при смене IP/VPN.`,
      clear: "Сбросить таймер",
      clearing: "Сбрасываем…",
      clearedTitle: "Таймер смены IP сброшен",
      clearedText: "Ограничение после безопасного выхода снято вручную.",
      clearError: "Не удалось сбросить таймер",
    },
  },
  error: {
    title: "Нет связи с сетью",
    text: "Не удалось проверить соединение. Проверьте интернет и VPN, затем повторите.",
    action: "Перепроверить",
  },
} as const;
