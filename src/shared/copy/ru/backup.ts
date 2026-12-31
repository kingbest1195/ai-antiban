/** Строки экрана «Бэкап». */
import { isWindowsPlatform } from "../../lib/platform";

export const backup = {
  archive: {
    section: "Архив Claude",
    title: "Резервная копия данных",
    text: "Соберёт проекты, историю диалогов и память Claude в один архив на рабочем столе. Так контекст можно перенести на другой аккаунт или компьютер.",
    rescan: "Пересканировать данные",
    stats: {
      projects: "проектов",
      sessions: "сессий",
      memory: "Память Claude",
      memoryCount: (n: number) => {
        const m10 = n % 10;
        const m100 = n % 100;
        const word = m10 === 1 && m100 !== 11 ? "файл" : m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14) ? "файла" : "файлов";
        return `${n} ${word}`;
      },
      size: "МБ данных",
    },
    folder: "Папка с данными",
    save: "Сохранить архив",
    saving: "Сохраняем архив…",
    exportProgress: "Собираем проекты и сессии в архив",
    copyPrompt: "Скопировать промпт переноса",
    copiedPrompt: "Промпт скопирован",
    resultTitle: "Архив сохранён на рабочем столе",
    resultText: "Файл лежит по этому пути:",
    emptyTitle: "Claude не найден",
    emptyText: "Папка с данными Claude не нашлась. Запустите Claude Code или Claude Desktop хотя бы раз, затем пересканируйте.",
    emptyAction: "Пересканировать данные",
    loading: "Ищем данные Claude…",
  },
  cache: {
    section: "Локальные данные",
    title: "Следы устройства и локальные данные",
    text: "Удаляет только локальные файлы входа (cookies), кэш сессий и локальный идентификатор устройства. Серверный ID организации и статус оплаты хранятся у провайдера и с диска не сбрасываются. Приложение попросит войти заново.",
    claude: "Claude Desktop",
    chatgpt: "ChatGPT Desktop",
    clean: "Очистить локальные данные",
    cleaning: "Очищаем…",
    confirmTitle: (client: string) => `Очистить локальные данные ${client}?`,
    confirmText:
      "Будут удалены локальные файлы входа, кэш сессий и локальный идентификатор устройства; серверный ID организации при этом не меняется. Это нельзя отменить, придётся войти заново.",
    confirmAction: "Очистить локальные данные",
    notFoundTitle: (client: string) => `Данные ${client} не найдены`,
    notFoundText: (client: string) =>
      `Папка локальных данных ${client} не обнаружена — следы устройства, cookies и идентификатор уже отсутствуют.`,
    alreadyCleanTitle: (client: string) => `Локальные данные ${client} уже очищены`,
    alreadyCleanText: (client: string) =>
      `Новых локальных cookies, сессий и записей устройства для ${client} не найдено.`,
    lockedTitle: (client: string) => `${client} всё ещё открыт`,
    lockedText: (client: string, lockedTargets: string[], removedCount: number) => {
      const preview = lockedTargets.slice(0, 3).join(", ");
      const tail = lockedTargets.length > 3 ? ` и ещё ${lockedTargets.length - 3}` : "";
      const removedNote = removedCount > 0 ? ` Остальных файлов удалено: ${removedCount}.` : "";
      return `Не удалось очистить занятые файлы (${preview}${tail}) — закройте ${client} полностью и повторите очистку.${removedNote}`;
    },
  },
  profiles: {
    section: "Профили Claude",
    title: "Отдельные аккаунты",
    text: "У каждого профиля свои сессии, идентификатор устройства и кэш. Блокировка одного аккаунта не затрагивает остальные.",
    scopeTitle: "Что переключает и очищает Застава",
    get scopeBadges(): readonly string[] {
      return [
        "Claude Desktop",
        isWindowsPlatform() ? "Claude Code CLI + хранилище ОС" : "Claude Code CLI + Keychain",
        "Метки устройства",
        "Браузер — через Чистую комнату",
      ];
    },
    scopeStepsTitle: "Как происходит переключение",
    get scopeSteps(): readonly string[] {
      return [
        "1) Застава сама закроет Claude Desktop и сохранит текущую сессию",
        isWindowsPlatform()
          ? "2) Переключит учётку, CLI, хранилище ОС и привязанный IP"
          : "2) Переключит учётку, CLI/Keychain и привязанный IP",
        "3) Откройте Claude заново (а браузерные аккаунты ведите в «Чистой комнате»)",
      ];
    },
    create: "Создать профиль",
    refresh: "Обновить список профилей",
    active: "Активен",
    switchTo: "Переключить",
    switching: "Переключаем…",
    boundIp: "IP",
    noIp: "IP не привязан",
    deviceId: "ID",
    keyBound: "Ключ привязан",
    keyBoundLabel: (label: string) => `Ключ: ${label}`,
    actionsLabel: (name: string) => `Действия с профилем ${name}`,
    bindIp: "Привязать текущий IP",
    bindKey: "Привязать ключ",
    changeKey: "Сменить ключ",
    unbindKey: "Отвязать ключ",
    remove: "Удалить профиль",
    emptyTitle: "Профилей пока нет",
    emptyText: "Создайте первый профиль, чтобы держать аккаунты Claude раздельно.",
    loading: "Загружаем профили…",
    confirmTitle: (name: string) => `Удалить профиль «${name}»?`,
    confirmText: "Сессии и идентификатор устройства этого профиля будут удалены. Остальные профили не изменятся.",
    confirmAction: "Удалить профиль",
    safeLogout: "Безопасный выход (смена IP / VPN)",
    safeLogoutBusy: "Выполняем безопасный выход…",
    safeLogoutModalTitle: "Безопасный выход из Claude",
    safeLogoutModalText:
      "Очистит вход и локальные cookies только в Claude Desktop и Claude Code CLI (идентификатор устройства и настройки сохранятся) и запустит 4-часовой таймер смены IP/VPN. Браузеры (включая Safari) не затрагиваются — в них нужно выйти из claude.ai вручную.",
    safeLogoutModalConfirm: "Выйти и запустить таймер",
    safeLogoutSummaryTitle: "Безопасный выход выполнен",
    safeLogoutSummaryText:
      "Вышли из Claude Desktop и Claude Code CLI. В Safari и других браузерах нужно выйти из claude.ai вручную",
    safeLogoutSummaryBrowsers: "Обнаружены открытые браузеры — проверьте выход из claude.ai в каждом:",
    safeLogoutSummaryCliCleared: "Очищены токены и кэш входа:",
    safeLogoutSummaryIdes:
      "Обнаружены открытые IDE с расширением Claude — перелогиньтесь внутри расширения (данные редактора не трогались):",
    safeLogoutSummaryCooldown: (formattedDuration: string) =>
      `4-часовой таймер смены IP (${formattedDuration}) активен — не открывайте Claude и не меняйте IP/VPN до его завершения.`,
    safeLogoutSummaryOpenClaude: "Открыть claude.ai",
    safeLogoutSummaryClose: "Закрыть",
  },
  create: {
    title: "Новый профиль",
    nameLabel: "Название профиля",
    namePlaceholder: "Например, запасной аккаунт",
    nameHelp: "Название видно только вам.",
    bindIp: "Привязать текущий IP",
    bindIpOn: (ip: string) => `Профиль будет работать с адресом ${ip}`,
    bindIpNone: "Адрес ещё не определён",
    keyTitle: "Свой ключ для профиля",
    keySub: "Необязательно: работает только для Claude (не влияет на OpenAI и Gemini).",
    keyNone: "Без отдельного ключа (общий маршрут)",
    keyNewOption: "Вставить новый ключ (zastava:// или URL)",
    keyPasteLabel: "Новый ключ для профиля",
    keyPastePlaceholder: "zastava://... или socks5://...",
    submit: "Создать профиль",
    submitting: "Создаём…",
  },
  bindKeyModal: {
    title: (name: string) => `Ключ для профиля «${name}»`,
    lead: "Привязанный ключ используется только для Claude этого профиля и не затрагивает OpenAI или Gemini.",
    sourceLabel: "Выберите сохранённый ключ или вставьте новый",
    noneOption: "Отвязать ключ (использовать общий маршрут)",
    newOption: "Вставить новый ключ (zastava:// или URL)",
    inputLabel: "Ключ (zastava://, socks5://, https://)",
    inputPlaceholder: "zastava://...",
    save: "Сохранить ключ",
    saving: "Сохраняем…",
    previewLabel: "Предпросмотр ключа",
  },
  toast: {
    ipUnknown: "Адрес не определён",
    ipUnknownText: "Сначала дождитесь завершения проверок сети.",
    switched: "Профиль Claude переключён",
    switchedText: (name: string) => `Активен профиль: ${name}`,
    switchError: "Не удалось переключить профиль",
    ipBound: "IP привязан к профилю",
    ipBoundText: (ip: string, country: string) => `Профиль работает с адресом ${ip}${country ? ` (${country})` : ""}`,
    ipBindError: "Не удалось привязать IP",
    removed: "Профиль удалён",
    removedText: (name: string) => `Профиль «${name}» удалён.`,
    removeError: "Не удалось удалить профиль",
    created: "Профиль создан",
    createdText: (name: string) => `Профиль «${name}» готов к использованию.`,
    createError: "Не удалось создать профиль",
    keyBound: "Ключ привязан к профилю",
    keyBoundText: (name: string) => `Трафик Claude в профиле «${name}» пойдёт через выбранный ключ.`,
    keyBindError: "Не удалось привязать ключ",
    unbound: "Ключ отвязан",
    unboundText: "Профиль теперь использует общее подключение.",
    unbindError: "Не удалось отвязать ключ",
    safeLogoutDone: "Безопасный выход выполнен",
    safeLogoutDoneText: (closedProcesses: number, formattedDuration: string) =>
      `Закрыто процессов: ${closedProcesses}, таймер смены IP ${formattedDuration} запущен. Не забудьте выйти из claude.ai в браузерах.`,
    safeLogoutError: "Не удалось выполнить безопасный выход",
  },
} as const;

