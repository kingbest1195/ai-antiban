/** Промо-параметры ключа Заставы. */
export const PROMO_COPY = {
  keyPriceLabel: "769 ₽/мес · 1 949 ₽ за 3 мес",
  keyIssuanceTime: "Ключ выдаётся за 1 минуту",
  salesOrientation: "Без настройки за 1 мин — «VPN Заставы». Свой сервер по инструкции — «VPS» ниже.",
  keyBenefits: [
    "Выделенный статический IP с высоким доверием (один и тот же адрес)",
    "Только трафик ИИ — остальные сайты идут как обычно (напрямую или через ваш VPN)",
    "Готовый ключ zastava:// без настройки сервера",
  ],
  salesServerBenefits: [
    "Полный контроль над собственным VPS",
    "Оплата картой РФ или СБП от 190 ₽/мес",
    "Пошаговая инструкция занимает 15 минут",
  ],
} as const;

/** Экран «Подключение»: свой VPN, ключ Заставы, маршруты. */
export const connect = {
  vpn: {
    title: "Свой сервер (VPS) за 15 минут",
    text: "Личный сервер с IP, которым никто больше не пользуется. Оплата картой РФ или СБП.",
    open: "Открыть инструкцию",
    hostings: {
      hostvds: "Зарубежный VPS (NL, US, FI) · СБП и карты РФ · от 190 ₽/мес",
      vultr: "Нидерланды, Германия, США · от 5 $ в месяц",
      timeweb: "РФ-узел для Каскада (СБП и «Мир» · от ~330 ₽/мес)",
    },
  },
  key: {
    title: "VPN Заставы",
    listTitle: "Мои серверы и прокси",
    listSubtitle:
      "Добавленные ключи VPN Заставы и сторонние прокси. Обычные сайты и банки идут напрямую.",
    routeTypes: {
      vpn: "VPN Заставы",
      aiProxy: "Прокси для ИИ",
      thirdPartyProxy: "Сторонний прокси",
    },
    text: "Выбранный ИИ-трафик пойдёт через выделенный IP, а обычные сайты и остальные программы — через ваш VPN или напрямую, без замедления.",
    fieldLabel: "Ключ или адрес прокси",
    placeholder: "zastava://… или host:port:user:pass",
    caption:
      "Поддерживаются zastava://, socks5://host:port:user:pass, host:port:user:pass, user:pass@host:port, https://, http://.",
    invalidKeyFormat:
      "Неверный формат ключа или порт. Пример: zastava://… или host:port:user:pass",
    scopeLabel: "Куда применить ключ",
    scopeOptions: {
      all: "Все профили / По умолчанию",
      save_only: "Только сохранить для привязки",
    },
    connect: "Добавить ключ",
    connecting: "Подключаем…",
    get: "Получить VPN",
    renew: "Продлить",
    botRenew: "Остаток / продлить в боте",
    getPermanent: "Оформить постоянный",
    giftBadge: (remaining: string) => `Гостевой ключ · ${remaining}`,
    trialBadge: (remaining: string) => `Триал · ${remaining}`,
    tiers: {
      dedicated_isp: "Личный IP",
      isp: "Shared ISP",
      residential: "Residential",
      trial: "Триал",
    },
    refreshSub: "Обновить статус",
    refreshingSub: "Обновляем…",
    graceExtendedBadge: "Активен на сервере",
    graceExtendedHint:
      "Ключ продлён на сервере и работает. При необходимости получите свежий ключ для точной даты.",
    expiringSoon: (remaining: string) => `Истекает (${remaining})`,
    empty: "Введите ключ или адрес прокси.",
    defaultLabel: "Выделенный шлюз Заставы",
    switchLabel: "Маршрут активен",
    switchOn: "Маршрут включён",
    switchOff: "Маршрут отключён",
    exit: "Выходной адрес",
    exitUnknown: "Определяем адрес…",
    checkForIpHint: "Нажмите «Проверить» для IP",
    disconnect: "Отключить ключ",
    addedTitle: "Сохранённые маршруты",
    test: "Проверить",
    testing: "Проверяем…",
    remove: "Удалить",
    makeDefault: "Сделать основным",
    defaultBadge: "По умолчанию",
    profileBadge: "Профиль Claude",
    expires: (date: string) => `Действует до ${date}`,
    expired: "Срок действия истёк",
    unreachable: "Недоступен",
    ipMismatch: "IP не совпадает",
    latency: (ms: number) => `${ms} мс`,
    toast: {
      connected: "Ключ добавлен",
      connectedText: "Маршрут установлен по умолчанию для всех провайдеров без отдельной привязки.",
      savedOnlyText: "Маршрут сохранён. Привяжите его к профилю Claude или сервису ниже.",
      connectError: "Не удалось подключить ключ",
      on: "Маршрут включён",
      onText: "Трафик снова может идти через этот маршрут.",
      off: "Маршрут отключён",
      offText: "Маршрут временно отключён.",
      toggleError: "Не удалось переключить маршрут",
      disconnected: "Маршрут удалён",
      disconnectedText: "Настройки шлюза очищены, маршрут удалён.",
      disconnectError: "Не удалось удалить маршрут",
      testSuccess: "Маршрут доступен",
      testSuccessText: (ip: string, latency?: number | null) =>
        `Выходной IP: ${ip}${latency !== undefined && latency !== null ? ` (${latency} мс)` : ""}`,
      graceExtendedText: (ip: string, latency?: number | null) =>
        `Ключ активен на сервере, блокировка снята. Выходной IP: ${ip}${latency !== undefined && latency !== null ? ` (${latency} мс)` : ""}`,
      testError: "Ошибка проверки маршрута",
      refreshSubSuccess: "Срок действия обновлён",
      refreshSubSuccessText: (date?: string | null) =>
        date ? `Ключ действителен до ${date}.` : "Метаданные подписки обновлены.",
      refreshSubError: "Не удалось обновить статус подписки",
    },
  },
  routes: {
    title: "Разные серверы для разных ИИ",
    text: "Если нужно, чтобы Claude и ChatGPT работали из разных стран — выберите отдельный сервер для каждого.",
    direct: "Через ваш VPN",
    default: "Основной добавленный сервер",
    defaultTunnel: "Основной сервер подключения",
    services: {
      anthropic: "Claude (Anthropic)",
      openai: "ChatGPT (OpenAI)",
      gemini: "Google Gemini",
      antigravity: "Antigravity (Google)",
    },
    danglingTitle: "Маршрут недоступен",
    danglingText: "Привязанный к сервису ключ был удалён. Сервис удерживается шлюзом для безопасности.",
    profileErrorTitle: "Ошибка ключа профиля Claude",
    profileErrorText: "Ключ активного профиля Claude не прошёл проверку. Запросы удерживаются.",
    blockedCountryTitle: (service: string, country: string) =>
      `Страна ${country} заблокирована в ${service}`,
    blockedCountryText:
      "Выбранный маршрут или VPN выходит в неподдерживаемом регионе — переключите сервис на другой ключ или страну VPN.",
    directWithTunnelTitle: "Работает через ваш VPN",
    directWithTunnelText:
      "Если внешний VPN не включён, запросы этого сервиса пойдут с домашнего IP. Выберите сервер туннеля или отключите встроенный туннель.",
    resetToDirect: "Сбросить на ваш VPN",
    switchToDirect: "Переключиться на ваш VPN",
    openConnect: "Открыть подключение",
    bannerTitle: (provider: string) =>
      provider === "clean_room"
        ? "Маршрут Чистой комнаты недоступен"
        : `Маршрут для ${provider.toUpperCase()} недоступен`,
    unavailableFallback: "Подключение через выбранный маршрут остановлено для защиты IP.",
    vpnConflictGuidance:
      "Ключ Заставы конфликтует с включённым сторонним VPN — отключите внешний VPN или переключите режим",
    disableModal: {
      title: (label: string) => `Отключить маршрут «${label}»?`,
      text: (targets: string) =>
        `Сейчас через этот маршрут работают: ${targets}. Если просто остановить маршрут, запросы к ИИ будут заблокированы до включения защиты.`,
      profileNote:
        "Маршрут также привязан к активному профилю Claude. Для перехода на ваш VPN потребуется отдельное подтверждение защиты от смешивания аккаунтов.",
      switchToDirect: "Отключить и перейти на ваш VPN",
      stopAndBlock: "Остановить маршрут",
      stopAndBlockHint: "ИИ-сервисы будут заблокированы без маршрута",
      cancel: "Отмена",
      busy: "Применяем…",
      toastDirectTitle: "Переключено на ваш VPN",
      toastDirectText: "Маршрут отключён, привязки переведены на текущее подключение устройства.",
    },
    profileResetModal: {
      title: "Сбросить ключ профиля Claude на ваш VPN?",
      text: "Этот маршрут привязан к активному профилю Claude. При переходе на ваш VPN запросы Claude пойдут через общий IP устройства. Убедитесь, что не смешиваете разные аккаунты на одном IP, чтобы не спровоцировать цепочку блокировок.",
      confirm: "Сбросить на ваш VPN",
      cancel: "Оставить ключ профиля",
      busy: "Сбрасываем…",
    },
    toast: {
      boundSuccess: "Маршрут привязан",
      boundSuccessText: (service: string) => `Для сервиса ${service} обновлён рабочий маршрут.`,
      boundError: "Не удалось изменить привязку",
      resetSuccess: "Привязка сброшена",
      resetSuccessText: "Сервис переключён на ваш VPN.",
    },
  },
} as const;
