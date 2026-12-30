export const tunnel = {
  title: "Подключение",
  subtitle:
    "Добавьте любой ключ, подписку или прокси — отдельный Happ или VPN-клиент для ИИ больше не нужен.",
  externalVpnBadge: "Поверх вашего VPN",
  modesLabel: "Что пускать через подключение",
  modes: {
    smart_ai_tunnel: {
      title: "Покрыть только ИИ",
      badge: "Рекомендуем",
      description:
        "Claude, ChatGPT, Gemini, Cursor и терминал идут через сервер. Банки, Госуслуги и РФ-сайты идут напрямую.",
    },
    full_vpn_except_ru: {
      title: "Покрыть весь интернет",
      description:
        "Весь компьютер идёт через выбранный сервер. Банки, Госуслуги и РФ-сайты идут напрямую.",
    },
    gate: {
      badgeSigning: "Скоро",
      badgeApplications: "Нужна папка «Программы»",
      badgeProxyOnly: "Нужен VPN-ключ",
      noteSigning:
        "На macOS откроется автоматически после получения сертификата Apple — сейчас работает „Покрыть только ИИ“",
      noteApplications:
        "Переместите Заставу в папку «Программы» (/Applications), чтобы разблокировать режим",
      noteProxyOnly:
        "Работает только с VPN-ключом (VLESS). Сейчас доступен режим «Покрыть только ИИ».",
      proxyOnlyBannerTitle: "Прокси для ИИ работает через локальный шлюз/PAC",
      proxyOnlyBannerBody:
        "Он защищает браузеры и CLI. Чтобы покрыть весь интернет (включая 2ip и приложения Windows вроде Codex Desktop), добавьте VPN-ключ (VLESS).",
      trayTooltip: "Откроется автоматически после подписи Apple для macOS",
    },
  },
  channels: {
    primary: "Основной сервер",
    backup_stable: "Запасной сервер",
    manual: "Выбран вручную",
    ready: "Профиль готов",
    error: "Нужна проверка",
    inactive: "Профиль не загружен",
  },
  controls: {
    start: "Подключить",
    starting: "Подключаем…",
    stop: "Отключить",
    stopping: "Отключаем…",
    startedTitle: "Подключение активно",
    stoppedTitle: "Подключение остановлено",
    startMissingProfile:
      "Вставьте ключ, ссылку из VPN-бота или прокси в поле выше.",
    actionError: "Не удалось изменить состояние подключения. Попробуйте ещё раз.",
  },
  failover: {
    label: "При обрыве сервера",
    singleServerLabel: (name: string) =>
      `Сервер: ${name} · фиксированный IP без прыжков`,
    options: {
      manual: "Только один сервер",
      auto_fallback: "Резерв при обрыве",
    },
    descriptions: {
      manual:
        "Максимум защиты от банов: IP и страна не прыгают. При обрыве ИИ встанет на паузу.",
      auto_fallback:
        "Работает основной сервер. Запасной включится только если основной полностью упадёт.",
    },
    nodeLabel: "Выбранный сервер",
    activeNodePrefix: "Активный сервер:",
    nodeHintStopped: "Подключите профиль, чтобы выбрать сервер вручную.",
    nodeHintReserve:
      "Чтобы зафиксировать другой сервер вручную, выберите «Только один сервер».",
  },
  servers: {
    title: "Серверы профиля",
    pingBtn: "Проверить пинг",
    pingBusy: "Проверяем…",
    refreshBtn: "Обновить подписку",
    refreshBusy: "Обновляем…",
    refreshSuccessTitle: "Подписка обновлена",
    pingUnavailable: "недоступен",
    pingUnknown: "—",
    pingMs: (ms: number) => `${ms} мс`,
    backupBadge: "Резерв",
    autoFallbackClickHint:
      "Включён резерв при обрыве — выбор сервера переключит режим на «Только один сервер».",
  },
  systemTunnel: {
    badgeElevated: "Системный перехват активен",
    badgeAvailable: "Системный перехват доступен",
    macBadgeActive: "Системный режим macOS активен",
    macBadgeAvailable: "Системный режим macOS доступен",
    macApprovalHint:
      "Для системного режима нужно разовое одобрение в Системных настройках → Конфиденциальность и безопасность.",
    macGateApplicationsHint:
      "Переместите Заставу в папку «Программы», чтобы включить системный режим macOS.",
    macGateSigningHint:
      "Системный режим macOS откроется автоматически после подписи Apple Developer. Сейчас работает встроенное подключение для браузеров, ИИ-приложений и терминала.",
    uacHint:
      "Может потребоваться разрешение администратора Windows; при отказе Застава продолжит работать в режиме совместимости.",
  },
  import: {
    label: "Ключ, ссылка из VPN-бота или прокси",
    fieldLabel: "Ключ, ссылка из VPN-бота или прокси",
    placeholder: "vless://, https://…, ключ Заставы или host:port:user:pass",
    paste: "Вставить",
    submit: "Добавить",
    submitting: "Добавляем…",
    connectKey: "Подключить ключ",
    connectingKey: "Подключаем…",
    replaceKey: "Заменить ключ",
    cancelReplace: "Свернуть",
    emptyError: "Вставьте ключ, ссылку из VPN-бота или прокси в поле выше.",
    emptyPrompt: "Вставьте ключ, ссылку из VPN-бота или прокси в поле выше.",
    readyToConnectHint: "Профиль добавлен — нажмите «Подключить».",
    clipboardFallbackHint:
      "Не удалось прочитать буфер обмена — вставьте текст через ⌘V или Ctrl+V.",
    happEncryptedTitle: "Ссылка зашифрована только для приложения Happ",
    happEncryptedBody:
      "Скопируйте в вашем VPN-боте обычную ссылку (https://…) или ключ (vless://…) — либо работайте поверх уже включённого Happ.",
    happSwitchBtn: "Работать поверх моего VPN",
    happSwitchingBtn: "Переключаем…",
    proprietaryHappError:
      "Ссылка зашифрована только для приложения Happ — скопируйте в VPN-боте обычную ссылку (https://…) или ключ (vless://…).",
    genericError:
      "Не удалось распознать профиль. Проверьте ссылку или ключ и попробуйте снова.",
    outlinePrefixNote: "Маскировка от блокировок",
    activeProfilePrefix: "Профиль:",
    importedToastTitle: "Подключение добавлено",
    routeAddedToastTitle: "Маршрут добавлен",
    targetLabel: "Куда направить",
    targets: [
      { value: "all", label: "Все ИИ" },
      { value: "anthropic", label: "Claude" },
      { value: "openai", label: "ChatGPT" },
      { value: "gemini", label: "Gemini" },
      { value: "antigravity", label: "Antigravity" },
    ],
  },
  transport: {
    advancedToggle: "Для опытных",
    label: "Способ подключения",
    options: {
      auto: "Автоматический",
      pac_compat: "Режим совместимости",
    },
    compatActiveNote: "Включён режим совместимости через системный прокси.",
    tunAvailableNote:
      "Доступен расширенный системный перехват для настольных приложений.",
    localGatewayNote:
      "Работает безопасный локальный шлюз без прав администратора.",
    resetConnections: "Сбросить соединения ИИ",
    resettingConnections: "Сбрасываем…",
    resetSuccessTitle: "Соединения ИИ сброшены",
    resetSuccessBody: (count: number) =>
      count > 0
        ? `Закрыто активных соединений: ${count}. Новые запросы пойдут по актуальному маршруту.`
        : "Активных зависших соединений к ИИ не найдено.",
  },
  quarantine: {
    title: "Компонент подключения заблокирован системой",
    body:
      "Доступ к ИИ на паузе, чтобы не выдать ваш реальный IP. Защитник или антивирус заблокировал модуль — можно продолжить в режиме совместимости.",
    failClosedBadge: "Блокировка утечек активна",
    fallbackAction: "Перейти в режим совместимости",
    fallbackBusy: "Переключаем…",
    fallbackDoneTitle: "Включён режим совместимости",
    fallbackDoneBody:
      "Застава продолжает работу через безопасный системный прокси.",
  },
  errorSurface: {
    title: "Не удалось запустить подключение",
    body:
      "Доступ к ИИ на паузе, чтобы не выдать ваш реальный IP. Вы можете перейти в режим совместимости.",
  },
  support: {
    toggle: "Детали для поддержки",
    backendLabel: "Активный режим",
    sourceLabel: "Тип источника",
    protocolsLabel: "Состав профиля",
    activeNodeLabel: "Активный сервер",
    portLabel: "Локальный порт",
    gateLabel: "Статус подписи",
    errorLabel: "Сообщение ядра",
  },
} as const;
