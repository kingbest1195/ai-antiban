# История изменений (Changelog)

Все заметные изменения проекта **Застава** документируются в этом файле.

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
и проект придерживается [Семантического версионирования](https://semver.org/lang/ru/).

---

## [4.0.1] - 2026-12-09

Патч-релиз **Застава v4.0.1**: устранение нескрываемого прозрачного `alert-popup` (мёртвая зона на Windows и перехват фокуса «серых окон» Telegram/Finder на macOS), подавление уведомления возврата в сеть в режиме «Остановить тихо», бесшовное перетекание прелоадера обрыва VPN и анимация ухода через 5 с, мягкая тень карточки возврата, исправление вёрстки в мини-окне (`< 760px`), устранение противоречивых статусов в «Щите Antigravity» / Claude Pre-Flight / «Обзоре», отображение реального IP/страны у сторонних ключей, полная очистка идентификаторов устройства Claude (`machineID` и `.user-data-ids.*claude*`) и точечная полировка интерфейса.

### Исправлено
* **Жизненный цикл `alert-popup` и `tray-popover` (Windows и macOS):**
  * Добавлено разрешение `core:window:allow-hide` в ACL и нативная команда скрытия `hide_alert_popup_cmd` с безусловным `set_ignore_cursor_events(true)` при скрытии (и восстановлением `set_ignore_cursor_events(false)` перед показом). Это полностью устранило некликабельную прямоугольную «мёртвую зону» на Windows после закрытия карточки возврата в сеть.
  * Для `alert-popup` и `tray-popover` отключён автофокус (`focus: false`), а ресайз скрытого `tray-popover` пропускается — устранена периодическая потеря активного фокуса («серые окна» Telegram/Finder) на macOS.
* **Режим «Остановить тихо» (`AutoLockSilent`):** подавлена отправка `guard://recovered-to-trusted` и всплывающая карточка «VPN вернулся — можно работать» при включённом тихом режиме перехвата.
* **Прелоадер при обрыве VPN:**
  * При активном прелоадере `PHASE_DETECTING` готовые/ошибочные данные обновляют уже открытую карточку бесшовно через `interceptor://enriched` без сброса `popup_shown_alert_id`, повторного `show_alert_popup` и перемонтажа диалога.
  * Если проверка сети длится дольше `5` секунд, прелоадер плавно скрывается анимацией ухода (без отмены фоновой проверки сети) и при последующем завершении аудита аккуратно появляется снова с итоговыми данными.
* **Тень окна возврата в сеть:** убран жёсткий обрез прямоугольной тени (`overflow: hidden` на обёртках прозрачного окна), добавлен достаточный внутренний отступ и мягкая тень карточки.
* **Вёрстка компактного/мини-окна (`< 760px`):** исправлено сжатие текста в столбик рядом с широкими кнопками, наложение и обрезка подписей в переключателях `Segmented` (включая 4-кнопочные контролы) и вылет времени последнего бэкапа в карточке «Бункера».
* **Согласованность статусов («Щит Antigravity», Claude Pre-Flight и «Обзор»):**
  * На экране «Щит Antigravity» добавлено явное предупреждение, если фоновый агент не покрыт системным прокси, с кнопкой перехода к разделу «Программы» и быстрым переходом к блоку «Терминал».
  * Бейдж Claude Pre-Flight больше не показывает зелёный «Зелёный свет» одновременно с жёлтыми предупреждениями, а блок «Советы» на главном экране больше не выводит «Всё в порядке — Всё настроено» при наличии замечаний.
* **Очистка идентификаторов устройства Claude:** при безопасном выходе и очистке кеша `Anthropic` дополнительно удаляются `machineID` / `machineId` из `~/.claude.json` (без удаления самого файла и пользовательских настроек) и регулярные файлы `.user-data-ids.*claude*` в родительских директориях `Claude` (macOS, Windows Classic и Windows MSIX); уточнён текст настройки телеметрии («8 параметров»).
* **Точечные улучшения интерфейса:** для сторонних ключей отображается определённый после проверки выходной IP и страна (а до проверки — порт и маска логина), убрана дублирующая кнопка `⌘K` из шапки для предотвращения обрезки заголовка, убраны дублирующая строка маршрута и неактивная серая кнопка на невыбранных профилях «Чистой комнаты», а также уточнён цвет радара «Браузеры» и подсказка истории IP.

---

## [4.0.0] - 2026-12-08

Мажорный релиз **Застава v4.0.0**: новая дизайн-система **Calm Workstation** (12 экранов, компактный сайдбар, живой маскот, командная палитра `⌘K`, поповер трея со временем маршрута), отключение телеметрии Claude в 1 клик (`Safe` / `Strict`, Zero-MITM сетевой щит), 5-векторный **«Щит Antigravity»** с двусторонним телепортом контекста (`[REDACTED]`) и ZIP-экспортом Бункера, быстрый **«Pre-Flight»** за ~2.8 с с автофиксом и откатом, 100% спокойные русские сообщения об ошибках с анти-спамом тостов, мгновенный прелоадер при реальном обрыве VPN и спокойное 4-секундное уведомление при возврате в доверенную сеть, честная локальная статистика «Твоя неделя в ИИ», возвращённые копируемые команды в Гайдах, модель **Clean Room 1:1** с антиколлизией, выделение `Perplexity` из `Anthropic`, устойчивость ядра поверх сторонних VPN и нативный `Zero-LOLBin` на Windows.

### Добавлено
* **Дизайн-система v4 Calm Workstation (12 экранов):**
  * Обновлено главное окно (`960×640`) с адаптивным сайдбаром, который на ширине `< 760px` сворачивается в компактную панель иконок (`60px`), разделением дерева «Программы» (`Claude`, `Antigravity`), полноценным экраном «Настройки», командной палитрой `⌘K` и защитой выключения защиты в 2 клика.
  * Добавлен живой маскот с 9 реакциями и контекстными подсказками, а также интерактивный поповер системного трея (`tray-popover`, добавлен в `capabilities/default.json`) с отображением реального времени маршрута.
  * Возвращены копируемые команды (часовой пояс, терминал, системные настройки) в разделе «Гайды».
* **«Тишина телеметрии Claude» в 1 клик:**
  * Режим по умолчанию **«Безопасная тишина» (`Safe`)** отключает crash-репорты, опросники, `/feedback`, `/bug` и OpenTelemetry-экспорт в `~/.claude/settings.json` и окружении без поломки Remote Control, вкладки Code в Claude Desktop и 1-часового Prompt Cache TTL; опциональный режим **`Strict`** дополнительно выключает метрики и фиче-флаги с честным предупреждением.
  * Добавлен локальный журнал `claude_telemetry_journal.json` с проверкой живых процессов (`Protected` / требуется перезапуск / требуется шлюз) и Zero-MITM сетевой щит (`telemetry_shield`) на уровне `CONNECT`-хостов (пропускает `api.anthropic.com`, `sentry.io` и `api.sentry.io`).
* **«Щит Antigravity» (5 векторов), «Телепорт контекста» и ZIP-экспорт Бункера:**
  * Реализована 5-векторная проверка и защита Google AI + OAuth (`antigravity_full`), утечек DNS/DoH, WebRTC/STUN, часового пояса ОС и диагностики региона аккаунта.
  * Добавлен двусторонний перенос контекста `CLAUDE.md ↔ AGENTS.md / .gemini/GEMINI.md` в 1 клик с автоматическим вырезанием секретов (`[REDACTED]`) и сохранением `.zastava-backup`, а также выгрузка архива Бункера в ZIP.
* **Быстрый «Pre-Flight» за ~2.8 с:**
  * Параллельная проверка готовности перед запуском ИИ (маршрут и страна, DNS/IPv6/STUN, время и локаль, конфликты других VPN, приватность клиента) с безопасным автофиксом и откатом в 1 клик.
* **Мгновенный прелоадер обрыва, спокойное восстановление и Error UX:**
  * При реальном обрыве или смене VPN окно перехвата мгновенно открывается с фазой `PHASE_DETECTING` до завершения фонового IP-аудита, а при возврате на доверенный/закреплённый IP показывается спокойная карточка `guard://recovered-to-trusted` («VPN вернулся — можно работать», автозакрытие через 4 секунды).
  * Внедрена 4-уровневая таксономия уведомлений без сырых технических строк, спойлер «Детали для поддержки», склейка дублей, лимит до 3 видимых тостов с кнопкой «Закрыть все» и правило одного активного окна при перехвате.

### Изменено
* **Clean Room 1:1 («1 комната = 1 личность/IP»):** устранена путаница при заведении профилей под разные сервисы на одном IP; форма создания заранее проверяет конфликт маршрута и явно показывает, какая комната уже использует данный выходной IP, с быстрым переходом к ней или сменой маршрута.
* **Честная статистика «Твоя неделя в ИИ»:** сводка активности рассчитывается строго по реальным локальным событиям без синтетических заглушек.
* **Выделение `Perplexity` из `Anthropic`:** домены `Perplexity` вынесены из-под маршрутизации `Anthropic` в отдельный опциональный переключатель.
* **Нативный `Zero-LOLBin` на Windows и синхронизация тарифов:** системные операции на Windows выполняются строго через нативные Win32/COM API без скрытых консольных утилит; обновлены актуальные тарифы и ссылки на бота и поддержку.

### Исправлено
* **Поповер системного трея (`tray-popover`):** убрана обрезаемая внешняя тень у frameless-окна (симметричный `1px` контур и скругление `14px`), исправлено двойное открытие (`openSeq`) и пересчёт позиции при изменении высоты у нижней панели задач Windows.
* **Устойчивость ядра поверх сторонних VPN (`AmneziaVPN` / `Sing-box` / `FakeIP`):** устранены ложные конфликты и залипания при работе шлюза и ключей Заставы поверх сторонних TUN/FakeIP-клиентов, исключены ложные всплывающие окна при обновлении TTL-кэша неизменного маршрута, а также подавлен спам уведомлений о недоступности маршрута при кратковременных сбоях сети и выходе из сна.

---

## [3.4.3] - 2026-12-04

Патч-релиз **Застава v3.4.3**: совместимость с `AmneziaVPN` (`amneziawg-go`) на macOS без залипания системного PAC и шторма процессов, нативный откат WinINet (`DefaultConnectionSettings`) и чистый деинсталлятор на Windows, снижение ложных срабатываний антивирусов и гигиена снимков Бункера, устойчивость dual-stack IPv4/IPv6 и 2-relay маршрутов, защита от зависаний `CONNECT` и антивирусного TLS-MITM, а также честное отображение `Codex Desktop (MSIX)` и `Codex CLI` в «Покрытии».

### Добавлено
* **Закрепление нескольких IP (multi-IP / 2-relay pinning):** добавлена поддержка списка доверенных выходных IP на провайдера и маршрут по умолчанию, чтобы переключение между двумя чистыми узлами в 2-relay схеме не вызывало ложных предупреждений о смене IP или скачке провайдера.
* **Детект и честная диагностика `Codex Desktop (MSIX)` и `Codex CLI`:** добавлено обнаружение `Codex Desktop (MSIX)` и `Codex CLI` в разделе «Покрытие» с различением десктопного и терминального клиентов, а также явной подсказкой для MSIX-пакета о необходимости системного TUN VPN или перехода на `Codex CLI` / поддерживаемые IDE.
* **Предупреждение при антивирусном TLS-MITM:** при перехвате HTTPS-проб антивирусом (подмена сертификата на эндпоинтах проверки IP и GeoIP) Застава выводит понятную подсказку о добавлении исключений без ослабления строгой проверки сертификатов (`Zero-MITM`).

### Изменено
* **Гигиена Бункера и отложенный первый авто-бэкап:** экспорт **Codex** (`~/.codex/`) и **Claude Code** (`~/.claude/`) переведён на строгий allowlist и фильтрацию служебных деревьев (исключены расширения Chrome, профили браузера, `node_modules`, `.git`, `.venv`, кеши сборки); первый автоматический бэкап после установки отложен с 60 секунд до 15 минут, а для устаревших телепортов добавлена автоматическая очистка.
* **Отвязанный запуск после установки на Windows:** запуск приложения после завершения NSIS-установщика отвязан от дерева процессов инсталлятора (строго нативно, `Zero-LOLBin`) для исключения ложных срабатываний поведенческой защиты антивирусов.
* **Единообразие IPv4-first сетевых проб:** прямые пробы выхода выполняются с приоритетом IPv4 (без ложных расхождений при ответах IPv6 против IPv4 в рамках одной страны), а ротация `/64` IPv6 и туннельных адаптеров на Windows сглаживается дебаунсом без ослабления мгновенного (`0 мс`) fail-closed перехвата при разрыве IPv4.
* **Уточнение документации (`README.md`):** добавлено описание ограничения `Codex Desktop (MSIX)` на Windows и уточнён фактический механизм защиты `Codex CLI` через «Глобальный перехват терминала», ручной `HTTPS_PROXY` или существующий `~/.codex/settings.json`.

### Исправлено
* **Совместимость с `AmneziaVPN` (`amneziawg-go`) на macOS:**
  * Реализовано распознавание активных туннельных интерфейсов (`utun`) с реальным маршрутизируемым IP (системные Apple `utun0–utun3` с `fe80::` не дают ложных срабатываний), что устранило залипание системного PAC после выключения защиты и выхода из трея.
  * Добавлены честный индикатор в трее и интерфейсе при реальном удержании системного PAC и предупреждение об `AmneziaVPN` при выходе.
  * Устранён шторм фоновых проверок (кэширование проверки временного DNS, схлопывание дублирующих проверок соединений, раздельная инвалидация кэшей при смене сети и пробуждении), снижена IPC/WebKit-нагрузка, убраны ложные записи `[BLOCKED]` для открытых соединений и исправлен расчёт наличия активного маршрута в списке маршрутов.
* **Нативный откат WinINet и чистый деинсталлятор на Windows:**
  * Включение, выключение, сброс и очистка системного прокси теперь атомарно обновляют системный контейнер WinINet (`DefaultConnectionSettings` / `INTERNET_OPTION_PER_CONNECTION_OPTION`) с бережным сохранением сторонних корпоративных PAC и активного прокси (`Happ`), проверкой достижимости локальной прокси-цепочки и надёжным ожиданием освобождения блокировки приложения при очистке.
  * Деинсталлятор в режимах «быстро» и «с файлами» принудительно завершает осиротевшие песочницы «Чистой комнаты», восстанавливает сохранённый системный часовой пояс ОС и удаляет задачу планировщика при полном удалении.
* **Разблокировка режима «Спросить» и отмена зависаний `CONNECT`:**
  * При смене сети или IP после 60-секундного таймаута режим «Спросить» сбрасывает устаревшую паузу и гарантированно открывает окно выбора, а разрешение сессии удерживается при кратковременных сбоях сети.
  * Главный тумблер и команды закрепления/открепления IP запускают немедленный переаудит со сбросом устаревших блокировок (при строгом сохранении ручного Kill-Switch).
  * Зависшие `CONNECT`-запросы при смене маршрута или срабатывании kill-switch отменяются менее чем за `300 мс`, а ожидание решения в закрытом состоянии без активного окна выбора больше не удерживает сокет на 75 секунд.
* **Устойчивость к антивирусному TLS-MITM:** ошибки недоверенного издателя сертификата на эндпоинтах проверки IP и GeoIP изолированы от реального разрыва сети (с per-host паузой и сохранением 15-секундного TTL кэша телеметрии), не вызывая бесконечного «моргания» проб и сброса активной сессии при живом маршруте.

---

## [3.4.2] - 2026-12-03

Патч-релиз **Застава v3.4.2**: исправление цикла Cloudflare Turnstile в «Чистой комнате» на Windows, изоляция ошибок сторонних SOCKS5-прокси, устранение автоскролла в Настройках «Под капотом», дедупликация уведомлений `route://unavailable`, явная цепочка ошибок сетевых проб и синхронизация тарифов.

### Изменено
* **Ограничение `vpn_conflict` и таймауты сторонних SOCKS5 (`src-tauri/src/proxy/server/{route_guard.rs, vpn_conflict.rs}`, `src/features/connect/RouteUnavailableBanner.tsx`, `src/features/shell-v3/HomeHub.tsx`):**
  * Предупреждение о конфликте внешнего VPN (`vpn_conflict`) ограничено строго маршрутами ключей Заставы (`!route.allows_local_entries()`) и ошибками фазы подключения к входу (`Dns` / `TcpDirect` / `Tls`); сторонние маршруты (`r-*`) не помечаются конфликтом с внешним VPN.
  * Для одиночных пользовательских `EntryProto::Socks5` таймаут первой попытки увеличен с `5s` до `8s` (общий лимит `15s`) с сохранением быстрого `5s` retry для ключей Заставы.
* **Синхронизация текстов по резидентским прокси (`src/features/guides/providers.ts`, `src/shared/copy/ru/connect.ts`):**
  * Обновлены описания пакетов домашнего резидентского маршрута (`1 / 3 / 10 / 50 ГБ`) и уточнено, что в «Чистой комнате» через пакет идёт весь веб-трафик браузера; улучшен заголовок и fallback-сообщение баннера недоступности маршрута для `clean_room`.

### Исправлено
* **Цикл Cloudflare Turnstile в «Чистой комнате» на Windows (`src-tauri/src/clean_room/{cdp_tz.rs, browser_sandbox.rs}`, `src-tauri/src/commands/clean_room/profiles.rs`):**
  * Включён рекурсивный `Target.setAutoAttach` (покрывающий OOPIF `challenges.cloudflare.com` и Web Workers) с применением `Emulation.setTimezoneOverride` до `Runtime.runIfWaitingForDebugger`.
  * Браузер запускается на `about:blank`, а `Page.navigate` выполняется только после первичного применения `Emulation.setTimezoneOverride` (устранена стартовая гонка инициализации); удалён невалидный вызов `Emulation.setTimezoneOverride` с `sid = None` и добавлено логирование ошибок CDP JSON-RPC.
  * Пропускается запуск с `--remote-debugging-port=0`, когда часовой пояс ОС уже совпадает с выходом (`os_tz_matches_exit == true`, например, при работе поверх Happ или системного VPN).
* **Изоляция ошибок цели в сторонних SOCKS5 («Чистая комната») (`src-tauri/src/proxy/server/{alias.rs, route_guard.rs}`):**
  * Отказы целевого хоста (`SOCKS5 REP=0x04/0x05`) изолируются с возвратом HTTP `502` без вызова `refuse_route_down`, без сброса кэша аудита и без ложной атрибуции сбоя на `Anthropic` для не-ИИ хостов.
* **Автоскролл окна Настроек «Под капотом» (`src/features/settings/useSettingsController.ts`, `src/styles/ui-extra.css`):**
  * Синхронизация пропсов отделена от первичного IPC `useEffect` (запуск только по `[open]`), убраны повторное выставление `setPreviewLoading(true)` при уже загруженном списке и сброс `proxyResult` при фоновых обновлениях `gw.state`, а для `.zs-modal__body` добавлено `overflow-anchor: none`.
* **Дедупликация тостов `route://unavailable` (`src-tauri/src/proxy/server/{mod.rs, route_guard.rs}`, `src/app/{useAppShellController.ts, routeUnavailableToast.ts}`):**
  * Карта троттлинга `route_alerts` (`30s`) теперь разделяется между основным `ProxyServer` и Clean Room alias (`bind_alias_on`), а `mark_route_reachable` не сбрасывает окно троттлинга после одиночного успешного запроса.
  * На стороне UI добавлен 30-секундный фильтр повторов по ключу `${route_id}:${provider}:${reason}` до показа тоста.
* **Диагностика сетевых проб, `freeipapi` и бюджет хвостовых URL (`src-tauri/src/auditor/network/{cascade.rs, cascade_models.rs, exit_probe.rs, exit_probe_helpers.rs}`):**
  * Добавлен форматер цепочки `std::error::Error::source()` для явного вывода TLS MITM / self-signed сертификатов, ошибок SOCKS5, отказов соединения и таймаутов.
  * Ответы `freeipapi.com` с `time_zones.len() > 1` больше не подставляют случайную зону (исключён выбор `America/Adak` для США и других многозонных стран).
  * В `split_timeout_budget` устранено голодание хвостовых URL до `800ms` на медленных резидентских прокси при сохранении мгновенного short-circuit при `ProxyConnectFailed` и запаса `3200ms` для Windows loopback.
* **Фильтрация диагностического шума (`src-tauri/src/proxy/domain_drift.rs`):**
  * Исключён шум `gemini-api-docs-mcp.dev` и `antigravity-cli-auto-updater-` из журнала дрифта доменов.

---

## [3.4.1] - 2026-12-02

Патч-релиз **Застава v3.4.1**: полная изоляция «Чистой комнаты» на macOS, автоматическая синхронизация часового пояса в песочнице на Windows без изменения системных часов (Zero-LOLBin), расширенная матрица ИИ-доменов с опциональным тумблером X OAuth, повышенная стабильность ключей Заставы на длинных сессиях и расширенное покрытие CLI/IDE.

### Добавлено
* **Автоматический часовой пояс в «Чистой комнате» на Windows (`src-tauri/src/clean_room/{cdp_tz.rs, browser_sandbox.rs, detector.rs, tz_guard.rs}`):**
  * Нативная синхронизация часового пояса песочницы через loopback CDP (`Emulation.setTimezoneOverride` + `Target.setAutoAttach`) без `tzutil`, прав администратора (UAC) и изменения системного времени ОС (`Zero-LOLBin`), корректная передача флага `requires_os_sync` в UI и эквивалентное сравнение Windows-зон (`Europe/Amsterdam` ↔ `Europe/Berlin`).
* **Расширенная матрица ИИ-доменов и опциональный тумблер `proxy_x_oauth` (`rules/provider_matrix.json`, `src-tauri/src/auditor/geo_matrix/domains.rs`, `src-tauri/src/proxy/pac.rs`, `src/features/settings/`):**
  * Добавлены вспомогательные и региональные домены Google/Antigravity/Copilot/OpenAI (`*-aiplatform.googleapis.com`, `*cloudcode-pa*.googleapis.com`, `antigravity.googleapis.com`, `chat.com`, `myaccount.google.com`, `consent.google.com` и др.), нормализация хостов в PAC, расширенный `LOCAL_DIRECT_RULE` и независимость `custom_ai_domains`.
  * Добавлен опциональный переключатель `proxy_x_oauth` (по умолчанию выключен) для проксирования `x.com` / `twitter.com` при входе в Grok/xAI через X OAuth, а также гарантирована консистентная маршрутизация shared auth/payment доменов через активный ключ без утечки в `DIRECT`.

### Изменено
* **Изоляция DNS и пояснение по upstream DNS в «Чистой комнате» (`src-tauri/src/clean_room/sandbox_prefs.rs`, `src/features/clean-room/`):**
  * В `Local State` песочницы атомарно фиксируются `dns_over_https.mode = "off"` и `async_dns.enabled = false` (`--disable-features=AsyncDns`), а в интерфейсе добавлено пояснение, что публичный DNS на `2ip.io/privacy/` за резидентским ключом относится к выходной прокси-ноде, а не к локальной утечке.
* **Покрытие прокси для CLI/IDE и loopback-исключения (`src-tauri/src/sysproxy/{state.rs, ide.rs, ai_cli.rs, cli_protection/}`):**
  * В `NO_PROXY_VALUE` добавлены `127.0.0.0/8,[::1],.localhost,*.localhost`, поддержаны переменные окружения в нижнем регистре (`http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`), сохранение `http.noProxy` в IDE-конфигах и корректная настройка Codex CLI / Gemini CLI при отсутствии каталога `~/.gemini`.

### Исправлено
* **Изоляция «Чистой комнаты» на macOS (`src-tauri/src/sysproxy/browser_policies/chromium.rs`, `policy_apply.rs`):**
  * Из `policy_specs_for_macos` убраны `ProxyMode` и `ProxyPacUrl` (с очисткой ранее записанных ключей из `~/Library/Preferences/*.plist`), чтобы глобальная политика Chromium не перебивала `--proxy-server` изолированной песочницы на не-ИИ сайтах.
* **Стабильность ключей Заставы и `exit_probe` (`src-tauri/src/proxy/server/{tunnel_relay.rs, connect.rs, route_guard.rs}`, `src-tauri/src/proxy/upstream/{entry_connect.rs, chained.rs}`, `src-tauri/src/auditor/network/exit_probe.rs`):**
  * Увеличен таймаут серверного дренирования half-close до `300s` для долгих SSE/стриминговых ответов (`>45s`), добавлен multi-IP fallback с транзиентным retry при рукопожатии и обработка `UpstreamStream::Prefixed` в `chained_proxy`.
  * Исключён тихий `403` от локальных сетевых гейтов при активном маршруте через ключ Заставы (`route.is_some()`), добавлена синхронизация гейтов при `fp_moved`/пробуждении и per-URL fairness внутри общего дедлайна `exit_probe` с сохранением `is_route_proxy` при `client_override`.
* **Усиление безопасности Бункера и CI (`src-tauri/src/bunker/restore_mapping.rs`, `.github/workflows/release.yml`):**
  * В `join_rel_segments` добавлена явная блокировка `..` и Windows drive-префиксов (`:`), ветка `claude_code` переведена на `join_rel_segments`; исправлен парсинг PowerShell-шага `Windows Defender diagnostic scan` в release workflow.

---

## [3.4.0] — 2026-12-02

Минорный релиз **Застава v3.4.0**: Бункер 2.0 с новыми локальными источниками и 1-Click Safe Restore, Pre-Upgrade и Anti-KYC Shield, полная маршрутизация VS Code и разделение провайдеров `Antigravity` / `Gemini`, устойчивость шлюза при выходе из сна (`wake_grace`), лента до 200 событий шлюза, усиленная совместимость с Windows и Defender, антикризисный мобильный мост `/claude-rescue` и политика подписи кода SignPath Foundation.

### Добавлено
* **Бункер 2.0 и 1-Click Safe Restore (`src-tauri/src/bunker/{codex_export.rs, antigravity_export.rs, vscode_export.rs, restore.rs, restore_mapping.rs, sources.rs, web_nudge.rs}`, `src/features/bunker/{BunkerRestoreModal.tsx, WebExportNudgeBanner.tsx}`):**
  * Добавлено резервное копирование **Codex CLI** (`~/.codex/`), **Antigravity / Gemini CLI** (`~/.gemini/`, `~/.antigravity/`), **VS Code / Copilot** (`settings.json` и проектный `copilot-instructions.md`) и рекурсивный сбор правил **Cursor** (`.cursor/rules/*.mdc`) с фильтрацией токенов, ключей и auth-файлов.
  * Реализовано безопасное восстановление в 1 клик с автоматическим pre-restore снапшотом, превью категорий и защитой локальных auth/cookie-файлов от перезаписи, а также авто-подхват веб-архивов (`data-*.zip` / `conversations*.json`) из `Downloads`.
* **Pre-Upgrade и Anti-KYC Shield (`src-tauri/src/bunker/payment_passport.rs`, `src/features/subscription/{PreUpgradeShieldCard.tsx, AntiKycWarningCard.tsx, preUpgradeShield.ts}`):**
  * Автоматическая проверка готовности к апгрейду (`$20 → $100`) с сопоставлением страны карты, биллинга и выходного IP в `PaymentPassport`, а также антикризисная памятка Anti-KYC с быстрым переходом в Бункер 2.0.
* **Полная поддержка VS Code и разделение `Antigravity` / `Gemini` (`rules/provider_matrix.json`, `src-tauri/src/auditor/geo_matrix/domains.rs`, `src-tauri/src/commands/restart_ai_app/`, `src-tauri/src/state/antigravity_migration.rs`):**
  * Добавлены маршрутизация доменов VS Code, Microsoft Auth и Marketplace, распознавание в `Startup Proof` и мягкий перезапуск с защитой, опциональный тумблер GitHub OAuth для Copilot, а также разделение настроек и маршрутов `Antigravity` и `Gemini` с общим правилом Google Auth.
* **Лента событий шлюза и мобильный мост `/claude-rescue` (`src/features/stats/`, `site/src/pages/ClaudeRescuePage.tsx`):**
  * Экран статистики с лентой до 200 событий шлюза, фильтрами (`Все`, `Сбои`, `Защищено`, `Напрямую`) и копированием очищенного лога.
  * Новая страница [`zastava.site/claude-rescue`](https://zastava.site/claude-rescue) с чек-листом апгрейда `$20 → $100` и памяткой Anti-KYC.
* **Политика подписи кода SignPath Foundation (`README.md`, `.github/workflows/release.yml`):**
  * Документирована политика подписи кода (Team Roles, Build Provenance, Zero-Telemetry Privacy Policy) и подготовлены этапы Authenticode-подписи Windows-бинарника в релизном workflow.

### Изменено
* **Защита тумблера питания, «Остановить сеть» и экран подключения (`src/features/shell-v3/{PowerPill.tsx, StopNetwork.tsx}`, `src/features/connect/{ConnectScreen.tsx, ConnectSalesCards.tsx, routeExpiry.ts}`):**
  * Отключение защиты через `PowerPill` требует подтверждающего клика в течение 4 секунд; кнопка `StopNetwork` в штатном состоянии переведена в контурный стиль; на экране подключения убрано дублирование карточки «ВПН Заставы» при активных маршрутах; порог предупреждения об истечении триального 72ч-ключа снижен до `< 12 ч`.
* **Честный Safe Logout и Чистая комната (`src/features/backup/SafeLogoutSummary.tsx`, `src-tauri/src/auditor/profile_switcher/{safe_logout.rs, browsers.rs}`, `src-tauri/src/clean_room/browser_sandbox.rs`):**
  * После Safe Logout Claude показывается стойкая сводка с обнаруженными открытыми браузерами (включая Safari); при наличии активного ключа Заставы Чистая комната выбирает его маршрутом по умолчанию.
* **Цель #1 (`site/public/status/goal1.json`, `src/features/supporter/SupporterModal.tsx`):**
  * Обновлён прогресс Цели #1 до `34%` (`3 400 ₽` из `10 000 ₽`), а при `guardians_count === 0` скрывается пустой счётчик «Стражей: 0».

### Исправлено
* **Совместимость с Windows, Defender и не-ИИ сайты в «Чистой комнате» (`src-tauri/src/sysproxy/browser_policies/{chromium.rs, win_cleanup.rs, reconcile.rs}`, `src-tauri/src/clean_room/browser_sandbox.rs`):**
  * На Windows убрана запись конфликтующих `ProxyMode`/`ProxyPacUrl` в политики Chromium `HKCU` (с учётом корпоративных `HKLM`-политик и автоочисткой устаревших loopback PAC-политик), что устранило сбои обычных сайтов в Чистой комнате и снизило ложные срабатывания Defender.
* **Устойчивость после сна, детект конфликта VPN, exit-пробы и диплинки (`src-tauri/src/proxy/guard/wake_grace.rs`, `src-tauri/src/proxy/server/vpn_conflict.rs`, `src-tauri/src/auditor/network/exit_probe.rs`, `src-tauri/src/core/deep_link.rs`, `src-tauri/src/app/deep_links.rs`):**
  * Добавлен короткий retry/backoff в окне `wake_grace`, информативный детект конфликта со сторонним VPN с автоочисткой баннера при восстановлении (`route://recovered`), более надёжная проверка выхода для Gemini / Antigravity и улучшенный парсинг/импорт ссылок `zastava://` на Windows.

---

## [3.2.2] — 2026-11-28

Патч-релиз **Застава v3.2.2**: устранение циклов повторных проверок и миганий интерфейса/трея при частичной блокировке и сменах сети, спокойная кнопка «Принять замечание» для неблокирующих предупреждений в `ServiceRow`, явное пояснение плашки Chrome `--host-resolver-rules` в «Чистой комнате» и точечные UX-улучшения онбординга, оплаты US Apple ID и подсказок по VPS.

### Изменено
* **Спокойная подача неблокирующих предупреждений (`ServiceRow.tsx`, `src/shared/copy/ru/overview.ts`):** для жёлтого статуса `status === "warn"` (когда сервис не заблокирован пользователем) кнопка действия заменена на **«Принять замечание»** (`acceptWarn`) с пояснением, что сервис уже работает и замечание скроется на эту сессию; для `critical` и ручной блокировки сохранены «Разрешить принудительно» и «Разблокировать».
* **Снятие страха вокруг плашки Chrome в «Чистой комнате» (`CleanRoomScreen.tsx`, `SandboxProfilesCard.tsx`, `LaunchpadSteps.tsx`, `cleanRoom.css`, `src/shared/copy/ru/cleanRoom.ts`):** добавлены скрываемая карточка-подсказка `sandbox_chrome_flag_note`, подпись под кнопкой запуска песочницы и обновлённый toast о том, что предупреждение Chrome про `--host-resolver-rules` является штатной защитой DNS.
* **UX-подсказки по фидбеку (`StepWelcome.tsx`, `StepProtect.tsx`, `PaymentGuide.tsx`, `providers.ts`, `ConnectSalesCards.tsx`, `src/shared/copy/ru/{onboarding,cleanRoom,guides,connect}.ts`):** напоминание заводить новые аккаунты через «Чистую комнату», честное пояснение про часовой пояс ОС для браузеров и десктопного Claude, рекомендация стабильной страны на шаг 1 «Чистой комнаты», блок правил регистрации US Apple ID (без виртуальных SMS-активаторов и покупки готовых аккаунтов) и уточнения по выделенному статическому IP / VPS (`HostVDS`, РФ-узел `Timeweb` для Каскада).

### Исправлено
* **Стабильность состояния сети, трея и попапа перехвата в Rust (`proxy/guard/probe_apply.rs`, `audit_outcome.rs`, `probe_changed.rs`, `app/watchers.rs`):**
  * В `probe_apply.rs` добавлен fast-path `already_settled_same_ip`, исключающий повторную baseline-верификацию при неизменном IP и устойчивом частичном блоке.
  * В `audit_outcome.rs` `hide_popup` вызывается только при реально активном алерте/паузе/разблокировке, а лишние `network://changed` при `BaselineRestore` подавляются без фактической разблокировки или снятия паузы.
  * В `probe_changed.rs` при смене режима перехвата отслеживается `had_popup`, чтобы гарантированно скрывать активное окно перехвата без ложных вызовов; в `watchers.rs` убрано ложное срабатывание `sibling_status_changed`.
* **Устойчивость отчётов проверок и статуса хаба на фронтенде (`useGatewayState.ts`, `gatewayReports.ts`, `useTrayEvents.ts`, `HomeHub.tsx`):**
  * Введён монотонный `auditEpochRef` и проверка `activeRuns` с чистыми помощниками `gatewayReports.ts`, чтобы устаревшие ответы или cold-retry не перезаписывали свежие отчёты проверок.
  * В `useTrayEvents.ts` убран преждевременный `invalidateReports` при готовом отчёте и `interceptor-resolved`, а `HomeHub.tsx` учитывает `model.tone === "danger"` в `overallStatus`.

---

## [3.2.1] — 2026-11-25

Патч-релиз **Застава v3.2.1**: ремедиация регрессий `v3.2.0` по пользовательским отчётам — стабильность `NetworkGuard` и реакции шлюза до передачи данных (`~0.056 мс` P50 / `< 0.2 мс` P99), некрадущий фокус отложенный `alert-popup`, устранение `EOF` на длинных сессиях Ключа Заставы (`>20–30 мин`), изоляция не-ИИ приложений (Discord, игры, RDP) от ручного Kill-Switch и снижение фонового Win32-следа на Windows, рабочий встроенный откат через NSIS, маскирование IPv4 в Reverse DNS PTR при режиме «Скрыть IP», поддержка OpenAI Codex CLI (`~/.codex/`) + `NODE_USE_ENV_PROXY=1`, расширенная матрица ИИ/платёжных доменов с подписанным Ed25519 hot-обновлением и исправления гигиены macOS sysproxy/DNS.

### Добавлено
* **Подписанное Ed25519 hot-обновление `ProviderMatrix` и детектор дрейфа companion-доменов (`auditor/matrix_sync.rs`, `auditor/rules.rs`, `proxy/domain_drift.rs`, `diagnostics/bundle.rs`, `app/watchers.rs`):**
  * Offline-first 3-уровневый загрузчик (`<app_data_dir>/rules/provider_matrix.json` → `.cache.json` → встроенный `DEFAULT_PROVIDER_MATRIX_JSON`) с проверкой подписи Ed25519 через `ring`, защитой от отката `schema_version`/версии/даты и фоновым обновлением раз в 6 часов (через 25 с после старта).
  * Единый runtime-снимок `ProviderMatrix` (с новой секцией `payment_kyc_domains`), синхронизирующий `ProviderId::from_host`, `is_payment_or_kyc_host` и `build_pac_script`.
  * Неблокирующий детектор `domain_drift::observe_direct_host` (сессионный дедуп до 64 хостов, события `[domain:drift]` и поле `unmapped_companion_domains` в `DiagnosticBundle`).
* **Поддержка OpenAI Codex CLI и `NODE_USE_ENV_PROXY=1` (`sysproxy/ide.rs`, `sysproxy/cli_protection/`, `proxy/coverage/{catalog.rs, cli_scanners.rs}`):**
  * В `PROXY_VARS` добавлена переменная `NODE_USE_ENV_PROXY=1` (с очисткой при teardown), чтобы `fetch` в Node `22.21+`/`24` (Claude Code CLI, MCP-серверы) уважал `HTTP_PROXY`/`HTTPS_PROXY`.
  * Добавлены обнаружение и защита конфигурации OpenAI Codex CLI (`~/.codex/`).
* **Диагностика `NetworkGuard` (`proxy/guard/diag.rs`):** rate-limited запись структурированных событий смены отпечатка маршрута, причин сбоя проб, заморозки гейтов и прерывания туннелей в `diagnostics::record("guard", ...)`.
* **Бенчмарк реакции шлюза и E2E-наборы (`tests/v321_reaction_bench_e2e.rs`, `tests/key_long_session_e2e.rs`, `tests/v321_slice2_e2e.rs`):** сквозные тесты `EntryProto::Https` backpressure/half-close, нулевой утечки при `Gate::Pending`, `0 мс` детекции падения `utun`, `Crash Test` канарейки и Ed25519 hot-update.

### Изменено
* **Расширена матрица ИИ- и платёжных доменов (`rules/provider_matrix.json`, `auditor/geo_matrix/domains.rs`, `proxy/pac.rs`):** восстановлены `jnn-pa.googleapis.com`, `signaler-pa.googleapis.com`, `apis.google.com`, добавлены верифицированные домены Anthropic/Claude, OpenAI/Sora/Codex, Google/Antigravity/Firebase Studio и секция `payment_kyc_domains` (`paddle.com`, `stripe.network`, `stripecdn.com`, `funcaptcha.com`, `recaptcha.net`, `lemonsqueezy.com`, `veriff.*`, `sumsub.com`, `onfido.com`).
* **Честные события `MANUAL_ALLOW` и дедупликация кодов проверок (`state/stats.rs`, `connect_hold.rs`, `connect.rs`, `EventsModal.tsx`, `auditor/probes/whoami/verdict.rs`):**
  * Ручные пропуски и `trusted_exceptions` с заблокированным гео (`RU`/`BY`) записываются как `MANUAL_ALLOW` и отображаются жёлтым бейджем `⚠ Разрешено вручную · {country}` вместо зелёного статуса; удалены псевдо-события `"all"` в `recent_events`/`intercepted_leaks`.
  * Разведены коды проверок DNS: при `Unmeasured` в проверке резолвера проверка №10 возвращает `NotApplicable` (вместо дубля `DNS_WHOAMI_SINGLE_SOURCE`), а при изолированном ключе Заставы — `DNS_COUNTRY_KEY_ISOLATED` (вместо дубля `DNS_KEY_REMOTE_RESOLVE`).

### Исправлено
* **Стабильность `NetworkGuard`, конкурентные пробы и мгновенная реакция на `utun` (`proxy/guard/*`, `proxy/server/tunnel.rs`, `commands/crash_test.rs`):**
  * Удалён `fast_fail`-обход fallback; `build_probe_client` (`2500 мс` connect / `4000 мс` total) опрашивает `1.1.1.1/cdn-cgi/trace` и `api.ipify.org` конкурентно через `tokio::select!`.
  * Введено 2-ударное подтверждение офлайна (при мгновенной Fail-Closed реакции на падение/смену default UDP route или исчезновение активного `utun`/IPv4 с 0 мс дебаунсом), возвращён `ROUTE_CHECK_INTERVAL_MS = 250`, кэшируются тяжёлые опросы ОС (`GetAdaptersAddresses`, `system_conf`, `runtime_protection_flags`), стабилизирован IPv6 `/64` / `fe80::` и Windows-фильтр виртуальных адаптеров, исправлен `pending_pause_ip_bind` и баг `800 ms` канарейки в `crash_test.rs`.
  * В `forward_follow_gate` добавлен краткий grace-период в `Gate::Pending` (до `2500 мс`) без преждевременного разрыва туннелей на транзиентных пробах (с мгновенным обрывом при `Gate::Blocked`), а для ИИ/платёжных хостов через `chained_proxy` убран небезопасный direct fallback (`connect_ai_transit`).
* **UX попапа перехвата, баннер адреса, трей и startup self-heal (`popup.rs`, `AppShell.tsx`, `gatewayReports.ts`, `useGatewayState.ts`, `tray/{mod.rs, view.rs}`, `commands/audit/mod.rs`):**
  * Убран `set_focus()` из `show_on_main`, показ `alert-popup` отложен до `phase == "ready"` либо удержания входящего `CONNECT > 1200 мс`; баннер при `detecting` показывает `«Определяем новый адрес…»`, а транзиентное состояние больше не сбрасывает отчёты проверок из `11 из 11` в `0 из 14`.
  * Устранён шторм заголовка трея (`TrayView::from_report` учитывает `report.incomplete`, `report_backed` защищает активный отчёт от перезаписи, обновление трея закреплено за основным провайдером); startup self-heal перепроверяет все включённые провайдеры с отсутствующим отчётом (исправляя залипшее `«Проверить: Gemini»`).
  * Точная атрибуция провайдера для alias-слушателей Чистой комнаты (`alias_provider`) и `handle_payment_connect` + 5-секундный throttling `[proxy:route]`.
* **Ключ Заставы: устранение `EOF` на длинных сессиях (`proxy/server/{tunnel_relay.rs, mod.rs}`, `proxy/route_watch.rs`):**
  * Добавлен трекинг `need_flush` и флаш `UpstreamStream::Tls` на `Poll::Pending`/границе батча; на client half-close для TLS-апстрима выполняется только `flush()` без преждевременного `shutdown()` (`close_notify`); добавлен ограниченный `45s` таймаут дренажа half-close, `MAX_CONCURRENT_CONNECTIONS` поднят до `1024` с ответом `HTTP 503`, а `RouteWatch::is_stale()` игнорирует metadata-only обновления маршрута (`expires_at`/`grace_extended`).
* **Windows: изоляция Kill-Switch, мёртвый `ProxyEnable=1`, снижение античит-следа и откат (`proxy/server/{tunnel.rs, http_handler.rs}`, `sysproxy/{windows.rs, journal/recovery.rs, cleanup/migration.rs}`, `app/watchers.rs`, `proxy/coverage/process_lookup.rs`, `win_native/process.rs`, `updater/{github.rs, install.rs}`, `.github/workflows/release.yml`):**
  * Исключена блокировка `manual_killswitch` для не-ИИ транзитного трафика (Discord, игры, RDP); перед восстановлением `ProxyEnable=1` выполняется нативная проверка loopback-прокси (`150 мс`); сигнатурная очистка `AutoConfigURL` выполняется независимо от `LEGACY_MIGRATION_MARK` с вызовом `InternetSetOptionW(39 & 37)`.
  * Остановлены холостые `CreateToolhelp32Snapshot` при неактивном `CoworkVMService`, `lookup_process_name_by_port` ограничен ИИ-соединениями при отсутствии однозначного `User-Agent`, убран статический WDK-импорт `NtQueryInformationProcess` из IAT.
  * В `latest.json` ключ `"windows-x86_64"` переключён на NSIS (`exeEntry`), добавлен `.no_proxy()` в `list_rollback_versions()` и `rollback_updater_builder`, а при попытке отката установленного MSI на версию `< 3.2.1` возвращается чистая ошибка до `cleanup_on_shutdown_once` и `exit(0)`.
* **macOS `HealGuard`, гигиена DNS-аудитора и маскирование PTR (`sysproxy/macos/{planner.rs, apply.rs}`, `auditor/seams/dns/mod.rs`, `core/redact.rs`, `src/shared/lib/format.ts`, `auditor/network/mod.rs`):**
  * В `planner.rs` проверка пустых сервисов перенесена после `HealGuard::retain(...)` с записью смены состояния `[sysproxy:macos]`; подавлен спам `effective proxy differs while vpn active` при `skipped_vpn` + `browser_pac_policy_active`, добавлен rate-limit (`5 мин`) и адаптивный `120s` cooldown для `[auditor:dns]` `TxtOutcome::Failed`.
  * В `core/redact.rs`, `auditor/network/mod.rs` и `src/shared/lib/format.ts` добавлено маскирование точечных и дефисных IPv4-октетов внутри PTR-имени узла при режиме «Скрыть IP».

---

## [3.2.0] — 2026-11-24

Минорный релиз **Застава v3.2.0**: навигатор безопасной оплаты подписок ИИ (Claude, ChatGPT, Cursor и Gemini), локальная статистика проходимости карт и автопонижение ненадёжных провайдеров с криптографической проверкой бандлов, телепорт рабочего контекста в другой ИИ внутри Бункера, единая «Чистая комната» для Claude и Gemini / AI Studio с быстрым переключением профилей, 1-кликовый сброс кеша входа при ошибке 403 в Antigravity и 6 крупных платформенных исправлений стабильности на macOS и Windows.

### Добавлено
* **Статистика проходимости карт и автопонижение ненадёжных провайдеров (`core/bin_radar.rs`, `auditor/bin_radar_verify.rs`, `core/providers_manifest.rs`, `rules/bin_radar_snapshot.json`, `rules/providers_manifest.json`):**
  * Полностью автономная (Offline-First) база статистики по первым 8 цифрам карты в разрезе каждого ИИ-сервиса (`Claude Pro`, `Claude Max`, `ChatGPT`, `Cursor`, `Gemini`) с порогом публикации `n >= 5`, экспоненциальным затуханием по окнам 14 и 30 дней и проверкой подписи Ed25519 через `ring`.
  * Строго добровольный локальный отчёт (`bin_radar_opt_in: bool = false`, `#[serde(deny_unknown_fields)]`, только 8-значный префикс без персональных и платёжных данных).
  * Автоматическое понижение провайдеров оплаты (включая партнёрских, с игнорированием `auto_demote_exempt`) при превышении порога 40% проверок паспорта или блокировок за 14 дней (`n >= 15`).
* **Навигатор безопасной оплаты подписок (`core/payment_advisor.rs`, `auditor/payment_advisor.rs`, `SafePaymentAdvisorCard.tsx`, `PaymentGuide.tsx`):**
  * Детерминированный подбор маршрута оплаты для всех 5 сценариев: отдельный US Apple ID (Т-Банк, СберБанк Онлайн, Kupikod), прямая оплата картой на сайте (WantToPay Easy/Smart, «Плати по миру» тариф «Для подписок»), перенаправление с токсичных карт (Wayment SG, Antarctic Wallet и др.), экосистема Google (Gemini / AI Studio / Antigravity, защита от ошибок `OR-CCSEH-21` / `OR-HDT-16`), а также ChatGPT и Cursor.
  * Расширение каналов оплаты вариантом `GooglePlayIap` с полной обратной совместимостью сохранённых паспортов `v3.1.1`.
* **Телепорт памяти в Бункере (`core/context_teleport.rs`, `bunker/teleport.rs`, `BunkerCard.tsx`, `BannedBranch.tsx`):**
  * Выбор целевого формата выгрузки без внешних запросов к моделям ИИ: `Универсальный бэкап` (`RESTORE_PROMPT.md`), `Gemini и Antigravity` (`GEMINI.md` + `SYSTEM_INSTRUCTIONS_GEMINI.txt`), `Cursor` (`.cursor/rules/migrated-context.mdc`) и `ChatGPT` (`CHATGPT_CUSTOM_INSTRUCTIONS.txt` строго до 1 500 символов на блок + `MEMORY_SEED.md`).
  * Строгая очистка секретных токенов (`sk-ant-*`, `sk-*`, `AIza*`, `ghp_*`, `xoxb-*`), исключение `.credentials.json` / `Cookies` / `state.vscdb` / `ant-device-registry.json` / `ccd-ids.json` и приватные права `0o700` / `0o600`.
* **Единая «Чистая комната» для Claude и Gemini / AI Studio и 1-клик сброс `403` в Antigravity (`SandboxProfilesCard.tsx`, `QuotaProfileSwitcher.tsx`, `Gemini403Card.tsx`, `auditor/cache_cleaner.rs`, `rules/provider_matrix.json`):**
  * Пресеты сценариев при создании профиля (`Claude` и `Gemini / AI Studio`), быстрый переключатель профилей для смены квот без смешивания cookies, контроль стабильности IP сессии для AI Studio (`session_ip_stability_for_studio`) и безопасная read-only подсказка для редакторов Cursor / Windsurf.
  * 1-кликовая очистка кеша входа в `~/.gemini` и `~/.antigravity` (`clean_antigravity_auth_cache`) с полным сохранением `GEMINI.md`, правил и проектов и строгим соблюдением Zero-LOLBin на Windows.

### Исправлено
* **Часовой пояс на macOS (`os_tz/`, `TerminalSection.tsx`, `useTimezoneSync.ts`):** добавлено поле `already_matches_target` — если пояс ОС уже совпадает с поясом выходного IP без файла `os_tz_baseline.json`, интерфейс честно показывает «Совпадает с IP» и не запрашивает лишних прав администратора.
* **Автообновление и разблокировка продлённых ключей Заставы (`routing/key`, `commands/routes_sub.rs`, `RouteListSection.tsx`):** добавлены `sub_url` (заголовок `subscription-userinfo` и JSON-метаданные), фоновое и ручное обновление срока действия, grace-разблокировка старых продлённых ключей после живой проверки туннеля и обновление существующего маршрута на месте при переимпорте без дубликатов.
* **Перезапуск и определение PAC-политик браузеров (`relaunch.rs`, `reconcile.rs`, `coverageModel.ts`, `CoverageSection.tsx`):** увеличен таймаут закрытия браузеров до `9000 мс`, исправлен ложно-зелёный тост при непустом `skipped`, учтены активная политика `PolicyStore` и подтверждённый трафик при игнорировании неиспользуемых `Guest Profile` / `System Profile`, синхронизирован `gw.setCoverageSnapshot`.
* **Детекция массовых VPN и IPv6 (`dangerous_asns.json`, `ip_type.rs`, `rules.rs`, `cascade.rs`, `routes.rs`):** расширен список массовых VPN и Cloudflare WARP (`AS13335`), добавлен word-boundary поиск, исключено сокрытие `IpType::Vpn` / `Tor` флагом `PINNED_BY_ZASTAVA_KEY`, исправлена классификация IPv6 при `TorLookup::NotApplicable`, а `test_route` возвращает оценку репутации выходного IP.
* **Стабильность двойного туннеля поверх системного VPN и длинных сессий ризонинга (`route_audit.rs`, `cascade.rs`, `connect.rs`, `tunnel.rs`, `routing/net/`, `entry_relay.rs`, `handshakes.rs`, `geo_matrix/domains.rs`):** введён per-route `RouteReportCache` (single-flight, фоновое обновление и `10m` grace TTL при сбое внешней GeoIP-пробы без отравления `route_health` и `Unreachable`), OS `TcpKeepalive` (`15s`/`15s`) + `TCP_NODELAY` + `64 KiB` буферы туннеля и корректный half-close для длинных сессий ризонинга моделей, хеджированный `cascade_query`, быстрый приём TUN FakeIP (`198.18.0.0/15`) без `chained_proxy`, IPv4-first Happy Eyeballs и очистка `GEMINI_DOMAINS` от шумовых не-AI доменов.
* **Мгновенная Fail-Closed защита, реактивный трей, возврат на закреплённый IP и Windows-паритет (`proxy/guard/*`, `tray/view.rs`, `app/watchers.rs`, `popup.rs`, `connect.rs`, `route_guard.rs`, `AlertWindow.tsx`, `useTrayEvents.ts`, `useGatewayState.ts`, `useOverviewModel.ts`):** `150 мс` мониторинг интерфейсов и DNS (на macOS через `getifaddrs`, на Windows — нативный `GetAdaptersAddresses` без LOLBin), `pool_max_idle_per_host(0)` + `400 мс` fast-fail проба, прямой показ/фокус окна `popup.rs` и event-driven обновление трея через `tray/view.rs` (`LAST_APPLIED` diffing); обязательный запрос при смене на незакреплённый IP под `AskPopup`, усыновление baseline при нажатии «Пауза до смены сети» без цикличного переоткрытия окна, полное снятие залипания `blocked_providers`/travel-блока при многохоповом возврате на `pinned_ip`/`pinned_ips`, а также честный статус UI при `checking`/`route://unavailable`.
* **Системные фиксы macOS (`app/rlimit.rs`, `sysproxy/platform/macos.rs`, `real.rs`, `macos/privileged.rs`):** поднятие `RLIMIT_NOFILE` при старте процесса на Unix/macOS (исключение `Too many open files / os error 24` под нагрузкой) и штатное выключение PAC на macOS 15+ через `-setautoproxystate <svc> off` без пустого URL.
* **Строгие исключения `trusted_exceptions` и Kill-Switch (`decisions.rs`, `interception/helpers.rs`, `audit/helpers.rs`, `useOverviewModel.ts`, `ServiceRow.tsx`):** разрешение на сессию больше не сохраняет вечное исключение без явного согласия (`persist_exception`), запрещён захват устаревшего `observed_ip`, разделены статусы постоянного исключения, сессионного разрешения и закреплённого IP, а ручной Kill-Switch блокирует разрешение до любых изменений состояния.

---

## [3.0.0] — 2026-11-20

Крупный мажорный релиз **Застава v3.0.0**: новая оболочка «Разделы» с маскотом-сторожем и 4-состоянным треем, интерактивная «Чистая комната» с изолированной песочницей браузеров (пер-профильный loopback proxy alias), бесплатный локальный Бункер с экспортом Cursor и веб-чатов, антикризисный раздел «SOS-верификация» с индексом риска `Persona Risk Index`, очистка кэша Windows MSIX Claude, защита DNS-проб под TUN Fake-IPv6 (anti-SSRF) и SLSA-аттестации сборок GitHub Build Provenance.

### Добавлено
* **Оболочка v3 «Разделы» и маскот-сторож (`src/features/shell-v3/`, `src/features/mascot/`, `src/app/AppShell.tsx`):**
  * Новый главный экран-хаб (`HomeHub`, `SectionList`, `PowerPill`, `ProtectedRows`, `ServicesPage`, `StopNetwork`, `WhatsNewSheet`) с единым центром управления, компактной навигацией по разделам и экраном «Что нового».
  * Анимированный маскот-сторож (`WatchdogMascot`, `KillSwitchAnim`, `CleanRoomRadarAnim`, `SplitRoutingAnim`, `SmartScreenGuide`) для наглядного отображения состояний шлюза и подсказок.
* **«Чистая комната» и Browser Sandbox с пер-профильным loopback proxy alias (`src-tauri/src/clean_room/`, `src-tauri/src/proxy/server/alias.rs`, `src-tauri/src/commands/clean_room.rs`, `src/features/clean-room/`):**
  * Пошаговый мастер чистого запуска (`PreFlightAuditCard`, `LaunchpadSteps`, `SandboxProfilesCard`): проверка остаточных процессов и переменных окружения (`detector.rs`, `detector_env.rs`), обнаружение браузеров (`browser_discovery.rs`) и контроль часового пояса (`tz_guard.rs`).
  * Изолированная песочница профилей браузера (`browser_sandbox.rs`) с выделенным loopback-alias прокси (`proxy/server/alias.rs`) на каждый профиль для жёсткого разделения сессий и маршрутов.
* **Бесплатный локальный Бункер и экспорт Cursor / веб-чатов (`src-tauri/src/bunker/`, `src-tauri/src/commands/bunker.rs`, `src/features/bunker/`):**
  * Локальный архив контекста (`Local Bunker`) с политикой хранения (`retention.rs`), санитизацией секретов (`sanitize.rs`), планировщиком автоснимков (`scheduler.rs`) и генерацией промпта восстановления (`restore_prompt.rs`).
  * Экспорт истории и контекста из **Cursor** (`cursor_export.rs`) и помощник экспорта веб-чатов (`web_helper.rs`, `web_parsers.rs`, `WebExportHelper.tsx`).
* **«SOS-верификация» и `Persona Risk Index` (`src/features/sos/`, `src-tauri/src/auditor/persona_risk.rs`, `src-tauri/src/commands/sos.rs`):**
  * Специализированный раздел помощи при проверках и ограничениях (`SmsBranch`, `PersonaBranch`, `PaymentBranch`, `BannedBranch`) с расчётом индекса риска личности/сессии (`persona_risk.rs`, `PersonaRiskCard.tsx`).
* **4-состоянный системный трей (`src-tauri/icons/tray-gray.png`, `src-tauri/src/tray/`):** добавлено серое состояние иконки трея (`tray-gray.png`) для режима без защиты (в дополнение к зелёному, жёлтому и красному).
* **Очистка кэша Windows MSIX Claude (`src-tauri/src/auditor/cache_cleaner.rs`, `cache_cleaner_process.rs`):** безопасное завершение фоновых процессов и очистка кэша MSIX-версии Claude Desktop на Windows.
* **TUN Fake-IPv6 anti-SSRF DNS fallback (`src-tauri/src/auditor/leaks_dns.rs`, `src-tauri/src/core/net_safety.rs`):** безопасный DNS fallback при работе с TUN Fake-IPv6 с проверкой адресов против SSRF-утечек во внутренние сети.
* **GitHub Build Provenance (`.github/workflows/release.yml`):** добавлена публикация SLSA/build-provenance аттестаций (`actions/attest-build-provenance@v2`) для релизных артефактов macOS и Windows.

### Изменено
* **Актуализированы тарифы ВПН Заставы (`src/shared/copy/ru/connect.ts`):** `PROMO_COPY.keyPriceLabel` обновлён на подтверждённый тариф `"769 ₽/мес · 1 949 ₽ за 3 мес"`, удалены релизные маркеры `[CONFIRM_BEFORE_RELEASE]`.
* **Расширена схема состояния (`src-tauri/src/state/schema_v3.rs`, `src-tauri/src/commands/state_v3.rs`):** добавлены настройки оболочки v3, бункера и чистой комнаты с полной обратной совместимостью при миграции с v2.3.0.

---

## [2.3.0] — 2026-11-18

Релиз, выросший из разбора реального кейса бана со «100% защитой» и превративший слепую зону в рабочую броню: перехват скачка ASN внутри одной страны, «Безопасный выход» с сохранением `deviceId` и 4-часовым таймером, реальная PTR-проверка и честные гайды без посредников, плюс фикс 20-минутных таймаутов маршрутов поверх VPN на Windows, нативный буфер обмена и строгий откат `apply_pac` на macOS и 4-слойная архитектура ядра с [`CONSTITUTION.md`](CONSTITUTION.md).

### Добавлено
* **Безопасный выход из Claude и 4-часовой таймер смены IP/VPN (`auditor/profile_switcher/safe_logout.rs`, `commands/claude.rs`, `state/schema.rs`, `state/settings.rs`, `ProfilesSection.tsx`, `ProfileModals.tsx`, `CooldownBanner.tsx`):**
  * Кнопка **«Безопасный выход (смена IP / VPN)»** (`safe_logout_claude_cmd`) мягко завершает процессы Claude Desktop и помощников (только при `os_effects_enabled()`), удаляет только cookies и хранилище сессий (`Cookies`, `Local Storage`, `Session Storage`, `IndexedDB`, `WebStorage`, `SharedStorage`, `DIPS`) и OAuth-токены CLI, **строго сохраняя `ant-device-registry.json` (`deviceId`), `ccd-ids.json`, `claude_desktop_config.json` и `.claude/settings.json`**, а также напоминает выйти из `claude.ai` в браузерах.
  * В `AppStateData` добавлены поля `ip_change_cooldown_until` и `last_safe_logout_at` (обратная совместимость через `#[serde(default)]`); после безопасного выхода запускается 4-часовой таймер (`14400` с) с живым баннером обратного отсчёта `HH:MM:SS` на экране «Обзор» и кнопкой ручного сброса (`clear_ip_change_cooldown_cmd`).
* **Перехват смены ASN/дата-центра внутри одной страны (`auditor/history.rs`, `proxy/guard/{policy,audit_summary,audit_outcome,alerts,baseline_restore}.rs`):**
  * `evaluate_impossible_travel_with_exit` теперь отслеживает смену провайдера/ASN даже при совпадении страны (`prev_country == current_country`, например `DE -> DE`), если оба ASN ненулевые и различаются (`AS_A -> AS_B`), сменился IP, не прошло 4 часов и возврат не является `TRAVEL_PINNED_RETURN` — возвращается предупреждение `TRAVEL_ASN_JUMP_SAME_COUNTRY` (при этом смена IP у одного провайдера `AS_A -> AS_A` остаётся `TRAVEL_NORMAL`).
  * `NetworkGuard` больше не выполняет тихий `accept_locked` при `TRAVEL_ASN_JUMP_SAME_COUNTRY` или при активном 4-часовом кулдауне во время внезапной смены IP — требуется явное подтверждение пользователя в `alert-popup` (с сохранением работы `TRAVEL_PINNED_RETURN` и `trusted_exceptions`).
* **Реальный Reverse DNS (PTR) lookup (`auditor/seams/dns/`, `auditor/network/mod.rs`):** в `DnsLookup` / `SystemDns` добавлен `reverse_ptr` на базе `hickory_resolver::TokioResolver::reverse_lookup`; `evaluate_reverse_dns_ptr_with_dns` проверяет реальную PTR-запись выходного IP на маркеры публичных анонимайзеров (с пометкой `rdns:ptr`).
* **4-слойная модульная архитектура и Конституция (`CONSTITUTION.md`, `ARCHITECTURE.md`, `scripts/check-architecture.mjs`):** ядро `src-tauri/src/` и фронтенд `src/` декомпозированы на строгую 4-слойную архитектуру (`core/` → `state/`, `routing/` → доменные сервисы → `app/`, `commands/`, `tray/`) с жёсткими бюджетами размеров файлов (`<= 500L` prod / `<= 700L` test), вынесенными тестовыми двойниками `fakes.rs`, тонкой границей `invoke()` в `src/utils/api/` и автоматическими проверками CI без функциональных регрессий.

### Изменено
* **Честный статус Datacenter / VPS IP (`auditor/ip_type.rs`):** для `IpType::Hosting` отображается честная формулировка «Datacenter / VPS IP (не резидентский)» с напоминанием избегать резких смен IP/ASN (при сохранении `Status::Ok` для личных VPS).
* **Обновлены гайды по VPS и оплате (`rules/guides/*.md`, `src/features/guides/providers.ts`, `src/features/connect/hostings.ts`, `src/shared/copy/ru/guides.ts`, `src/shared/copy/ru/connect.ts`):**
  * `is*hosting` заменён на **Vultr** (`https://www.vultr.com/?ref=9936768`);
  * убраны завышенные формулировки про «100% защиту на VPS», «идеальный ASN» и «нулевой риск»;
  * добавлено жёсткое предупреждение против посредников (`Playerok`, `FunPay`, Telegram-ботов, чужого Apple Pay) и уточнение, что способ через Apple App Store подразумевает **собственный личный Apple ID** с пополнением Gift Card;
  * добавлено предупреждение никогда не переключать VPN/VPS на лету через `Cmd+Q` без безопасного выхода и 4-часовой паузы.

### Исправлено
* **Стабильность маршрутов Заставы поверх другого VPN на Windows (`proxy/upstream/{entry_connect,handshakes,chained,mod}.rs`, `routing/net/{mod,dns}.rs`, `proxy/server/{mod,tunnel,route_guard}.rs`, `src-tauri/Cargo.toml`):**
  * добавлен автоматический fallback через системный `chained_proxy` для публичных входных узлов при сбое или таймауте прямого TCP-соединения (с защитой от петель на loopback, приватные подсети и сам `chained_proxy`, при полном сохранении fail-closed для целевого ИИ-трафика);
  * в `tcp_connect_addrs` внедрён алгоритм Happy Eyeballs (`race_connect`, шаг `250 мс`, чередование IPv6/IPv4) и включён `SO_KEEPALIVE` (`time = 30s`, `interval = 10s` через `socket2`) для предотвращения подвисаний на мёртвом первом адресе или полуоткрытых VPN/NAT-сокетах;
  * исправлен бюджет таймаутов DNS vs `ROUTE_ENTRY_TIMEOUT_SECS` (увеличен до `12s`, `system_lookup` сокращён до `1200 мс`, fallback через `hickory` и DoH распараллелен в `2500 мс`, добавлен аварийный stale-кэш DNS на `7200` с / 2 часа с фоновым обновлением);
  * добавлена запись фазы ошибки (`dns`, `tcp_direct`, `tcp_chained`, `tls`, `connect`) в `[proxy:route]` журнала диагностики (`diagnostics::record`).
* **Надёжное копирование текста в буфер на macOS WKWebView (`src/shared/lib/clipboard.ts`, `CopyErrorLogButton.tsx`, `useClaudeBackup.ts`, `useProtectionToggles.ts`, `usePinning.ts`, `useCopy.ts`, `useSettingsController.ts`):** все вызовы `navigator.clipboard.writeText` заменены на единый helper `writeClipboard`, который сначала вызывает нативную Tauri-команду `copy_text_to_clipboard` (`pbcopy` / Win32 `CF_UNICODETEXT`), устраняя `NotAllowedError` после асинхронных операций (включая «Скопировать промпт переноса» и копирование CLI-команды / IP / диагностического отчёта).
* **Строгий откат частичных ошибок прав администратора в `apply_pac` на macOS (`sysproxy/macos/apply.rs`, `app/mod.rs`, `src/utils/api/events.ts`, `useTrayEvents.ts`):** при `AdminAuthRequired` (код 14 `networksetup`) на любой физической сетевой службе (включая chain/bypass) `apply_pac` откатывает частичные изменения и возвращает `Err(MSG_ADMIN_AUTH_REQUIRED)` вместо ложного `sysproxy_active = true`; ошибки прав на старте теперь отправляются в интерфейс через `sysproxy://admin-auth-required` с предложением «Разрешить с паролем».
* **Перенос длинных причин блокировки в окне перехвата (`src/features/alert/alert.css`):** в `.zs-alert-reason` добавлен корректный перенос длинных строк (`overflow-wrap: anywhere`), чтобы причины `TRAVEL_ASN_JUMP_SAME_COUNTRY` и таймера кулдауна не обрезались.

---

## [2.2.2] — 2026-11-16

Патч-релиз с надёжным ядром при обрыве и восстановлении VPN, расширенным покрытием клиентов и доменов Gemini (`oauth2.googleapis.com`, `iamcredentials.googleapis.com`, `OpenCode`, честный статус `Antigravity`), обновлённым интерфейсом для ключей и хостингов, исправлением `CoworkVMServiceManualGuard` на Windows, постоянными исключениями `(Сервис + Exit IP)`, пер-сервисными тумблерами мониторинга и повышенной надёжностью мультиаккаунтинга.

### Добавлено
* **Обнаружение `OpenCode` и расширение доменного списка Gemini (`proxy/coverage.rs`, `rules/provider_matrix.json`, `proxy/pac.rs`, `auditor/geo_matrix.rs`):** в «Покрытие» и «Обзор» добавлено обнаружение `OpenCode`, а в доменный список Gemini добавлены `oauth2.googleapis.com` и `iamcredentials.googleapis.com`.
* **Постоянные исключения `(Сервис + Exit IP)` (`state/mod.rs`, `commands/audit.rs`, `commands/interception.rs`, `SettingsModal.tsx`):** нажатие «Разрешить принудительно» (в окне перехвата или на экране «Обзор») сохраняет пару `(provider, exit_ip)` в `trusted_exceptions` в `state.json` (переживает перезапуски и смены сети); в «Настройках» добавлены просмотр активных исключений, удаление отдельных записей (`remove_trusted_exception`) и полная очистка (`clear_trusted_exceptions`).
* **Пер-сервисные тумблеры мониторинга ИИ (`state/mod.rs`, `commands/audit.rs`, `proxy/pac.rs`, `proxy/server.rs`, `proxy/guard.rs`, `SettingsModal.tsx`):** в «Настройках» добавлены отдельные переключатели мониторинга для **Claude**, **ChatGPT** и **Gemini** (`disabled_providers`, команда `set_provider_monitoring`); отключённый провайдер исключается из фоновых проверок `NetworkGuard`, генерации PAC (`get_all_ai_domains_filtered`) и проксирования, включая общие домены Google при выключении Gemini.

### Изменено
* **Понятный интерфейс для ВПН Заставы и рекомендованных хостингов (`src/features/connect/`, `src/features/guides/`, `src/shared/copy/ru/`):** переименован «Ключ Заставы» → **«ВПН Заставы»**, добавлена зелёная кнопка **«Получить ВПН»**, удалены пустые окна промокодов, а стрелка у рекомендованных хостингов заменена на понятную кнопку **«Перейти»**.
* **Политика `Yellow` vs `Critical` в щите ИИ-сервисов (`proxy/guard.rs`, `OverviewScreen.tsx`, `useOverviewModel.ts`):** некритичные `Yellow`-предупреждения (страны `KZ`, `RS`, часовой пояс, предупреждение AI Studio и др.) больше не останавливают трафик и не вызывают всплывающих модалок перехвата, оставаясь информативными в интерфейсе; убраны тихие авто-блокировки на `Yellow`.

### Исправлено
* **Надёжное ядро при обрыве и восстановлении VPN (`proxy/guard.rs`, `proxy/hold_queue.rs`, `proxy/server.rs`, `auditor/network.rs`, `auditor/history.rs`, `tray/events.rs`):**
  * устранена 1-секундная перезагрузка аудита `ProbeRegular`, восстановлен мгновенный `Gate::Pending` с асинхронным `alert_first` при смене сети;
  * устранены «осиротевшие» 60-секундные таймауты `HoldQueue` за счёт `HoldResolution::Superseded` и счётчика `restore_epoch`;
  * устранена гонка кэша в `NetworkResolver` с помощью `cache_generation`;
  * исправлен ложный возврат в «СТОП СЕТИ» при возврате на закреплённый IP (`apply_pinned_travel_grace`);
  * починен клик **«Снять СТОП СЕТИ»** в системном трее.
* **Честный статус `Antigravity` в «Покрытии» (`proxy/coverage.rs`):** исправлена ложная отметка `Configured` для `Antigravity` — теперь отображается реальный статус до запуска с переменными прокси.
* **Создание задачи планировщика `CoworkVMServiceManualGuard` на Windows (`cowork_guard.rs`):** XML задания кодируется в `UTF-16 LE` с BOM (`encode_utf16_le_with_bom`) и приведено к валидной XSD-схеме Task Scheduler 1.2 (удалён недопустимый `<LogonType>ServiceAccount</LogonType>` для `S-1-5-18`), добавлена предварительная валидация (`validate_windows_task_xml`), декодирование `UTF-16 LE` вывода утилит (`decode_windows_cmd_text`), резервный перевод службы через `SYSTEM`-задачу при `ERROR_ACCESS_DENIED` к ключу реестра/SCM и проброс точной диагностики ошибки из elevated-процесса (`--error-file`).
* **Поведение `NetworkGuard` при старте, авто-восстановлении и повторных алертах (`proxy/guard.rs`, `proxy/hold_queue.rs`, `OverviewScreen.tsx`):**
  * добавлено тихое авто-снятие блокировок при восстановлении допустимого IP и отсутствии критических проверок;
  * убран ложный алерт при старте приложения на закреплённом или допустимом IP (`report_allowed_for_state`);
  * подавлены повторные модальные алерты для уже заблокированных сервисов;
  * устранена параллельная гонка при снятии блокировки и разрешении сервиса на экране «Обзор» (`executeAllowSequence`).
* **Надёжность мультиаккаунтинга и привязки ключей к профилю (`auditor/profile_switcher.rs`, `commands/claude.rs`, `commands/routes.rs`, `app.rs`, `routing/mod.rs`, `tray/menu.rs`, `tray/events.rs`, `ProfilesSection.tsx`):**
  * изолирована привязка `pinned_ips["anthropic"]` без затирания `default` и добавлена стартовая синхронизация активного профиля (`reconcile_active_profile_on_startup`);
  * при смене профиля или ключа автоматически снимаются устаревшие блоки и сессионные уступки (`clear_provider_blocks_and_session`);
  * все операции чтения/записи `profiles.json` сериализованы через `PROFILES_LOCK`;
  * исправлено удаление активного профиля (`delete_claude_profile_in` корректно переключается на резервный профиль до удаления, не перезаписывая его);
  * при удалении маршрута, привязанного к активному профилю, маршрут переводится в `invalidate_profile_route` (`DanglingBinding` / fail-closed) вместо тихого отката на прямой выход;
  * добавлено живое обновление подменю профилей в трее (`refresh_profiles_submenu`) и синхронизация списка маршрутов/состояния в UI (`ProfilesSection.tsx`, `useTrayEvents.ts`).

---

## [2.2.1] — 2026-11-15

Патч-релиз с тихими сетевыми пробами без раскрытия Заставы и домашнего IP, устойчивым DNS-резолвом ключей на Windows поверх Happ VPN (`os error 11001`), снятием эвристических триггеров антивирусов (`BroPass`), синхронизацией тумблеров защиты и точечными доработками интерфейса.

### Изменено
* **Управление браузерными политиками и страж `CoworkVMService` на Windows (`sysproxy/browser_policies.rs`, `cowork_guard.rs`, `proxy/coverage.rs`, `main.rs`):** на Windows убрано сканирование каталогов профилей браузеров (`User Data`/`Local State`/`Preferences`) и запуск скрытых команд PowerShell (`-EncodedCommand`); управление браузерами на Windows полностью опирается на официальные политики реестра `HKCU\Software\Policies` и системный PAC (`AutoConfigURL`), а установка стража `CoworkVMService` выполняется через нативный Win32 `ShellExecuteExW` (`runas`, `SW_HIDE`) с флагом `--install-cowork-guard`.
* **Уточнение связанных строк защиты и состояния «Без защиты» (`OverviewScreen.tsx`, `src/shared/copy/ru/overview.ts`, `src/shared/copy/ru/toasts.ts`):** при выключенной системной защите карточки провайдеров переходят в нейтральный статус «Без защиты» вместо устаревших красных/зелёных индикаторов; у строк «Браузеры» и «Десктопные приложения» добавлена явная подпись и подсказка о том, что они переключаются общим системным прокси, а у кнопки «Остановить сеть» / «Возобновить сеть» — поясняющая `!`-подсказка.

### Исправлено
* **Приватность сетевых проб (`auditor/network.rs`, `auditor/mod.rs`, `proxy/guard.rs`):** удалён заголовок `User-Agent: Zastava/1.0` (заменён на нейтральный браузерный `NEUTRAL_USER_AGENT`), а при отсутствии привязанного маршрута (`route: None`) запрещены прямые пробы с домашнего IP пользователя на `claude.ai` и `chatgpt.com` — проверка использует нейтральный `https://1.1.1.1/cdn-cgi/trace` (или активный `chained_proxy`).
* **Ошибка `os error 11001` при старте маршрута поверх Happ VPN / нестабильного DNS на Windows (`routing/net.rs`, `auditor/network.rs`, `commands/sysproxy.rs`):** в `resolve_entry_checked` добавлены короткие повторные попытки системного DNS, резервный резолв через `hickory-resolver` и DoH (`1.1.1.1/dns-query`, `dns.google/resolve`) с проверкой IP через `check_entry_ip`, а также потокобезопасный in-memory кэш (TTL 60 с, stale-on-error 15 мин); в `checked_entry_addr` разделены ошибки DNS-резолва и отклонения политикой; в снимок `get_error_diagnostics` добавлены активные TUN/VPN-адаптеры и их DNS-серверы (`parse_windows_ipconfig_snapshot`).
* **Ложные срабатывания антивирусов `BroPass` на Windows (`sysproxy/browser_policies.rs`, `cowork_guard.rs`):** устранены поведенческие и строковые эвристики, вызывавшие ложную реакцию Kaspersky и движков VirusTotal на неподписанный бинарник, при полном сохранении защиты браузеров, отключения QUIC/DoH и `CoworkVMService`.
* **Синхронизация тумблера «IDE и терминал» (`src/shared/hooks/useProtectionToggles.ts`):** после выключения или переключения системной защиты статус `cliProtected` принудительно обновляется через `checkCliProtectionStatus()`, чтобы строка «IDE и терминал» не оставалась ложно зелёной.
* **Компактность модалок, обрезка подсказок, видимость обновления и легенда покрытия (`CrashTestModal.tsx`, `alert.css`, `Tooltip.tsx`, `AppShell.tsx`, `AppHeader.tsx`, `Menu.tsx`, `Toast.tsx`, `CoverageSection.tsx`):** модальные окна адаптированы под экран без вертикальной прокрутки (`compact`), `!`-тултипы выравниваются с учётом границ окна (viewport clamping), в шапке добавлена заметная кнопка «Обновить» (`zs-update-pill`) и точка на меню, в баннере недоступного маршрута и тостах ошибок закреплена кнопка «Скопировать лог», а в «Покрытии» появилась сворачиваемая легенда «Что значат статусы».

---

## [2.2.0] — 2026-11-14

Релиз с полной совместимостью ключей Заставы поверх TUN VPN (V2Box Pro и др.), автоматическими PAC-политиками браузеров, мгновенной двухуровневой синхронизацией часового пояса для ИИ, DoH-проверкой спам-баз под FakeDNS, прелоадером выхода/обновления, обновлённым онбордингом и UX/диагностическим пакетом v2.2.

### Добавлено
* **Автоматическая PAC-политика браузеров, `Preferences` профилей Chromium и перезапуск в один клик поверх TUN VPN (`sysproxy/browser_policies.rs`, `proxy/coverage.rs`, `commands/coverage.rs`, `proxy/pac.rs`):** при включении защиты прописываются `ProxyMode = "pac_script"` и `ProxyPacUrl` (в дополнение к `QuicAllowed` и `DnsOverHttpsMode`), а также объект `"proxy"` в файлы `Preferences` профилей Chromium-браузеров (с отложенным согласованием после выхода и откатом через журнал владения); расширена поддержка браузеров (Comet, Yandex Browser, Opera, Opera GX, Dia, OpenAI Atlas, Chrome/Brave Beta) и ИИ-расширений, включая полные эндпоинты Google/Gemini; добавлены команда `reapply_browser_policies_cmd`, перезапуск браузеров в один клик с `--proxy-pac-url` и признаки `browser_pac_policy_active` / `browsers_needing_restart` в `CoverageSnapshot`.
* **Изолированная привязка IP, `ip_history` и `NetworkGuard` по маршрутам и провайдерам (`state/mod.rs`, `auditor/mod.rs`, `proxy/guard.rs`):** `pinned_ips: HashMap<String, String>` (с миграцией legacy `pinned_ip`) и `ip_history` изолированы по маршрутам (`ip_history_key_for_selection`), а блокировка `NetworkGuard` изолирована по конкретному провайдеру; исключены ложные срабатывания `Impossible Travel` и побочная блокировка других ИИ-провайдеров; сервисы на выделенном ключе Заставы получают статус `PINNED_BY_ZASTAVA_KEY` без конфликта с основным VPN.
* **Подписанный откат на предыдущие релизы GitHub (`updater/mod.rs`, настройки «Версия и откат»):** добавлена возможность безопасно откатиться на предыдущий релиз GitHub с проверкой криптоподписи minisign.
* **Резервный канал DoH для DNSBL (`auditor/dnsbl.rs`):** автоматический fallback на `https://dns.google/resolve` при получении Fake-IP или отказе системного резолвера (`< 2` ответивших зон).
* **Экран завершения работы и обновления (`ShutdownOverlay`, `sysproxy/cleanup.rs`, `tray/events.rs`, `updater/mod.rs`):** единая защита от повторной зачистки при выходе/обновлении и пошаговые события `app://shutdown-progress` по 4 этапам.
* **Быстрые действия в карточке VPN (`CoverageSection.tsx`):** кнопки «Перезапустить браузеры» (в один клик при открытых браузерах без PAC), «Привязать браузеры» / «Обновить привязку браузеров», «Перепроверить» и «Настройки сети ОС», спокойный информационный стиль при активной браузерной PAC-политике.
* **Режим «Скрыть IP» (`hide_ip_mode`):** переключатель в шапке (`AppShell.tsx`) и Tauri-команды `get_hide_ip_mode` / `set_hide_ip_mode` для маскировки IP-адресов и подсетей во всём UI.
* **Предупреждение о заблокированной стране и чистые подписи стран:** плашка-предупреждение в «Подключении» при выходе маршрута в санкционную страну для выбранного ИИ и чистый формат `Страна (CC)` без дублирования кода (`formatCountryWithCode`).
* **Причина перехвата (`gate_reason`) и пауза «До следующей смены сети»:** поле `gate_reason` в событиях перехвата, режим паузы `UntilNetworkChange` (`InterceptionAction::BlockUntilNetworkChange`) и команды `pause_until_network_change_cmd`, `set_guard_pause_mode_cmd`, `get_guard_pause_status_cmd`.
* **Экспорт очищенного диагностического отчёта и предпросмотр изменений:** команды `export_diagnostic_bundle_cmd` (санитизированный JSON без ключей, паролей и IP) и `preview_protection_changes_cmd` (список управляемых изменений в `system_pac`, `browser_policy`, `shell_rc`, `cli_settings`, `ide_settings`).
* **Обновлённый онбординг v2.2 (`src/features/onboarding/`):** переработан под ключи `zastava://` поверх VPN, разделение защиты браузеров и CLI/IDE, двухуровневый часовой пояс и 14 проверок; состояние перенесено в `state.json` (`onboarding_v2_2_done`, команды `get_onboarding_v2_2_done` / `set_onboarding_v2_2_done`).

### Изменено
* **Двухуровневая синхронизация часового пояса (`auditor/os_env.rs`, `TimezoneModal.tsx`, `CoverageSection.tsx`):** «Синхронизировать для ИИ» (*Рекомендуется*) переводит проверку часового пояса в зелёный статус `TIMEZONE_SYNCED_AI` для приложений, CLI и IDE без смены системных часов ОС; синхронизация часов ОС вынесена как необязательная опция для браузеров с ненавязчивым напоминанием для браузеров/расширений в «Покрытии» и окне часового пояса.
* **Изоляция проверок на ключах Заставы (`auditor/probes/stun.rs`, `auditor/leaks.rs`, `auditor/mod.rs`):** для сервисов на выделенном ключе Заставы исключены ложные предупреждения `UDP_STUN_MISMATCH` (`UDP_KEY_TCP_PROTECTED` при зарубежном/заблокированном UDP и отключённом QUIC), а также ложные расхождения стран для `dns_country` и `ipv6`.

### Исправлено
* **Работа с Happ Plus и AmneziaVPN на macOS без ошибки временного DNS при включении защиты (`sysproxy/macos.rs`, `sysproxy/platform.rs`, `sysproxy/mod.rs`, `proxy/coverage.rs`):** обнаружение временных DNS VPN (`temp_dns_overrides`) больше не прерывает `enable_with_mode` и `toggle_sysproxy(true)` — системный `networksetup` PAC бережно откладывается (`os_pac_deferred`), а управляемые PAC-политики браузеров и защита CLI/IDE включаются сразу (с автоматическим доприменением системного PAC после отключения VPN); в `RealPlatform::temp_dns_overrides` отфильтрованы неактивные физические службы без `State:/Network/Service/*/IPv4|IPv6`, чтобы устаревшие записи на отключённых адаптерах (например, `P30T`) не блокировали включение и откат.
* **Мгновенная инвалидация кэша часового пояса (`auditor/cache.rs`, `commands/sysproxy.rs`, `useGatewayState.ts`):** включение `system_tz` и `sync_ai_tz_enabled`/`sync_ai_tz_active` в ключ кэша `cache.os`, немедленный сброс кэша при любом действии с TZ и принудительное обновление отчётов всех трёх провайдеров.
* **DNS-проба под FakeDNS (`auditor/probes/whoami.rs`):** `combine_sources` использует подтверждённый публичный DNS-резолвер, если второй источник вернул Fake-IP (`198.18.0.0/15`), и возвращает `Ok` (`DNS_TUN_FAKE_IP_SAFE`) в чистом Fake-IP режиме без резолверов РФ.
* **Таймаут IPv6-пробы за kill-switch VPN (`auditor/leaks.rs`):** таймаут IPv6-пробы на хосте с IPv6 (или без ответа ОС) при блокировке со стороны VPN kill-switch корректно считается безопасным (`Ok`), а не сбоем проверки.
* **Сохранение завершающего переноса строки (`sysproxy/cli_protection.rs`):** при удалении блока Заставы из профилей оболочки (`restore_profile`) сохраняется исходный trailing newline.

---

## [2.1.2] — 2026-11-14

Релиз с жёстким перехватом браузерного ИИ-трафика (включая Google Gemini), синхронизацией системного часового пояса ОС, проверкой реального выхода до ИИ-сервисов и исправлением автозапуска на Windows 11 Pro.

### Добавлено
* **14-я проверка сети — реальный выход к ИИ-сервису (`claude_exit`, WP-13):** проверяет фактический выходной IP и страну напрямую до `claude.ai/cdn-cgi/trace`, `chatgpt.com/cdn-cgi/trace` и `ipinfo.io/json` через привязанный маршрут Gemini (привязка к провайдеру без маршрута для Gemini помечается «Не применимо»), с выводом `measured_via` на экране «Проверки».
* **Режим `split_tunnel_mode` в настройках (WP-13):** переключатель «Выборочная маршрутизация VPN (split tunneling)» с подсказкой добавить процесс `zastava` в правила VPN/TUN; в этом режиме не блокируются колебания `1.1.1.1` на общем маршруте и информационные срабатывания IPv6.
* **Синхронизация системного часового пояса ОС (`os_tz.rs`):** кнопка «Синхронизировать системный TZ» / «Восстановить» в настройках (через UAC `tzutil /s` и службу `tzautoupdate` на Windows; через запрос прав администратора `systemsetup -settimezone` и `com.apple.timezone.auto` на macOS). Исходное состояние сохраняется в `os_tz_baseline.json` и автоматически восстанавливается при выключении, выходе или восстановлении после сбоя; интерфейс напоминает перезапустить браузеры и Claude Desktop.
* **Журналируемые политики браузеров (`sysproxy/browser_policies.rs`):** при активном системном прокси отключают QUIC (`QuicAllowed = 0`) и встроенный DoH (`DnsOverHttpsMode = "off"` для Chrome/Edge/Brave, `DNSOverHTTPS\Enabled = 0` для Firefox) через общий журнал владения с чистым откатом прежних значений при выключении или выходе.
* **Расширен справочник публичных DNS-операторов (`auditor/probes/public_dns.rs`):** добавлены диапазоны NextDNS, Control D, Mullvad DNS и дополнительные подсети Google Public DNS и Quad9.

### Изменено
* **Честный статус часового пояса (`auditor/os_env.rs`):** устранено ложное «зелёное» состояние — если подменены только переменные CLI (`TZ`), а системный пояс ОС не совпадает с поясом выходного IP, возвращается предупреждение `TIMEZONE_SYNCED_CLI_ONLY`.
* **Зелёный статус на «Обзоре» при временном сбое DNS-резолвера:** временный статус `Unknown` у проверок `dns` (индекс 6) и `dns_country` (индекс 10) не снижает общий балл ниже зелёной зоны и не окрашивает главный экран и строки сервисов в жёлтый цвет (за исключением fake-IP `DNS_WHOAMI_FAKE_IP`).
* **Таймауты и кэш DNS-пробы (`auditor/probes/whoami.rs`, `auditor/cache.rs`):** `WHOAMI_LIMIT` увеличен до `2500 мс`, `RESOLVER_UNKNOWN_TTL` увеличен с `5 с` до `25 с` (меньше лишних перепроб при временных таймаутах).

### Исправлено
* **Автозапуск и реестр на Windows 11 Pro (`win_reg.rs`):** все вызовы дочерних процессов `reg` / `reg.exe` заменены на нативный Win32 `advapi32` FFI в `sysproxy/platform.rs`, `auditor/seams.rs`, `cowork_guard.rs` и `autostart.rs` (устранена ошибка `0xc0000142` при автозапуске).
* **Утечки Google Gemini и перехват маршрутов:**
  * Синхронизированы все 34 домена Google/Gemini (включая `clients6.google.com`, `gemini.google`, `aisandbox-pa.googleapis.com`, `ai.google.dev`, `bard.google.com`, `deepmind.google`, `jules.google.com`, `accounts.google.com`, `ogs.google.com`, `apis.google.com`) между `rules/provider_matrix.json`, `proxy/pac.rs` и `auditor/geo_matrix.rs`;
  * Исправлено различие между привязкой «напрямую» и маршрутом по умолчанию (`DIRECT_ROUTE_ID = "__direct__"`);
  * Повышена надёжность цепочки PAC поверх VPN: сброс `HealGuard` при отключении VPN на macOS (`sysproxy/macos.rs`, `sysproxy/mod.rs`) и корректная цепочка `RegKind::ExpandSz` на Windows (`sysproxy/platform.rs`, `sysproxy/windows.rs`).
* **Стабильность DNS-пробы (`auditor/probes/whoami.rs`, `auditor/seams.rs`):** запрос A-записи `whoami.akamai.net` выполняется в обход системного кэша (`lookup_uncached`) в паре с TXT-запросом `o-o.myaddr.l.google.com`.

---

## [2.1.1] — 2026-11-13

Хотфикс по первым отзывам после релиза `2.1.0`.

### Исправлено
* **Проверка DNS-резолвера через VPN (`auditor::seams`, `whoami`):**
  * На macOS системный TXT-запрос теперь берёт активные достижимые резолверы из `scutil --dns` (только глобальные, если они есть, без гонки со scoped LAN DNS) и отфильтровывает `0.0.0.0`, `::`, link-local и `fec0:0:0:ffff::*` даже на fallback-пути;
  * На Windows системный TXT-запрос сначала идёт через `DnsQuery_W` (`dnsapi`) с флагами `DNS_QUERY_BYPASS_CACHE | DNS_QUERY_TREAT_AS_FQDN`, с безопасным fallback на `hickory-resolver`;
  * `WHOAMI_LIMIT` установлен в `2000 мс` (вместе с `GEO_TOTAL_LIMIT = 1800 мс` укладывается в `CHECK_LIMIT_IO = 4000 мс`), включены `attempts = 2`, `num_concurrent_reqs = 2` и `UDP + TCP`.
* **Нативное копирование логов («Скопировать лог»):** добавлена Tauri-команда `copy_text_to_clipboard` (`pbcopy` с UTF-8 `LANG`/`LC_ALL` на macOS, `CF_UNICODETEXT` с ретраями `OpenClipboard` на Windows), устраняющая потерю user activation в WebView после асинхронного сбора диагностики.
* **Выключение защиты поверх VPN с временными DNS (Happ Plus и др.):** добавлены `RecoveryReport::is_only_vpn_dns_deferred()` и префикс `TEMP_DNS_DEFERRED:` для `toggle_sysproxy(false)` и `force_clean_os_proxy_cmd`. UI корректно переводит тумблер в выключенное состояние с информационным пояснением вместо красной ошибки и противоречивого баннера, а сообщение в «Покрытии» про активный VPN стало яснее.
* **Диагностика macOS 27 (`26A428`):** расширено распознавание ошибок авторизации в `is_admin_auth_error`, добавлен вывод `macos_version` (`sw_vers`) в диагностический отчёт и очистка/проброс `last_os_error()` в детали ошибки `apply_pac`.

---

## [2.1.0] — 2026-11-13

Релиз про честные проверки, стабильный трей и безопасное восстановление сетевых настроек. Описание для пользователей — в разделе «Что нового» описания релиза.

### Добавлено
* Статус проверки **«Не удалось проверить»** (нейтральный, не «Чисто»): проверка, которая не выполнилась (таймаут, сбой, отказ резолвера), больше не считается пройденной. Итоги показываются как «N из M», при неполном отчёте — «Проверено частично».
* Проверки сети: всего **13**. Новые:
  * DNS-резолвер: какой DNS-сервер реально видит запросы (системный резолвер запрашивает `whoami.akamai.net` и `o-o.myaddr.l.google.com`);
  * UDP/STUN: идёт ли UDP мимо туннеля (STUN-серверы Cloudflare и Google).
* DNSBL: 5 зон (Spamhaus ZEN, DroneBL, Barracuda, SpamCop, UCEPROTECT уровня 1). Каждая зона проверяется контрольным адресом; «не в списке» засчитывается, только если ответили не менее двух зон.
* Тип адреса выхода внутри проверки «Провайдер адреса» (число проверок не меняется, их по-прежнему 13): хостинг, жилой или мобильный провайдер, выход Tor, массовый VPN или не определён. Хостинг не штрафуется: личный VPS — нормальный сценарий («Хостинг (ожидаемо для личного VPS)»). Замечание дают только выход Tor и адрес из пула массового VPN. Список выходов Tor загружается с `check.torproject.org/torbulkexitlist` раз в 6 часов; если он недоступен, проверка показывает «Не удалось проверить», а не «Чисто». Источник и лицензия каждой записи справочника `rules/dangerous_asns.json` указаны в поле `source`.
* Выход по IPv6: в отчёте появился признак `ipv6_exit`; проверки по спам-базам и списку Tor отмечаются «Не применимо» с пояснением на экране «Проверки».
* Окно предупреждения при смене IP открывается сразу. Страна и детали догружаются асинхронно; кнопка «Разрешить» активна после завершения проверки.
* «Покрытие приложений»: статусы по факту (подтверждено трафиком, настроено и ожидает первого запроса, неизвестно, не настроено); инструкция «Как настроить» с адресом шлюза; обновление статуса при возврате в окно; кнопка «Проверить снова».
* Режим покрытия CLI: **«Только ИИ-клиенты и IDE»** (по умолчанию) и **«Глобальный перехват терминала»** (в настройках).
* Независимый тумблер «Подменять часовой пояс и локаль для ИИ в терминале/IDE» (переменные `TZ`, `LANG`, `LC_TIME`).
* Журнал владения: Застава запоминает исходные значения настроек, которые меняет сама, и возвращает только их; чужие значения не трогаются. Команда `--cleanup`; удаление через установщик Windows возвращает настройки.
* Локальная сеть (`*.local`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `localhost`) не направляется через прокси: правило есть и в PAC, и в `NO_PROXY`.
* Шлюз для обычного трафика: HTTP-запросы без шифрования проксируются (вместо заглушки); при недоступном внешнем VPN или прокси трафик идёт напрямую; быстрый перебор IPv6 и IPv4 (RFC 8305, шаг 250 мс); кэш DNS.
* Бейджи на вкладках: число непройденных проверок на «Проверках»; красная точка на «Обзоре» при остановке или заморозке трафика.
* «Разрешить принудительно» для сервиса с подтверждением; действует до смены сети или перезапуска Заставы; автоснятие блока при возврате эталонного/разрешённого IP (`verify_and_restore_baseline_locked`) и корректный жёлтый статус трея при активной сессионной уступке.
* Автозапуск в трей (`--minimized`) на macOS (LaunchAgent) и Windows (`HKCU\...\Run` с очисткой при удалении) и страж службы `CoworkVMService` на Windows.
* Персональная привязка ключа маршрута `zastava://` к профилю Claude Desktop, предупреждения о скором истечении срока действия ключа, приоритизация проверок по провайдерам (Claude, ChatGPT, Gemini) и обновлённая матрица регионов.
* Встроенная проверка BIN карты и справочник платёжных адресов в разделе «Гайды → Оплата».
* Повторная настройка системного прокси macOS с запросом прав администратора (`toggle_sysproxy_privileged`) при ошибках авторизации `networksetup` (включая `Command requires admin privileges` и коды `-60005`..`-60008`), защита виртуальных интерфейсов `utun*` и кнопка **«Скопировать лог»** с санитизированным сетевым снимком в уведомлениях и баннерах ошибок.
* Кнопка **«Перезапустить Antigravity с защитой»** (macOS): после подтверждения Застава мягко закрывает Antigravity 2.x (без принудительного завершения) и открывает его заново с адресом шлюза в окружении; если приложение не закрылось за 15 секунд, ничего не запускается. Первый раз macOS спросит разрешение «Автоматизация».
* Фоновый запуск: окно и трей отвечают сразу, первые проверки стартуют параллельно и показывают состояние «Проверяем» до получения данных вместо ложных ошибок старта.
* Честный статус **Antigravity 2.x** (разделение редакторской сборки, 2.x и CLI; ручная команда с реальным адресом шлюза; предупреждение при трафике в обход шлюза).
* Структурированные коды отказа для кнопки «Разрешить» в окне перехвата (`AllowErrorCode`) и согласованный контракт шагов теста обрыва VPN между Rust и интерфейсом.

### Изменено
Изменения поведения по сравнению с 2.0.0:
* Застава не меняет настройки VPN-служб macOS (NetworkExtension, PPP, IPSec): системный PAC, цепочка и список исключений пишутся только в физические службы (Wi-Fi, Ethernet, USB, Thunderbolt). Остаток PAC версии 2.0.0 в VPN-службах снимается один раз и только у отключённого VPN; подключённый не трогается. Если системный прокси не действует поверх подключённого VPN, «Покрытие» говорит об этом и подсказывает, что делать.
* Покрытие CLI по умолчанию — «Только ИИ-клиенты и IDE»: обычный терминал, `npm`, `brew`, `git` и `cargo` работают напрямую. Перехват всего терминала включается в настройках.
* Подмена часового пояса и локали — отдельный тумблер. Используются только `TZ`, `LANG` и `LC_TIME`; `LC_ALL` не используется.
* Застава больше не пишет в `~/.zshenv`, а старый блок в нём вычищается. Прокси-переменные не выставляются в графическую сессию macOS через `launchctl`.
* Локальная сеть и принтеры не направляются через прокси.
* Часовой пояс IP сравнивается с системным по смещению UTC (допуск 1 час).
* Радар покрытия не запускает `lsof` для обычного (не ИИ) трафика.
* Апдейтер использует только штатный подписанный механизм; старый путь загрузки удалён.
* Проверки с неполным отчётом выводятся как «Проверено частично», а не как полностью пройденные.
* Адреса хостинга (Hetzner, DigitalOcean, Vultr и другие) больше не дают замечания «массовый хостинг/VPN»: это информативный тип «Хостинг». Замечание остаётся для пулов массовых VPN (M247, Datacamp) и выходов Tor; закреплённый IP снимает замечание про VPN-пул, но не про Tor.
* Проверка DNS-резолвера считает два разных адреса одного публичного провайдера (Cloudflare, Google, Quad9, OpenDNS, AdGuard) согласованными, а при расхождении показывает, что ответил каждый источник и что делать.
* Жёлтая точка на вкладке «Обзор» загорается только при реальном непокрытом ИИ-приложении или недействующем поверх VPN системном прокси; статус «Неизвестно» (JetBrains и др.) её не зажигает.

### Исправлено
* Застава не меняет настройки VPN-служб macOS: из-за этого подключённый VPN мог разорваться при первом запуске. Раньше при первом запуске после 2.0.0 каждая служба, включая VPN, получала подряд две записи («снять» остаток PAC и «поставить» заново); теперь физическая служба получает одну запись или ни одной, VPN-службы не получают ни одной.
* Самолечение системного PAC не воюет с VPN-клиентом, который сам переписывает PAC: после трёх таких переписываний за 120 с служба оставляется в покое до смены сети или перезапуска защиты.
* Устранена причина вылета трея при смене сети на macOS: все обращения к иконке и меню выполняются в главном потоке.
* Сбой проверки (таймаут, паника, ошибка источника) даёт статус «Не удалось проверить», а не «Чисто».
* Спам-база, которая не отвечает или отказывает резолверу, не даёт ложного «Чисто».
* Plain HTTP-запросы (например, `npm`, OCSP/CRL) больше не получают заглушку и проходят через шлюз.
* Перепроверка сети не обрывает загрузки, которые идут через шлюз.
* Устранён шторм вызовов `lsof` в радаре покрытия.
* Остатки 2.0.0 (блок в `~/.zshenv`, прокси-переменные в `launchctl`) вычищаются один раз и только по признакам, оставленным самой Заставой.
* Исправления интерфейса (меню «…», гайды).

### Безопасность
* Обновление устанавливается только после проверки подписи (minisign) по закреплённому публичному ключу. При ошибке проверки ничего не устанавливается.
* Защита проверки подписи апдейтера действует начиная с 2.1.0: обновление с 2.0.0 на 2.1.0 ещё идёт по прежней схеме.
* Приложение не подписано Apple Developer ID и Microsoft Authenticode: Gatekeeper и SmartScreen могут предупреждать.
* Журнал владения (`ownership/journal.json`) создаётся в версии 2.1.0 и не читается более старыми версиями. Откат на 2.0.0 после установки 2.1.0 не поддерживается.

---

## [2.0.0] — 2026-11-11

Крупный релиз с полной переработкой архитектуры ядра, переходом на собственную дизайн-систему, многосервисной маршрутизацией и поддержкой цепочки системного PAC.

### Добавлено
* **Модульная архитектура ядра Rust**: разделение монолитного `lib.rs` на специализированные модули `proxy/`, `routing/`, `commands/`, `sysproxy/` и тонкие IPC-обертки.
* **Маршрутизация по сервисам (`routes`)**:
  * Независимая привязка отдельных ключей и upstream-прокси к каждому ИИ-провайдеру (Claude, ChatGPT, Gemini, Antigravity).
  * Выбор приоритетного маршрута: `Profile Route -> Provider Route -> Default Route`.
  * Режим `fail-closed`: при недоступности маршрута трафик блокируется со статусом «Недоступен», исключая утечки в открытую сеть.
  * Сторож активных туннелей `RouteWatch` для непрерывного контроля доступности upstream-узлов.
* **Формат ключей `zastava://` v2**:
  * Поддержка нескольких входных нод (`entry[]`) с автоматическим отказоустойчивым переключением (failover).
  * Контроль заявленного IP выхода (`exit_ip`), пользовательские метки, страна и срок действия ключа.
  * Полная обратная совместимость с ключами формата v1.
* **Сквозное шифрование до входной ноды на `rustls`**:
  * Нативная поддержка HTTPS-прокси (CONNECT inside TLS) без использования сторонних бинарных утилит.
* **Цепочка системного PAC (PAC Chaining)**:
  * Бесконфликтная работа поверх любых VPN-клиентов (v2rayN, Throne, Hiddify, WireGuard, AmneziaWG, Happ, v2box).
  * Каскадная отдача трафика: ИИ-домены идут в шлюз Заставы `127.0.0.1:8899`, а весь остальной трафик системы возвращается в клиентский прокси пользователя.
  * Совместимость с TUN-режимом (loopback-адрес `127.0.0.1` не перехватывается туннелем, исключая FakeIP-конфликты `198.18.0.0/15`).
* **Мониторинг покрытия приложений (App Coverage)**:
  * Прозрачный учет приложений и CLI-процессов, реально направляющих трафик в шлюз.
* **Новый пользовательский интерфейс на Zastava DS**:
  * 5 вкладок: **Обзор**, **Подключение**, **Проверки**, **Бэкап**, **Гайды**.
  * Атомарные примитивы дизайн-системы в `src/ui/` (`Button`, `Badge`, `Switch`, `Row`, `Card`, `Stat`, `Field`, `Banner`, `Tabs`, `Dialog`, `Steps`, и др.).
  * Пошаговый 4-этапный онбординг для новых пользователей с автоматическим вердиктом сети.
  * Интерактивный краш-тест обрыва VPN (Safe Canary Probe): проверяет, как шлюз реагирует на обрыв туннеля.
* **Claude Vault**:
  * Изолированные профили Claude Desktop с уникальными `device_id` (`ant-device-registry.json`), изолированным кэшем и персональной привязкой ключей.
  * Резервное копирование контекста Claude Code (`~/.claude`): архивация истории, планов и долгосрочной памяти (`MEMORY.md`) с генерацией `RESTORE_PROMPT.md`.
  * Глубокая очистка сессионных меток с сохранением пользовательских MCP-конфигураций.
* **Инструменты контроля качества**:
  * Скрипт-страж `scripts/check-no-hex.mjs` и команда `pnpm lint:hex` для контроля правила «0 сырых hex-цветов во фронтенде».
  * Разделенный CI: быстрый запуск тестов для PR и релизная кросс-компиляция для тегов (macOS Universal + Windows x64).

### Изменено
* Полный переход на локальные шрифты `@fontsource/golos-text` и `@fontsource/jetbrains-mono` (удалены внешние запросы к Google Fonts).
* Удалены устаревшие шаблоны Vite/Tauri (`tauri.svg`, `vite.svg`, `react.svg`, команда `greet`).
* Удалены устаревшие служебные документы и дублирующиеся графические ассеты из репозитория.

### Безопасность
* Автоматическое маскирование паролей и учетных данных ключей в UI-моделях и логах ядра (`redacted_for_ui`).
* Строгая фильтрация адресов входных нод для предотвращения SSRF-атак на локальные и приватные подсети.

---

## [1.3.1] — 2026-11-10

### Добавлено
* Мгновенный запуск сетевого радара при старте приложения без задержки.
* Оптимизированное фоновое чтение системных таблиц маршрутизации.

### Исправлено
* Синхронизация часового пояса и системной таймзоны на Windows 11.
* Очистка шапки и стабилизация вкладки бэкапа профилей.

---

## [1.3.0] — 2026-11-09

### Добавлено
* Поддержка Throne TUN и расширение гео-матрицы доступности ИИ-сервисов.
* Дебют вкладки **Claude Vault** для управления профилями Claude Desktop.
* Брендированные подменю в системном трее / меню-баре.
* Угловые всплывающие уведомления при изменении сетевых маршрутов.
* Авто-правила переключения поведения шлюза по известным Wi-Fi сетям.

### Исправлено
* Обработка системного прокси и таймзон в Windows 11.
* Чистое удаление следов инсталлятора NSIS при деинсталляции на Windows.

---

## [1.2.0] — 2026-11-08

### Добавлено
* Тихий режим выполнения системных вызовов на Windows (`CREATE_NO_WINDOW`) без моргания окон `cmd.exe`.
* Интерактивный краш-тест обрыва VPN (Safe Canary Probe).
* Изоляция идентификаторов устройств Claude Desktop (`ant-device-registry.json`).
* Возможность полного отключения проверки автообновлений в настройках.

---

## [1.1.3] — 2026-11-06

### Добавлено
* Селективный 2-Hop шлюз (Custom Upstream Gateway) через SOCKS5/HTTP прокси.
* 12 контуров параллельного сетевого аудита (гео-матрица, DNSBL, IP Pinning, ASN, утечки IPv6, DNS-резолверы, таймзона, локаль).
* Модуль экспорта сессий и памяти Claude Code (`~/.claude`).
* Полупрозрачный HUD перехвата под чёлкой дисплея на macOS.

---

## [1.0.5] — 2026-11-05

### Добавлено
* Автоматическая конфигурация прокси `127.0.0.1:8899` для VS Code, Cursor и Claude Code.
* Автовосстановление исходных системных настроек при выходе из приложения.
