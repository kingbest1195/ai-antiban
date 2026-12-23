import type { IconName } from "../../ui";
import type { SearchIntentMeta } from "./searchEngine";
import type { ShellV4SectionId } from "./types";

export type IntentActionTarget =
  | { kind: "section"; section: ShellV4SectionId }
  | { kind: "connect-key" }
  | { kind: "guide"; guideId: string }
  | { kind: "sos"; branch: "persona" | "sms" | "payment" | "banned" }
  | { kind: "cleanroom"; tab: "launchpad" | "payment"; step?: number };

export interface IntentQuickActionSpec {
  id: string;
  label: string;
  where: string;
  icon: IconName;
  target: IntentActionTarget;
  hint: string;
  phrases: readonly string[];
  keywords: string;
  boost?: number;
}

/**
 * Обогащённые метаданные для 12 разделов и встроенных быстрых действий палитры.
 * Все пользовательские тексты (`hint`, `label`, `where`) строго на понятном русском без жаргона.
 */
export const PALETTE_INTENT_META: ReadonlyArray<SearchIntentMeta> = [
  {
    id: "nav:overview",
    hint: "Главный экран: статус защиты и советы",
    phrases: ["главный экран", "статус защиты", "всё ли в порядке", "сводка"],
    keywords: "обзор главная статус щит сводка overview home",
  },
  {
    id: "nav:apps",
    hint: "Какие программы под защитой, сайты и банки напрямую",
    phrases: ["российские сайты напрямую", "сбер не грузится", "макс не работает с впн", "госуслуги не открываются"],
    keywords: "программы сервисы браузер терминал добавить сайт домены банки сбер сбербанк госуслуги макс max озон яндекс напрямую без впн apps",
  },
  {
    id: "nav:claude",
    hint: "Тишина Claude, профили и защита переписок",
    phrases: ["настроить claude", "тишина клода", "профили клод"],
    keywords: "claude клод claude code коворк cowork телеметрия профили кэш кеш переписки антропик anthropic",
  },
  {
    id: "nav:antigravity",
    hint: "Снять гео-лок Antigravity, ошибка 400 и перенос правил",
    phrases: ["antigravity не работает", "войти в антигравити из рф", "антигравити ошибка 400", "снять гео-лок антигравити"],
    keywords: "antigravity антигравити антиграв гео-лок геолок регион ошибка 400 403 451 не открывается gemini google гугл телепорт контекст вход рф рб",
  },
  {
    id: "nav:connect",
    hint: "Код настройки, ключи, прокси и выбор страны выхода",
    phrases: ["ввести код настройки", "сменить страну прокси", "подключить ключ", "личный ip"],
    keywords: "подключение впн vpn прокси proxy ключ vless socks5 zastava:// код настройки zstv у меня есть код страна локация сервер тарифы connect",
  },
  {
    id: "nav:cleanroom",
    hint: "Новый аккаунт без следов, прогрев и проверка карты",
    phrases: ["как не получить бан", "новый аккаунт без следов", "проверить карту перед оплатой"],
    keywords: "чистая комната песочница cleanroom новый аккаунт прогрев 72 часа карантин 72 браузер без следов оплата карта адрес сша",
  },
  {
    id: "nav:accounts",
    hint: "Оценка риска блокировки и защита от привязки следов",
    phrases: ["риск блокировки", "как не получить бан", "проверить риск бана"],
    keywords: "аккаунты риск блокировка бан следы отпечаток профили проверка личности persona accounts",
  },
  {
    id: "nav:bunker",
    hint: "Резервные копии чатов, правил и перенос памяти",
    phrases: ["сохранить чаты", "сделать копию чатов", "перенести память"],
    keywords: "бункер bunker копии чатов бэкап бекап резервная копия экспорт восстановление правила история",
  },
  {
    id: "nav:checks",
    hint: "Проверка защиты, уровень 0–100 и 14 проверок окружения",
    phrases: ["проверка защиты", "уровень защиты", "проверить окружение"],
    keywords: "проверки проверка защиты уровень защиты 14 проверок рентген чистота адреса часовой пояс",
  },
  {
    id: "nav:settings",
    hint: "Российские сайты напрямую, уведомления в Telegram и система",
    phrases: ["уведомления в телеграм", "российские сайты напрямую", "настройки программы"],
    keywords: "настройки поведение система автозапуск обновления часовой пояс уведомления пульт телеграм telegram тг сторож сайты напрямую сбер макс скрыть ip settings",
  },
  {
    id: "nav:guides",
    hint: "Гайды: где арендовать сервер, чем оплатить и приём SMS",
    phrases: ["как оплатить подписку картой", "где арендовать сервер", "прием смс виртуальный номер"],
    keywords: "гайды инструкции оплата картой виртуальная карта смс sms номер esim сервер vps amnezia каскад защита компьютера guides",
  },
  {
    id: "nav:sos",
    hint: "Помощь при бане, проверке личности, ошибке оплаты и 403",
    phrases: ["забанили клод что делать", "что делать при бане", "ошибка оплаты", "помощь при бане"],
    keywords: "помощь при бане sos бан забанили блокировка проверка личности паспорт селфи оплата 3ds 403 gemini смс",
  },
  { id: "quick:recheck", hint: "Открывает «Проверки» и запускает полную проверку", phrases: ["проверить защиту заново", "перепроверить всё"], keywords: "проверить снова обновить диагностика проверки тест уровень защиты" },
  { id: "quick:add-site", hint: "Открывает «Программы» для добавления своего домена", phrases: ["добавить свой сайт", "проксировать домен"], keywords: "добавить сайт домен сервис программа маршрутизация" },
  { id: "quick:claude-silence", hint: "Открывает «Claude» для защиты от лишней телеметрии", phrases: ["включить тишину клода", "защита claude code"], keywords: "тишина claude клод телеметрия безопасность приватность" },
  { id: "quick:proxy-tariffs", hint: "Открывает тарифы прокси и Личный IP в «Подключении»", phrases: ["тарифы прокси для ии", "купить личный ip"], keywords: "прокси тарифы цена личный ip 590 890 1490 под ключ 4990" },
  { id: "quick:paste-key", hint: "Открывает «Подключение» с фокусом на ввод ключа", phrases: ["вставить ключ подключения", "добавить свой прокси"], keywords: "вставить ключ прокси vless socks5 zastava:// подключить", boost: 10 },
  { id: "quick:open-sandbox", hint: "Открывает изолированный браузер в «Чистой комнате»", phrases: ["открыть чистый браузер", "запустить песочницу"], keywords: "песочница браузер чистая комната изолированный профиль новый аккаунт" },
  { id: "quick:backup-chats", hint: "Открывает «Бункер» для резервной копии переписок", phrases: ["сохранить резервную копию чатов", "бэкап claude"], keywords: "копия чатов бэкап бекап сохранить переписки бункер экспорт" },
  { id: "quick:sos-ban", hint: "Открывает помощь при бане: план спасения и Чистая комната", phrases: ["забанили клод что делать", "забанили клод", "claude заблокировал аккаунт", "бан аккаунта claude"], keywords: "забанили клод бан блокировка claude что делать помощь аккаунт отключен suspended disabled", boost: 30 },
  { id: "quick:check-updates", hint: "Проверяет свежую версию Заставы", phrases: ["проверить новую версию", "обновить заставу"], keywords: "обновление обновления версия апдейт релиз update" },
  { id: "quick:tour", hint: "Запускает интерактивный тур по кнопкам и разделам Заставы", phrases: ["запустить интерактивный тур", "как пользоваться", "обучение по программе", "показать подсказки", "интерактивный гид"], keywords: "тур обучение знакомство подсказки интерфейс гид как пользоваться помощь", boost: 15 },
  { id: "quick:bug-report", hint: "Открывает отправку безопасной диагностики без ключей, паролей и переписок", phrases: ["нашли баг", "отправить диагностику", "сообщить об ошибке", "не работает программа"], keywords: "баг ошибка проблема сломалось диагностика отчёт поддержка bug report", boost: 15 },
  { id: "quick:support", hint: "Открывает страницу поддержки проекта", phrases: ["поддержать разработку", "донат проекту"], keywords: "поддержать донат помощь проекту сообщество" },
  { id: "quick:hide-ip", hint: "Скрывает или показывает ваш адрес в интерфейсе", phrases: ["скрыть ip на стриме", "замаскировать адрес"], keywords: "скрыть ip адрес режим стрима маска скриншот" },
  { id: "quick:timezone", hint: "Открывает сверку часового пояса компьютера и страны выхода", phrases: ["исправить часовой пояс", "время не совпадает"], keywords: "часовой пояс время таймзона timezone часы" },
  { id: "quick:week-ai", hint: "Открывает статистику и карточку недели в ИИ", phrases: ["моя статистика в ии", "карточка недели"], keywords: "неделя ритм статистика карточка png" },
  { id: "quick:crash-test", hint: "Проверяет блокировку сети при обрыве соединения", phrases: ["проверить блокировку при обрыве", "тест обрыва связи"], keywords: "обрыв тест симуляция блокировка сети падение vpn" },
  { id: "quick:about", hint: "Показывает версию и сведения о программе", phrases: ["какая версия программы", "о заставе"], keywords: "версия о программе github справка" },
];

/** Новые быстрые действия по намерениям пользователя (Antigravity, код настройки, оплата, РФ-сервисы, Telegram). */
export const INTENT_QUICK_ACTIONS: readonly IntentQuickActionSpec[] = [
  {
    id: "quick:antigravity-unlock",
    label: "Снять гео-лок и войти в Antigravity",
    where: "Antigravity",
    icon: "globe",
    target: { kind: "section", section: "antigravity" },
    hint: "Щит Antigravity: 5 шагов входа из РФ и разбор ошибки 400",
    phrases: ["снять гео-лок антигравити", "антигравити ошибка 400", "антигравити ошибка 403", "антигравити не открывается", "antigravity не работает", "ошибка региона антигравити", "войти в антигравити"],
    keywords: "антигравити antigravity антиграв гео-лок геолок регион 400 403 451 не работает не открывается гугл google gemini сбросить вход щит",
    boost: 35,
  },
  {
    id: "quick:antigravity-teleport",
    label: "Перенести контекст проекта (Claude ↔ Antigravity)",
    where: "Antigravity",
    icon: "zap",
    target: { kind: "section", section: "antigravity" },
    hint: "Перенос инструкций между Claude, Antigravity и Codex в 1 клик",
    phrases: ["телепорт контекста", "перенести контекст в антигравити", "перенести правила проекта", "переезд из claude в codex"],
    keywords: "телепорт контекст перенос правила инструкции claude.md agents.md gemini.md кодекс codex редактор проект",
    boost: 30,
  },
  {
    id: "quick:setup-code",
    label: "У меня есть код настройки (ZSTV-XXXX-XXXX)",
    where: "Подключение",
    icon: "key",
    target: { kind: "connect-key" },
    hint: "Быстрый ввод кода настройки ZSTV-XXXX-XXXX без паролей и доступа к компьютеру",
    phrases: ["у меня есть код настройки", "ввести код настройки", "ввести код настройки zstv", "у меня есть код", "код настройки", "применить код под ключ"],
    keywords: "код настройки zstv ввести вставить активировать у меня есть код под ключ настройка одним кодом",
    boost: 35,
  },
  {
    id: "quick:change-country",
    label: "Сменить страну выхода или личный IP",
    where: "Подключение",
    icon: "globe",
    target: { kind: "section", section: "connect" },
    hint: "Выбор страны маршрута, тарифов и личного домашнего адреса без соседей",
    phrases: ["сменить страну прокси", "выбрать другую страну", "сменить локацию", "подключить личный ip"],
    keywords: "сменить страну прокси локация узел сервер личный домашний ip без соседей сша нидерланды германия финляндия великобритания",
    boost: 30,
  },
  {
    id: "quick:protection-check",
    label: "Проверка защиты и окружения",
    where: "Проверки",
    icon: "pulse",
    target: { kind: "section", section: "checks" },
    hint: "Уровень защиты 0–100, дни без утечек и быстрая автопроверка",
    phrases: ["проверка защиты", "уровень защиты", "проверить окружение перед запуском"],
    keywords: "проверка защиты уровень защиты рентген стрик дней без утечек чистота адреса зелёный свет",
    boost: 30,
  },
  {
    id: "quick:rf-direct",
    label: "Российские сайты и банки напрямую (без VPN)",
    where: "Настройки",
    icon: "shield",
    target: { kind: "section", section: "settings" },
    hint: "Сбер, Госуслуги, Max и банки работают напрямую мимо VPN",
    phrases: ["макс не работает с впн", "макс не видит впн", "сбер не грузится", "сбербанк не грузится", "госуслуги не грузятся", "российские сайты напрямую", "банки не работают с впн"],
    keywords: "российские сайты напрямую без впн макс max сбер сбербанк sber sberbank госуслуги банки озон вайлдберриз яндекс не грузится тормозит",
    boost: 35,
  },
  {
    id: "quick:telegram-guard",
    label: "Уведомления и пульт в Telegram",
    where: "Настройки",
    icon: "info",
    target: { kind: "section", section: "settings" },
    hint: "ТГ-сторож: уведомления об обрывах и управление по коду в Telegram",
    phrases: ["уведомления в телеграм", "пульт в телеграм", "тг сторож", "подключить telegram"],
    keywords: "уведомления пульт телеграм телеграмм telegram тг сторож алерты бот привязать код zastava pro",
    boost: 35,
  },
  {
    id: "quick:pay-guide",
    label: "Как оплатить подписку ИИ картой",
    where: "Гайды · Оплата",
    icon: "help",
    target: { kind: "guide", guideId: "02-safe-payment-cards" },
    hint: "Открывает вкладку оплаты в Гайдах: карты, App Store и правила",
    phrases: ["как оплатить подписку картой", "оплата подписки из россии", "чем оплатить claude и chatgpt"],
    keywords: "как оплатить подписку картой оплата карта виртуальная карта apple pay app store купить подписку claude chatgpt gemini",
    boost: 30,
  },
  {
    id: "quick:sms-guide",
    label: "Приём SMS и выбор номера для регистрации",
    where: "Гайды · Оплата",
    icon: "help",
    target: { kind: "guide", guideId: "02-safe-payment-cards#sms" },
    hint: "Открывает блок про SMS-номера: почему не работают активаторы и что выбрать",
    phrases: ["прием смс", "виртуальный номер", "где взять номер для смс", "не приходит смс"],
    keywords: "прием смс sms виртуальный номер esim физическая сим код подтверждения не приходит активатор",
    boost: 30,
  },
  {
    id: "quick:sos-payment",
    label: "Ошибка оплаты картой или отказ 3DS",
    where: "Помощь при бане",
    icon: "alert",
    target: { kind: "sos", branch: "payment" },
    hint: "Открывает ветку оплаты в Помощи: разбор отказов и проверка карты",
    phrases: ["ошибка оплаты", "карта отклонена", "не проходит платеж", "отказ 3ds"],
    keywords: "ошибка оплаты платеж не проходит отказ 3ds declined карта отклонена адрес сша штат",
    boost: 30,
  },
  {
    id: "quick:sos-gemini403",
    label: "Ошибка 403 в Gemini или гео-лок Google",
    where: "Помощь при бане",
    icon: "alert",
    target: { kind: "sos", branch: "banned" },
    hint: "Открывает инструкцию снятия гео-лока и сброс входа Gemini / Antigravity",
    phrases: ["403 gemini", "ошибка оплаты 403 gemini", "ошибка 403 в gemini", "снять гео-лок gemini"],
    keywords: "403 gemini гемини джемини ошибка гео-лок google гугл страна кэш входа",
    boost: 25,
  },
  {
    id: "quick:sos-persona",
    label: "Как не получить бан и пройти проверку личности",
    where: "Помощь при бане",
    icon: "alert",
    target: { kind: "sos", branch: "persona" },
    hint: "Открывает ветку проверки личности: что делать при запросе документов",
    phrases: ["как не получить бан", "запросили проверку личности", "что делать если просят паспорт"],
    keywords: "как не получить бан проверка личности паспорт селфи верификация persona внж",
    boost: 25,
  },
  {
    id: "quick:rent-vps",
    label: "Где арендовать свой сервер (VPS)",
    where: "Гайды · Сервер",
    icon: "help",
    target: { kind: "guide", guideId: "01-personal-vpn-15min" },
    hint: "Открывает гайд по аренде сервера и настройке за 15 минут",
    phrases: ["где арендовать сервер", "свой vpn сервер", "настроить amnezia"],
    keywords: "арендовать сервер vps впс amnezia каскад vless свой впн настройка",
    boost: 20,
  },
  {
    id: "quick:check-card-cleanroom",
    label: "Проверить карту и адрес перед оплатой",
    where: "Чистая комната",
    icon: "lock",
    target: { kind: "cleanroom", tab: "payment" },
    hint: "Открывает вкладку проверки карты и адреса в Чистой комнате",
    phrases: ["проверить карту перед оплатой", "как не получить бан при оплате"],
    keywords: "проверить карту перед оплатой адрес сша безналоговый штат прогрев чистая комната",
    boost: 25,
  },
  {
    id: "quick:quota-cockpit",
    label: "Квоты Codex / Claude и запасной аккаунт",
    where: "Обзор",
    icon: "pulse",
    target: { kind: "section", section: "overview" },
    hint: "Пульс квот Codex и Claude, лимиты сессии и быстрый переход на запасной аккаунт или план",
    phrases: ["квоты codex", "лимиты claude", "пульс квот", "запасной аэродром"],
    keywords: "квоты codex кодекс лимиты claude клод пульс квот запасной аэродром cockpit overview",
    boost: 35,
  },
  {
    id: "quick:antigravity-reanimator",
    label: "Восстановление Antigravity (FAILED_PRECONDITION)",
    where: "Antigravity",
    icon: "zap",
    target: { kind: "section", section: "antigravity" },
    hint: "Лечит ошибки запуска Antigravity, зависания и FAILED_PRECONDITION",
    phrases: ["реаниматор antigravity", "neon не работает", "failed_precondition"],
    keywords: "реаниматор antigravity антигравити neon неон не работает failed_precondition ошибка",
    boost: 35,
  },
  {
    id: "quick:agent-env-shield",
    label: "Щит среды агента и хук сторож-vpn.sh",
    where: "Проверки",
    icon: "shield",
    target: { kind: "section", section: "checks" },
    hint: "Проверка сторож-vpn хук, Unicode-правил и целостности mcp.json SHA256",
    phrases: ["сторож-vpn хук", "щит среды агента", "unicode rules", "mcp.json sha256"],
    keywords: "сторож-vpn.sh сторож vpn хук щит среды агента unicode rules mcp.json sha256 проверки",
    boost: 35,
  },
  {
    id: "quick:ai-creator-apps",
    label: "AI-креатор: Midjourney, Suno, Higgsfield, Runway, Kling",
    where: "Программы",
    icon: "globe",
    target: { kind: "section", section: "apps" },
    hint: "Пресет маршрутизации для креативных ИИ-сервисов и видеогенераторов",
    phrases: ["ai-креатор", "midjourney", "suno", "higgsfield", "runway", "kling"],
    keywords: "ai-креатор ai креатор midjourney миджорни suno суно higgsfield runway kling программы",
    boost: 35,
  },
  {
    id: "quick:sub-happ-pro",
    label: "Ссылка /sub/ для Happ и код ZSTV-PRO",
    where: "Подключение",
    icon: "key",
    target: { kind: "section", section: "connect" },
    hint: "Разделение: /sub/ для системного Happ и zastava://pro только для ИИ",
    phrases: ["ссылка sub happ", "zstv-pro", "zastava://pro"],
    keywords: "ссылка sub happ хэпп /sub/ zstv-pro zastava://pro подключение настройки",
    boost: 35,
  },
];

export const PALETTE_INTENT_META_MAP: ReadonlyMap<string, SearchIntentMeta> = new Map(
  [
    ...PALETTE_INTENT_META,
    ...INTENT_QUICK_ACTIONS.map((a) => ({
      id: a.id, hint: a.hint, phrases: a.phrases, keywords: a.keywords, boost: a.boost,
    })),
  ].map((entry) => [entry.id, entry]),
);
