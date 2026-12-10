import type { ShellV4SectionId } from "../shell-v4/types";

export interface TourStep {
  readonly id: string;
  readonly section: ShellV4SectionId;
  readonly targetId: string;
  readonly title: string;
  readonly text: string;
}

/** Разделы v4, покрытые интерактивным туром (в порядке навигации). */
export const TOUR_SECTION_IDS: readonly ShellV4SectionId[] = [
  "overview",
  "apps",
  "claude",
  "antigravity",
  "connect",
  "cleanroom",
  "accounts",
  "bunker",
  "checks",
  "guides",
  "settings",
];

function step(
  id: string,
  section: ShellV4SectionId,
  targetId: string,
  title: string,
  text: string,
): TourStep {
  return { id, section, targetId, title, text };
}

/** Шаги короткого интерактивного тура DS v4: простые формулировки без жаргона и v3-названий. */
export const TOUR_STEPS: readonly TourStep[] = [
  // Обзор (3 шага)
  step("overview-hero", "overview", "overview-hero", "Главный щит защиты",
    "Здесь видно, активна ли защита, какой адрес видят нейросети и насколько он надёжен. Справа — выключатель защиты и остановка ИИ."),
  step("overview-feed", "overview", "overview-feed", "Живая лента шлюза",
    "В реальном времени показывает, какие запросы к ИИ прошли под защитой, а какие попытки сбоя Застава остановила."),
  step("overview-advice", "overview", "overview-advice", "Понятные советы",
    "Если часовому поясу, подключению или программе нужна подстройка, здесь появится подсказка с кнопкой решения."),

  // Программы (2 шага)
  step("apps-services", "apps", "apps-services", "Статус нейросетей",
    "Показывает состояние Claude, ChatGPT, Gemini и Antigravity. Любой сервис можно перепроверить или разрешить вручную."),
  step("apps-coverage", "apps", "apps-coverage", "Программы, терминал и свои сайты",
    "Проверяет, какие браузеры и редакторы реально идут через Заставу. Ниже можно добавить свои сайты в список защиты."),

  // Claude (2 шага)
  step("claude-privacy", "claude", "claude-privacy", "Тишина Claude",
    "Выключает отправку лишних отчётов об ошибках, опросов и статистики в один клик. Сам Claude работает как обычно."),
  step("claude-profiles", "claude", "claude-profiles", "Профили и маршруты",
    "Позволяет переключать разные рабочие аккаунты Claude Desktop без смешивания сессий и привязывать свой маршрут."),

  // Antigravity (2 шага)
  step("antigravity-shield", "antigravity", "antigravity-shield", "Щит для Antigravity",
    "Проверяет пять причин проблем со входом: маршрут, часовой пояс, кэш входа и регион платёжного профиля."),
  step("antigravity-teleport", "antigravity", "antigravity-teleport", "Перенос правил проекта",
    "Аккуратно переносит ваши инструкции для нейросети между форматами Claude и Antigravity с резервной копией."),

  // Подключение (2 шага)
  step("connect-showcase", "connect", "connect-showcase", "Ваш VPN или отдельный адрес",
    "По умолчанию Застава бесплатно работает поверх вашего VPN. При желании здесь можно выбрать чистый адрес или свой сервер."),
  step("connect-key", "connect", "connect-key", "Подключение по ключу",
    "Вставьте ключ Заставы или адрес прокси — маршрут можно назначить сразу для всех нейросетей или отдельного сервиса."),

  // Чистая комната (3 шага)
  step("clean-room-audit", "cleanroom", "clean-room-audit", "Проверка перед стартом",
    "Перед регистрацией нового аккаунта проверяет адрес выхода, скрытие звонков браузера и историю блокировок."),
  step("clean-room-sandbox", "cleanroom", "clean-room-sandbox", "Изолированный браузер",
    "Запускает отдельное окно браузера под одну личность и один адрес — без старых куки и следов прошлых входов."),
  step("clean-room-steps", "cleanroom", "clean-room-steps", "План запуска и 96 часов прогрева",
    "Пошаговый список: подготовка чистой комнаты, безопасная оплата и спокойный 96-часовой прогрев без смены адреса."),

  // Аккаунты и риск (2 шага)
  step("accounts-risk", "accounts", "accounts-risk", "Оценка риска блокировки",
    "Показывает факторы, которые повышают шанс повторной проверки личности, и даёт кнопки для быстрого исправления."),
  step("accounts-traces", "accounts", "accounts-traces", "Очистка локальных следов",
    "Помогает безопасно выйти из настольных программ и убрать остатки старой сессии перед сменой аккаунта."),

  // Бункер (2 шага)
  step("bunker-summary", "bunker", "bunker-summary", "Копии чатов и правил",
    "Автоматически сохраняет переписки и настройки редакторов на ваш диск. При бане аккаунта копии останутся у вас."),
  step("bunker-history", "bunker", "bunker-history", "История и восстановление",
    "Любую сохранённую копию можно безопасно вернуть на место или перенести в другой формат."),

  // Проверки (2 шага)
  step("checks-preflight", "checks", "checks-preflight", "Зелёный свет перед работой",
    "Готовит окружение в один клик перед важной сессией и при необходимости умеет откатывать внесённые изменения."),
  step("checks-list", "checks", "checks-list", "14 проверок окружения",
    "Подробный разбор сети, адреса и часового пояса по каждому сервису. Успешные проверки для порядка свёрнуты вниз."),

  // Гайды (2 шага)
  step("guides-nav", "guides", "guides-nav", "Понятные инструкции",
    "Четыре вкладки без лишней теории: аренда сервера, безопасная оплата, защита компьютера и готовые решения."),
  step("guides-content", "guides", "guides-content", "Подсказки под ваш адрес",
    "Все советы учитывают текущую страну выхода, а готовые команды можно скопировать в один клик."),

  // Настройки (2 шага)
  step("settings-behavior", "settings", "settings-behavior", "Поведение и защита адреса",
    "Здесь настраиваются всплывающие предупреждения, строгая фиксация адреса и автоматический запуск Заставы."),
  step("settings-tour", "settings", "settings-tour", "Подсказки и обучение",
    "В любой момент здесь можно вернуть закрытые подсказки или снова запустить этот тур по интерфейсу."),
];

/** Возвращает шаги тура для одного раздела `ShellV4SectionId`. */
export function getTourStepsForSection(section: ShellV4SectionId): TourStep[] {
  return TOUR_STEPS.filter((s) => s.section === section);
}
