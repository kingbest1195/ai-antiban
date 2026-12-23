import type { ShellV4SectionId } from "../shell-v4/types";

export interface TourStep {
  readonly id: string;
  readonly section: ShellV4SectionId;
  readonly targetId: string;
  readonly title: string;
  readonly text: string;
}

/** Разделы v4, покрытые интерактивным туром (в порядке 3 групп сайдбара + Гайды). */
export const TOUR_SECTION_IDS: readonly ShellV4SectionId[] = [
  "overview",
  "connect",
  "apps",
  "claude",
  "antigravity",
  "cleanroom",
  "accounts",
  "bunker",
  "checks",
  "settings",
  "guides",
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

/** Шаги интерактивного тура DS v4: живой русский язык без техжаргона и в согласии с единым глоссарием. */
export const TOUR_STEPS: readonly TourStep[] = [
  // Обзор (3 шага)
  step("overview-hero", "overview", "overview-hero", "Главный щит защиты",
    "Здесь видно, активна ли защита, какой адрес видят нейросети и насколько он чистый. Справа — выключатель защиты и пауза для ИИ."),
  step("overview-feed", "overview", "overview-feed", "Живая лента шлюза",
    "В реальном времени показывает, какие запросы к ИИ прошли под защитой, а какие попытки сбоя Застава остановила."),
  step("overview-advice", "overview", "overview-advice", "Понятные советы",
    "Если часовому поясу, подключению или программе нужна подстройка, здесь появится подсказка с кнопкой решения."),

  // Подключение (2 шага)
  step("connect-showcase", "connect", "connect-showcase", "Ваш VPN или VPN Заставы",
    "Застава бесплатно работает поверх вашего VPN — Happ, Amnezia или Outline. Если своего нет, здесь можно выбрать VPN Заставы или готовый сервер."),
  step("connect-key", "connect", "connect-key", "Ключ, подписка и режим покрытия",
    "Вставьте ключ, ссылку подписки или код настройки. Выберите, что прикрыть: «Покрыть только ИИ», «Покрыть весь интернет» или «Только один сервер»."),

  // Программы (2 шага)
  step("apps-services", "apps", "apps-services", "Статус нейросетей",
    "Показывает состояние Claude, ChatGPT, Gemini и Antigravity. Любой сервис можно перепроверить или разрешить вручную."),
  step("apps-coverage", "apps", "apps-coverage", "Программы, терминал и свои сайты",
    "Показывает, какие браузеры и редакторы уже идут через Заставу. Ниже добавляются свои сайты, а российские банки остаются напрямую."),

  // Claude (2 шага)
  step("claude-privacy", "claude", "claude-privacy", "Тишина Claude",
    "Отключает лишние отчёты об ошибках и фоновую статистику в один клик. Сам Claude работает как обычно."),
  step("claude-profiles", "claude", "claude-profiles", "Профили и маршруты",
    "Переключает рабочие аккаунты Claude Desktop без смешивания сессий и привязывает к каждому свой маршрут."),

  // Antigravity (2 шага)
  step("antigravity-shield", "antigravity", "antigravity-shield", "Щит для Antigravity",
    "Проверяет главные причины проблем со входом: маршрут, часовой пояс, кэш входа и страну профиля."),
  step("antigravity-teleport", "antigravity", "antigravity-teleport", "Перенос правил проекта",
    "Переносит ваши инструкции для нейросети между форматами Claude и Antigravity с резервной копией."),

  // Чистая комната (3 шага)
  step("clean-room-audit", "cleanroom", "clean-room-audit", "Проверка перед стартом",
    "Перед новым аккаунтом проверяет адрес выхода, защиту браузера от утечек и историю блокировок."),
  step("clean-room-sandbox", "cleanroom", "clean-room-sandbox", "Изолированный браузер",
    "Открывает отдельное окно браузера под один аккаунт и один адрес — без старых куки и следов прошлых входов."),
  step("clean-room-steps", "cleanroom", "clean-room-steps", "План запуска и 72 часа прогрева",
    "Пошаговый список: подготовка чистой комнаты, безопасная оплата и спокойные 72 часа прогрева без смены адреса."),

  // Аккаунты и риск (2 шага)
  step("accounts-risk", "accounts", "accounts-risk", "Оценка риска блокировки",
    "Показывает факторы, повышающие шанс повторной проверки личности, и даёт кнопки для быстрого исправления."),
  step("accounts-traces", "accounts", "accounts-traces", "Очистка локальных следов",
    "Безопасно завершает рабочую сессию в программах и убирает следы старого входа перед сменой аккаунта."),

  // Бункер (2 шага)
  step("bunker-summary", "bunker", "bunker-summary", "Копии чатов и правил",
    "Автоматически сохраняет переписки и настройки редакторов на ваш диск. При блокировке аккаунта копии останутся у вас."),
  step("bunker-history", "bunker", "bunker-history", "История и восстановление",
    "Любую сохранённую копию можно безопасно вернуть на место или перенести в другой формат."),

  // Проверки (2 шага)
  step("checks-preflight", "checks", "checks-preflight", "Зелёный свет перед работой",
    "Готовит окружение в один клик перед важной сессией и при необходимости умеет откатывать внесённые изменения."),
  step("checks-list", "checks", "checks-list", "14 проверок окружения",
    "Подробный разбор сети, адреса и часового пояса по каждому сервису. Успешные проверки свёрнуты вниз, чтобы не мешать."),

  // Настройки (2 шага)
  step("settings-behavior", "settings", "settings-behavior", "Поведение и защита адреса",
    "Настройка предупреждений при обрыве, строгого закрепления адреса и автоматического запуска Заставы."),
  step("settings-tour", "settings", "settings-tour", "Подсказки и обучение",
    "В любой момент здесь можно вернуть скрытые подсказки или снова запустить этот тур по Заставе."),

  // Гайды (2 шага)
  step("guides-nav", "guides", "guides-nav", "Понятные инструкции",
    "Аренда сервера, безопасная оплата, защита компьютера и готовые решения без лишней теории."),
  step("guides-content", "guides", "guides-content", "Советы под ваш адрес",
    "Все подсказки учитывают текущую страну выхода, а готовые команды копируются в один клик."),
];

/** Возвращает шаги тура для одного раздела `ShellV4SectionId`. */
export function getTourStepsForSection(section: ShellV4SectionId): TourStep[] {
  return TOUR_STEPS.filter((s) => s.section === section);
}
