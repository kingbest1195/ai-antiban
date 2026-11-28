import type { ShellPage } from "../../shared/hooks";

export type TourPageId =
  | "home"
  | "services"
  | "clean-room"
  | "backup"
  | "connect"
  | "checks"
  | "guides";

export interface TourStep {
  id: string;
  targetId: string;
  title: string;
  body: string;
}

export const TOUR_STEPS_BY_PAGE: Record<TourPageId, readonly TourStep[]> = {
  home: [
    {
      id: "home-hero",
      targetId: "home-hero",
      title: "Главный экран и статус сети",
      body: "Здесь сразу видно, под защитой ли нейросети, из какой страны вы выходите и надёжен ли текущий адрес.",
    },
    {
      id: "home-power",
      targetId: "home-power",
      title: "Главный выключатель",
      body: "Одним нажатием включайте или ставьте на паузу защиту для браузеров, приложений и редакторов кода.",
    },
    {
      id: "home-sections",
      targetId: "home-sections",
      title: "Пять понятных разделов",
      body: "Нажимайте на нужную строку, чтобы настроить VPN, открыть чистый браузер, сохранить переписки или проверить сеть.",
    },
  ],
  services: [
    {
      id: "services-list",
      targetId: "services-list",
      title: "Состояние каждой нейросети",
      body: "Здесь показано, доступны ли Claude, ChatGPT и Gemini прямо сейчас и не остановлен ли доступ ради безопасности аккаунта.",
    },
    {
      id: "services-layers",
      targetId: "services-layers",
      title: "Что именно под защитой",
      body: "Выбирайте защиту браузеров, приложений, редакторов кода и терминала. Обычные сайты и банки при этом идут напрямую.",
    },
  ],
  "clean-room": [
    {
      id: "clean-room-audit",
      targetId: "clean-room-audit",
      title: "Проверка перед стартом",
      body: "Проверьте, не осталось ли следов прошлых входов и подходит ли ваш текущий адрес для нового аккаунта.",
    },
    {
      id: "clean-room-sandbox",
      targetId: "clean-room-sandbox",
      title: "Отдельный чистый браузер",
      body: "Создайте изолированное окно только для нейросетей — оно не смешивается с вашими обычными вкладками и историей.",
    },
    {
      id: "clean-room-steps",
      targetId: "clean-room-steps",
      title: "Пошаговый запуск и прогрев",
      body: "Двигайтесь от регистрации до 96 часов спокойного прогрева, чтобы новый аккаунт выглядел естественно и не вызвал проверок.",
    },
  ],
  backup: [
    {
      id: "backup-risk",
      targetId: "backup-risk",
      title: "Оценка риска проверки",
      body: "Следите, насколько спокойно сейчас работать в аккаунте, и исправляйте найденные замечания прямо по кнопке.",
    },
    {
      id: "backup-bunker",
      targetId: "backup-bunker",
      title: "Локальный Бункер переписок",
      body: "Копия ваших диалогов и проектов хранится на вашем компьютере — она сохранит историю при переезде или блокировке.",
    },
    {
      id: "backup-profiles",
      targetId: "backup-profiles",
      title: "Раздельные профили и план спасения",
      body: "Держите рабочие аккаунты отдельно друг от друга, а если уже пришла проверка — откройте пошаговый план спасения выше.",
    },
  ],
  connect: [
    {
      id: "connect-key",
      targetId: "connect-key",
      title: "Готовый ключ Заставы",
      body: "Если не хочется возиться с серверами, подключите готовый ключ в один клик — нейросети сразу пойдут через безопасный маршрут.",
    },
    {
      id: "connect-vps",
      targetId: "connect-vps",
      title: "Или свой личный сервер",
      body: "При желании можно добавить собственный сервер и при необходимости назначить отдельный маршрут для каждого сервиса.",
    },
  ],
  checks: [
    {
      id: "checks-verdict",
      targetId: "checks-verdict",
      title: "Итог по каждой нейросети",
      body: "Переключайте сервисы сверху, чтобы посмотреть оценку адреса, обновить проверку или протестировать защиту от обрыва.",
    },
    {
      id: "checks-list",
      targetId: "checks-list",
      title: "Подробные проверки и часовой пояс",
      body: "Если пункт отмечен жёлтым или красным, раскройте строку — внутри есть простое объяснение и кнопка исправления.",
    },
  ],
  guides: [
    {
      id: "guides-nav",
      targetId: "guides-nav",
      title: "Пошаговые инструкции",
      body: "Здесь собраны понятные гайды: как сделать свой VPN за 15 минут, безопасно оплатить подписку и настроить время на компьютере.",
    },
    {
      id: "guides-tools",
      targetId: "guides-tools",
      title: "Готовые маршруты и онлайн-инструменты",
      body: "Ниже всегда под рукой пропуск на 3 дня VPN в подарок другу и быстрые проверки на сайте Заставы.",
    },
  ],
};

export const TOUR_PAGE_IDS = Object.keys(TOUR_STEPS_BY_PAGE) as TourPageId[];

export function isTourPageId(page: ShellPage | string): page is TourPageId {
  return page in TOUR_STEPS_BY_PAGE;
}

export function getTourStepsForPage(page: ShellPage | string): readonly TourStep[] {
  return isTourPageId(page) ? TOUR_STEPS_BY_PAGE[page] : [];
}
