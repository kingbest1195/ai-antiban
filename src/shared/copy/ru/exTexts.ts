/**
 * Подсказки маскота на опасных и важных контролах (18 ключей `exTexts`).
 * Перенесено дословно из `design/v4-prototype/source/script.js` (§11.2).
 */

export type ExplainTone = "ok" | "warn" | "danger";

export type ExplainKey =
  | "protection"
  | "silence"
  | "strict"
  | "pin"
  | "drop"
  | "dropSilent"
  | "term"
  | "route"
  | "restart"
  | "clean"
  | "proxy"
  | "key"
  | "lock"
  | "restore"
  | "watch"
  | "stop"
  | "unpin"
  | "crash"
  | "protectionCheck"
  | "setupCode"
  | "telegramGuard";

export interface ExplainEntry {
  readonly tone: ExplainTone;
  readonly title: string;
  readonly text: string;
}

export interface ExplainContextState {
  readonly protectionOn?: boolean;
  readonly offConfirm?: boolean;
  readonly pinned?: boolean;
  readonly guardian?: boolean;
}

export const EX_TEXTS: Record<ExplainKey, ExplainEntry> = {
  protection: {
    tone: "danger",
    title: "Защита",
    text: "Выключите — и запросы к ИИ пойдут напрямую с вашего адреса. Банки и обычные сайты не изменятся. Включить обратно можно в любой момент.",
  },
  silence: {
    tone: "ok",
    title: "Тишина Claude",
    text: "Добавлю 8 параметров в настройки Claude Code и закрою адреса отчётов. Remote Control и кэш работают. Откат — этим же тумблером.",
  },
  strict: {
    tone: "warn",
    title: "Усиленная тишина",
    text: "Режет весь фоновый трафик Claude. Может отключить Remote Control, часовой кэш и автообновления — включайте, только если это важнее.",
  },
  pin: {
    tone: "warn",
    title: "Строгое закрепление",
    text: "Если адрес сменится хоть на минуту, запросы к ИИ встанут на паузу. Безопаснее, но паузы будут чаще.",
  },
  drop: {
    tone: "danger",
    title: "Если VPN отключился",
    text: "«Пропустить» отправит запросы напрямую с российского адреса — чаще всего банят именно так. Безопаснее «Спросить».",
  },
  dropSilent: {
    tone: "ok",
    title: "Остановить тихо",
    text: "Останавливаем запросы к ИИ без всплывающих окон, пока VPN не восстановится. Обычные сайты продолжают работать.",
  },
  term: {
    tone: "ok",
    title: "Терминал",
    text: "Весь терминал через защиту — медленнее, зато npm и pip не уйдут напрямую. «Только ИИ» быстрее и хватает большинству.",
  },
  route: {
    tone: "warn",
    title: "Маршрут сервиса",
    text: "Смена маршрута меняет адрес выхода. Если вы недавно оплатили подписку, не меняйте его 72 часа.",
  },
  restart: {
    tone: "ok",
    title: "Перезапуск программы",
    text: "Закрою и открою программу. Чаты и вкладки сохранятся, после этого её трафик пойдёт через меня.",
  },
  clean: {
    tone: "warn",
    title: "Очистка следов",
    text: "Удалю файлы входа и ID устройства. Переписки и настройки останутся, войти придётся заново.",
  },
  proxy: {
    tone: "warn",
    title: "Сброс прокси",
    text: "Верну интернет, если после VPN остался системный прокси. Защиту потом включите одной кнопкой.",
  },
  key: {
    tone: "warn",
    title: "Подключить ключ",
    text: "Проверю ключ и переведу на него сервисы. Адрес выхода сменится — после оплаты подписки лучше подождать 72 часа.",
  },
  lock: {
    tone: "ok",
    title: "Закрепить маршрут",
    text: "3 дня не дам менять страну и адрес — так свежий платёж не вызовет проверку.",
  },
  restore: {
    tone: "warn",
    title: "Восстановить копию",
    text: "Верну файлы правил и истории из этой копии. Текущие сначала сохраню отдельной копией — ничего не потеряется.",
  },
  watch: {
    tone: "danger",
    title: "Наблюдение за сервисом",
    text: "Выключите — и этот сервис пойдёт мимо меня, без защиты и без остановки при обрыве VPN.",
  },
  stop: {
    tone: "warn",
    title: "Остановить ИИ",
    text: "Все запросы к Claude, ChatGPT и Gemini встанут на паузу, пока не нажмёте «Возобновить». Банки и обычные сайты работают.",
  },
  unpin: {
    tone: "warn",
    title: "Закрепить адрес",
    text: "Запомню текущий адрес и буду следить, чтобы VPN его не менял.",
  },
  crash: {
    tone: "ok",
    title: "Тест обрыва",
    text: "Покажу, как остановлю запросы, если VPN пропадёт. Сеть по-настоящему не трогаю.",
  },
  protectionCheck: {
    tone: "ok",
    title: "Проверка защиты",
    text: "Покажу ваш уровень защиты от 0 до 100 и сколько дней всё работает без утечек.",
  },
  setupCode: {
    tone: "ok",
    title: "Код настройки",
    text: "Вставьте код ZSTV-XXXX-XXXX — покажу список изменений до записи. Без паролей и доступа к компьютеру, с откатом в один клик.",
  },
  telegramGuard: {
    tone: "ok",
    title: "Уведомления и пульт в Telegram",
    text: "Выключено по умолчанию: программа ничего не отправляет, пока вы сами не привяжете её 6-значным кодом из бота.",
  },
};

export const EXPLAIN_KEYS = Object.keys(EX_TEXTS) as ExplainKey[];

/** Возвращает динамический текст подсказки маскота с учётом состояния защиты и закрепления адреса. */
export function getExplainEntry(key: ExplainKey, ctx: ExplainContextState = {}): ExplainEntry {
  if (key === "protection") {
    if (ctx.offConfirm) {
      return {
        tone: "danger",
        title: "Защита",
        text: "Нажмите ещё раз, чтобы выключить. Если передумали — просто подождите, через 4 секунды всё отменится.",
      };
    }
    if (ctx.protectionOn === false) {
      return {
        tone: "danger",
        title: "Защита",
        text: "Включите — и запросы к ИИ снова пойдут только через безопасный адрес.",
      };
    }
    return EX_TEXTS.protection;
  }

  if (key === "unpin" && ctx.pinned) {
    return {
      tone: "warn",
      title: "Открепить адрес",
      text: "Перестану следить, что адрес не скачет. Если VPN подменит страну, я этого не замечу.",
    };
  }

  return EX_TEXTS[key];
}
