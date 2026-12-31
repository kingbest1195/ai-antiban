import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { CatalogAndToolsCard } from "./CatalogAndToolsCard";
import {
  CMD_3XUI_VLESS,
  CMD_SSH,
  CMD_VLESS_AUTO,
  CMD_XRAY_CASCADE,
  CMD_XRAY_CORE,
} from "./commands";
import {
  BLACKLISTED_PROVIDERS,
  GuidesV4Screen,
  VIRTUAL_CARD_PROVIDERS,
  VPS_PROVIDERS,
} from "./index";

describe("GuidesV4Screen", () => {
  it("рендерит VPS-тарифы, Amnezia с разделителями, без 3 лишних нижних карточек, и корректный каталог", () => {
    expect(VPS_PROVIDERS.length).toBeGreaterThan(0);
    expect(VIRTUAL_CARD_PROVIDERS.length).toBeGreaterThan(0);
    expect(BLACKLISTED_PROVIDERS.length).toBeGreaterThan(0);

    const html = renderToStaticMarkup(
      createElement(GuidesV4Screen, { onPinIp: vi.fn(), onNavigateToCleanRoom: vi.fn(), currentIp: "185.212.102.40" }),
    );
    expect(html).toContain("Гайды бесплатны.");
    expect(html).toContain("za5-hero za5-ton is-nite");
    expect(html).toContain("za5-sheet");
    expect(html).toContain("za5-guides-book");
    expect(html).toContain("za5-d2 za5-guides-hero__title");
    expect(html.indexOf('data-tour="guides-nav"')).toBeLessThan(html.indexOf("za5-guides-quick"));
    expect(html).toContain("za5-guides-card");
    expect(html).toContain("VPN с 1 января: что правда, а что миф");
    expect(html).toContain("Почему оплата картой РФ / несовпадение IP банит даже чистый аккаунт");
    expect(html).toContain("72–96 ч");
    expect(html).toContain("Открыть Чистую комнату");
    expect(html).toContain('<h3 class="zs-card__title">Свой сервер (VPS)</h3><span class="zs-badge zs-badge--ok">Бесплатно</span>');
    expect(html).toContain("HostVDS");
    expect(html).toContain('data-country="NL"');
    expect(html).toContain("Нидерланды");
    expect(html).toContain('data-country="US"');
    expect(html).toContain("США");
    expect(html).not.toContain("🇳🇱");
    expect(html).not.toContain("🇺🇸");
    expect(html).toContain("Amnezia");
    expect(html).toContain("Без кода");
    expect(html).toContain("Данные из письма:");
    expect(html).toContain("Скачать Amnezia");
    expect(html).toContain("guides-screens");
    expect(html).toContain("guides-fallback");
    expect(html).toContain("Закрепить IP");
    expect(html).not.toContain("za-guides");
    expect(html).not.toContain("Письмо от хостинга");
    expect(html).not.toContain("Вход по SSH");
    expect(html).not.toContain("Закрепление адреса");

    const catalogHtml = renderToStaticMarkup(createElement(CatalogAndToolsCard));
    expect(catalogHtml).toContain("guides-catalog__list");
    expect(catalogHtml).toContain("guides-catalog__item");
    expect(catalogHtml).toContain("guides-catalog__head");
    expect(catalogHtml).toContain("guides-catalog__body");
    expect(catalogHtml).toContain("Подарить другу 5 дней");
    expect(catalogHtml).toContain("5 дней и 2 ГБ чистого прокси без карты");
    expect(catalogHtml).toContain("Прокси для ИИ — 5 дней бесплатно");
    expect(catalogHtml).toContain("0 ₽ на 5 дней");
    expect(catalogHtml).toContain("Получить 5 дней Прокси для ИИ");
    expect(catalogHtml).toContain("5 / 15 / 50 ГБ");
    expect(catalogHtml).toContain("10–12 стран");
    expect(catalogHtml).toContain("Настройка под ключ — 4 990 ₽");
    expect(catalogHtml).not.toContain("3 / 12 / 50 ГБ");
    expect(catalogHtml).not.toContain("3 дня");
    expect(catalogHtml).not.toContain("VPN для ИИ");
  });

  it("рендерит CopyBlock-команды в разделе VLESS (CMD_SSH, CMD_VLESS_AUTO, CMD_3XUI_VLESS)", () => {
    const html = renderToStaticMarkup(
      createElement(GuidesV4Screen, {
        initialGuide: "vless_one_cmd",
        onPinIp: vi.fn(),
        currentIp: "185.212.102.40",
      }),
    );
    expect(html).toContain(CMD_SSH.command);
    expect(html).toContain(CMD_VLESS_AUTO.command.replace(/</g, "&lt;"));
    expect(html).toContain(CMD_3XUI_VLESS.command.replace(/</g, "&lt;"));
    expect(html).toContain("Закрепить IP");
    expect(html).toContain("Отдельный клиент ставить не обязательно");
    expect(html).toContain("Hiddify ↗");
    expect(html).toContain("v2rayN ↗");
    expect(html).toContain("Streisand ↗");
  });

  it("рендерит CopyBlock-команды в разделе Каскад (CMD_XRAY_CORE, CMD_XRAY_CASCADE)", () => {
    const html = renderToStaticMarkup(
      createElement(GuidesV4Screen, {
        initialGuide: "cascade",
        onPinIp: vi.fn(),
        currentIp: "185.212.102.40",
      }),
    );
    expect(html).toContain(CMD_XRAY_CORE.command);
    expect(html).toContain(CMD_XRAY_CASCADE.command);
    expect(html).toContain("Закрепить IP");
    expect(html).toContain("Hiddify ↗");
    expect(html).toContain("v2rayN ↗");
    expect(html).toContain("Streisand ↗");
  });

  it("включает таб оплаты с виртуальными картами, нюансами, правилами 72ч/72ч и чёрным списком", () => {
    const payHtml = renderToStaticMarkup(
      createElement(GuidesV4Screen, { initialGuide: "02-safe-payment-cards" }),
    );
    expect(payHtml).toContain(VIRTUAL_CARD_PROVIDERS[0].name);
    expect(payHtml).toContain("СберБанк Онлайн");
    expect(payHtml).toContain("Открыть tbank.ru ↗");
    expect(payHtml).toContain("СберБанк Онлайн ↗");
    expect(payHtml).toContain("Открыть tbcbank.ge ↗");
    expect(payHtml).toContain("Unired ↗");
    expect(payHtml).toContain("Важные нюансы");
    expect(payHtml).toContain("Главные правила оплаты и 72 ч защиты");
    expect(payHtml).toContain("российский номер РФ");
    expect(payHtml).toContain("не Казахстан");
    expect(payHtml).toContain(BLACKLISTED_PROVIDERS[0].name);
  });

  it("рендерит блок «Номер для SMS» с 2 блоками без светофора/жаргона, с РФ +7 и CTA в Чистую комнату (Шаг 2)", () => {
    const onNavigateToCleanRoom = vi.fn();
    const smsHtml = renderToStaticMarkup(
      createElement(GuidesV4Screen, {
        initialGuide: "sms",
        onNavigateToCleanRoom,
      }),
    );
    expect(smsHtml).toContain("guides-sms--focused");
    expect(smsHtml).toContain("Номер для SMS");
    expect(smsHtml).toContain("Какой номер подойдёт под вашу задачу");
    expect(smsHtml).toContain("Чего точно не брать");
    expect(smsHtml).toContain("российский номер РФ");
    expect(smsHtml).toContain("+7");
    expect(smsHtml).toContain("не Казахстан");
    expect(smsHtml).toContain("Cellfie Грузия +995");
    expect(smsHtml).toContain("Т-Банка");
    expect(smsHtml).toContain("9eSIM");
    expect(smsHtml).toContain("Открыть cellfie.ge ↗");
    expect(smsHtml).toContain("9eSIM ↗");
    expect(smsHtml).toContain("Перейти в Чистую комнату (Шаг 2)");
    expect(smsHtml).not.toContain("Зелёное");
    expect(smsHtml).not.toContain("Жёлтое");
    expect(smsHtml).not.toContain("Красное");
    expect(smsHtml).not.toContain("Светофор");
    expect(smsHtml).not.toContain("HLR");
    expect(smsHtml).not.toContain("Non-VoIP");
    expect(smsHtml).not.toContain("OpenRouter");
    expect(smsHtml).not.toContain("охлаждения");
  });

  it("рендерит вкладку «Защита компьютера» с 4 понятными шагами без ручных команд терминала и жаргона", () => {
    const osHtml = renderToStaticMarkup(
      createElement(GuidesV4Screen, {
        initialGuide: "03-os-privacy-setup",
        currentIp: "185.212.102.40",
        onPinIp: vi.fn(),
        onSyncTimezone: vi.fn(),
        onNavigateToApps: vi.fn(),
        onNavigateToChecks: vi.fn(),
      }),
    );
    expect(osHtml).toContain("Время и часовой пояс");
    expect(osHtml).toContain("Программы и терминал");
    expect(osHtml).toContain("Codex");
    expect(osHtml).toContain("Antigravity");
    expect(osHtml).toContain("Покрыть только ИИ");
    expect(osHtml).toContain("Покрыть весь интернет");
    expect(osHtml).toContain("VPN Заставы");
    expect(osHtml).toContain("DNS, скрытие реального IP и утечки браузера");
    expect(osHtml).toContain("Закрепление рабочего IP");
    expect(osHtml).toContain("Синхронизировать");
    expect(osHtml).toContain("Настройки времени ОС");
    expect(osHtml).toContain("Открыть «Программы»");
    expect(osHtml).toContain("Открыть «Проверки»");
    expect(osHtml).toContain("Настройки сети ОС");
    expect(osHtml).toContain("Закрепить IP");
    expect(osHtml).not.toContain("sudo systemsetup");
    expect(osHtml).not.toContain("HTTP_PROXY");
    expect(osHtml).not.toContain(".zshrc");
    expect(osHtml).not.toContain("settings.json");
    expect(osHtml).not.toContain("CoreLocation");
    expect(osHtml).not.toContain("BSSID");
    expect(osHtml).not.toContain("DoH");
    expect(osHtml).not.toContain("Link-Local");
    expect(osHtml).not.toContain("часы macOS");
    expect(osHtml).toContain("&lt;ВАШ_ЧАСОВОЙ_ПОЯС&gt;");
    expect(osHtml).not.toContain("Europe/London");
    expect(osHtml).not.toContain("Europe/Amsterdam");
  });
});
