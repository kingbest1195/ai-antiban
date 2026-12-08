import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { CatalogAndToolsCard } from "./CatalogAndToolsCard";
import {
  CMD_3XUI_VLESS,
  CMD_SSH,
  CMD_TZ_MAC,
  CMD_VLESS_AUTO,
  CMD_XRAY_CASCADE,
  CMD_XRAY_CORE,
  PROXY_EXPORT_LINE,
} from "./commands";
import {
  BLACKLISTED_PROVIDERS,
  GuidesV4Screen,
  VIRTUAL_CARD_PROVIDERS,
  VPS_PROVIDERS,
} from "./index";

describe("GuidesV4Screen", () => {
  it("рендерит VPS-тарифы с флагами стран, данные письма, Amnezia CTA и Pin IP", () => {
    expect(VPS_PROVIDERS.length).toBeGreaterThan(0);
    expect(VIRTUAL_CARD_PROVIDERS.length).toBeGreaterThan(0);
    expect(BLACKLISTED_PROVIDERS.length).toBeGreaterThan(0);

    const html = renderToStaticMarkup(
      createElement(GuidesV4Screen, { onPinIp: vi.fn(), currentIp: "185.212.102.40" }),
    );
    expect(html).toContain("Гайды бесплатны.");
    expect(html).toContain("HostVDS");
    expect(html).toContain("🇳🇱 Нидерланды");
    expect(html).toContain("🇺🇸 США");
    expect(html).toContain("Amnezia");
    expect(html).toContain("Без кода");
    expect(html).toContain("Данные из письма:");
    expect(html).toContain("Скачать Amnezia");
    expect(html).toContain("Закрепить IP");

    const catalogHtml = renderToStaticMarkup(createElement(CatalogAndToolsCard));
    expect(catalogHtml).toContain("Прокси для ИИ");
    expect(catalogHtml).toContain("3 / 10 / 50 ГБ");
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
  });

  it("включает таб оплаты с виртуальными картами, нюансами, правилами 96ч/72ч и чёрным списком", () => {
    const payHtml = renderToStaticMarkup(
      createElement(GuidesV4Screen, { initialGuide: "02-safe-payment-cards" }),
    );
    expect(payHtml).toContain(VIRTUAL_CARD_PROVIDERS[0].name);
    expect(payHtml).toContain("СберБанк Онлайн");
    expect(payHtml).toContain("Важные нюансы");
    expect(payHtml).toContain("Главные правила оплаты и 72 ч защиты");
    expect(payHtml).toContain(BLACKLISTED_PROVIDERS[0].name);
  });

  it("рендерит таб ОС с командами CMD_TZ_MAC, PROXY_EXPORT_LINE, DNS и Pin IP", () => {
    const osHtml = renderToStaticMarkup(
      createElement(GuidesV4Screen, {
        initialGuide: "03-os-privacy-setup",
        currentIp: "185.212.102.40",
        onPinIp: vi.fn(),
        onSyncTimezone: vi.fn(),
        onNavigateToApps: vi.fn(),
      }),
    );
    expect(osHtml).toContain(CMD_TZ_MAC.command);
    expect(osHtml).toContain("127.0.0.1:8899");
    expect(osHtml).toContain("1.1.1.1");
    expect(osHtml).toContain("8.8.8.8");
    expect(osHtml).toContain("Закрепить IP");
    expect(osHtml).toContain(PROXY_EXPORT_LINE.replace(/"/g, "&quot;"));
  });
});
