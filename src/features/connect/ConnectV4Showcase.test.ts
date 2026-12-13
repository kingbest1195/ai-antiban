import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { openUrl } from "@tauri-apps/plugin-opener";
import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { Button } from "../../ui";
import { ConnectV4Showcase } from "./ConnectV4Showcase";

const stateMock = vi.hoisted(() => ({ directCall: false }));

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: ((init: unknown) =>
      stateMock.directCall
        ? [typeof init === "function" ? (init as () => unknown)() : init, vi.fn()]
        : actual.useState(init)) as typeof actual.useState,
  };
});

vi.mock("@tauri-apps/plugin-opener", () => ({
  openUrl: vi.fn(async () => {}),
}));

function collectButtons(
  node: unknown,
  out: Array<{ label: string; onClick?: () => void }> = [],
): Array<{ label: string; onClick?: () => void }> {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const item of node) collectButtons(item, out);
    return out;
  }
  const el = node as ReactElement<{ children?: unknown; onClick?: () => void }>;
  if (el.type === Button && typeof el.props?.onClick === "function") {
    const text = typeof el.props.children === "string" ? el.props.children : "";
    out.push({ label: text, onClick: el.props.onClick });
  }
  if (el.props?.children) collectButtons(el.props.children, out);
  return out;
}

describe("ConnectV4Showcase", () => {
  it("рендерит чистые пункты Прокси для ИИ без дублей и с компактной сноской под тарифами", () => {
    const html = renderToStaticMarkup(
      createElement(ConnectV4Showcase, {
        routes: [],
        snapshot: null,
        hasRoutes: false,
        isLegacyConfigured: false,
        onOpenGuide: vi.fn(),
      }),
    );
    expect(html).toContain("Резидентские IP · 0% спам-рейтинг · 10–12 стран");
    expect(html).toContain("Домашние адреса — 100% андетект для антифрода ИИ");
    expect(html).toContain("10–12 стран на выбор: 🇺🇸 🇳🇱 🇩🇪 🇬🇧 🇫🇮 🇸🇪 🇵🇱 🇫🇷 🇨🇦 🇸🇬 (+ 🇯🇵 🇪🇪)");
    expect(html).toContain("Сайты .ru и банки идут напрямую — экономит трафик");
    expect(html).toContain("Включается в 1 клик на Mac и Windows");
    expect(html).toContain("После выбора в боте придёт ключ");
    expect(html).not.toContain("Что произойдёт после выбора — без сюрпризов");
    expect(html).not.toContain("NL, DE, SE, PL, GB, FR, US, CA, JP");
  });

  it("F2: выводит компактный блок 5-дневного триала, Zastava Pro (Rows-ритм) и выровненную сетку .za-grid2", () => {
    const props = {
      routes: [],
      snapshot: null,
      hasRoutes: false,
      isLegacyConfigured: false,
      onOpenGuide: vi.fn(),
    };
    const html = renderToStaticMarkup(createElement(ConnectV4Showcase, props));
    expect(html).toContain("Попробовать Прокси для ИИ бесплатно (5 дней)");
    expect(html).toContain("5 дней и 2 ГБ");
    expect(html).toContain("10–12 стран на выбор");
    expect(html).toContain("Получить 5 дней");
    expect(html).toContain("Подарить другу 5 дней");
    expect(html).toContain("Старт 5 ГБ");
    expect(html).toContain("590 ₽/мес");
    expect(html).toContain("Оптимум 15 ГБ");
    expect(html).toContain("890 ₽/мес");
    expect(html).toContain("Личный IP 50 ГБ");
    expect(html).toContain("1 490 ₽/мес");
    expect(html).toContain("Личный домашний IP (только для вас, без соседей)");
    expect(html).toContain("Zastava Pro · 199 ₽/мес");
    expect(html).toContain("490 ₽ / 3 мес · 3 дня бесплатно · до 3 ПК");
    expect(html).toContain("Полный пульт в Telegram (маршруты по ИИ, рестарт программ, бэкап)");
    expect(html).toContain("трекер прогрева 72ч и тревога при обрыве VPN");
    expect(html).toContain("za-stack");
    expect(html).not.toContain("390 ₽");
    expect(html).not.toContain("1/1");
    expect(html).toContain("za-grid2__card");
    expect(html).toContain("za-grid2__foot");
    expect(html).toContain("Свой VPN</span><span class=\"zs-badge zs-badge--ok\">Бесплатно</span>");
    expect(html).toContain("VPS от 180 ₽/мес у хостера · ваш личный сервер без посредников");
    expect(html).toContain("Друг получит 5 дней и 2 ГБ чистого резидентского прокси без карты — зайдёт в ИИ без риска бана");
    expect(html).toContain("Подарить 5 дней в Telegram");
    expect(html).toContain("Настройка под ключ · 4 990 ₽");
    expect(html).toContain("Созвон 45 минут");
    expect(html).not.toContain("790 ₽");
    expect(html).not.toContain("1 190 ₽");
    expect(html).not.toContain("1 390 ₽");
    expect(html).not.toContain("Настройка под ключ · 1 490 ₽");
    expect(html).not.toContain("чистом адресе США");

    stateMock.directCall = true;
    try {
      const tree = ConnectV4Showcase(props);
      const trialBtn = collectButtons(tree).find((b) => b.label === "Получить 5 дней");
      expect(trialBtn).toBeDefined();
      trialBtn!.onClick?.();
      expect(openUrl).toHaveBeenCalledWith(V4_TARIFFS_COPY.deepLinks.trial72h);
    } finally {
      stateMock.directCall = false;
    }
  });

  it("не рендерит лишнюю/вводящую в заблуждение карточку «Сейчас: ...» ни с маршрутами, ни без них", () => {
    const emptyHtml = renderToStaticMarkup(
      createElement(ConnectV4Showcase, {
        routes: [],
        snapshot: null,
        hasRoutes: false,
        isLegacyConfigured: false,
        onOpenGuide: vi.fn(),
      }),
    );
    expect(emptyHtml).not.toContain("Сейчас:");
    expect(emptyHtml).not.toContain("Маршруты настроены ниже");

    const routedHtml = renderToStaticMarkup(
      createElement(ConnectV4Showcase, {
        routes: [
          {
            id: "r-se",
            label: "Zastava · Швеция",
            country: "SE",
            exit_ip: "198.51.100.77",
            enabled: true,
            added_at: 1,
            entries: [],
            status: "active",
            is_default: true,
            bound_providers: ["anthropic"],
            is_profile_route: false,
          },
        ],
        snapshot: {
          routes: [],
          provider_routes: { anthropic: "r-se" },
          default_route_id: "r-se",
          effective: { anthropic: "r-se" },
          dangling: [],
        },
        hasRoutes: true,
        isLegacyConfigured: false,
        onOpenGuide: vi.fn(),
      }),
    );
    expect(routedHtml).not.toContain("Сейчас:");
    expect(routedHtml).not.toContain("Маршруты настроены ниже");
    expect(routedHtml).not.toContain("Можно добавить запасной ключ");
  });
});
