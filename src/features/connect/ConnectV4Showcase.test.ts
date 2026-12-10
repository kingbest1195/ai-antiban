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
  it("рендерит флаги и русские названия стран вместо сырых ISO-кодов", () => {
    const html = renderToStaticMarkup(
      createElement(ConnectV4Showcase, {
        routes: [],
        snapshot: null,
        hasRoutes: false,
        isLegacyConfigured: false,
        onOpenGuide: vi.fn(),
      }),
    );
    expect(html).toContain("🇳🇱 Нидерланды");
    expect(html).toContain("🇩🇪 Германия");
    expect(html).toContain("🇸🇪 Швеция");
    expect(html).toContain("🇵🇱 Польша");
    expect(html).toContain("🇬🇧 Великобритания");
    expect(html).toContain("🇫🇷 Франция");
    expect(html).toContain("🇺🇸 США");
    expect(html).toContain("🇨🇦 Канада");
    expect(html).toContain("🇯🇵 Япония");
    expect(html).not.toContain("NL, DE, SE, PL, GB, FR, US, CA, JP");
  });

  it("F2: выводит заметный блок 5-дневного триала Прокси для ИИ (2 ГБ) с переходом в бота", () => {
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
    expect(html).toContain("Получить 5 дней");
    expect(html).toContain("Подарить другу 5 дней");
    expect(html).toContain("Старт 3 ГБ");
    expect(html).toContain("790 ₽");
    expect(html).toContain("Профи 12 ГБ");
    expect(html).toContain("1 190 ₽");
    expect(html).toContain("Личный IP 50 ГБ");
    expect(html).toContain("1 390 ₽");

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
