import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  Collapse,
  Menu,
  Palette,
  RiskRing,
  Segmented,
  Sheet,
  computeRiskDash,
  computeSegmentedThumbFallback,
  filterPaletteItems,
  riskToneForScore,
} from "./index";

describe("DS v4 UI primitives (Node SSR)", () => {
  it("Segmented рендерит .za-seg, .za-seg__thumb и корректный SSR-сдвиг без DOM", () => {
    const html = renderToStaticMarkup(
      createElement(Segmented, {
        "aria-label": "Режим",
        value: "b",
        onChange: () => {},
        options: [
          { value: "a", label: "Первый" },
          { value: "b", label: "Второй" },
          { value: "c", label: "Третий" },
        ],
      }),
    );

    expect(html).toContain("za-seg");
    expect(html).toContain("zs-seg");
    expect(html).toContain("za-seg__thumb");
    expect(html).toContain("calc((100% - 6px) / 3)");
    expect(html).toContain("translateX(100%)");
    expect(html).toContain('aria-checked="true"');

    expect(computeSegmentedThumbFallback(2, 0)).toEqual({
      width: "calc((100% - 6px) / 2)",
      transform: "translateX(0%)",
    });
    expect(computeSegmentedThumbFallback(2, -1)).toBeUndefined();
  });

  it("Menu рендерит триггер в SSR и сохраняет совместимость API", () => {
    const html = renderToStaticMarkup(
      createElement(Menu, {
        label: "Действия с адресом",
        items: [
          { id: "copy", label: "Скопировать адрес", icon: "copy", onSelect: () => {} },
          { type: "separator", id: "sep" },
          { id: "danger", label: "Сбросить", tone: "danger", onSelect: () => {} },
        ],
      }),
    );

    expect(html).toContain("zs-menu");
    expect(html).toContain('aria-haspopup="menu"');
    expect(html).toContain('aria-expanded="false"');
  });

  it("Sheet рендерит .za-scrim--center и .za-sheet (и .za-sheet--wide), а при open=false возвращает пусто", () => {
    const closed = renderToStaticMarkup(
      createElement(Sheet, { open: false, onClose: () => {}, title: "Лист", children: "Текст" }),
    );
    expect(closed).toBe("");

    const opened = renderToStaticMarkup(
      createElement(Sheet, {
        open: true,
        wide: true,
        center: true,
        onClose: () => {},
        title: "Твой ритм в ИИ",
        children: createElement("p", null, "Статистика"),
      }),
    );
    expect(opened).toContain("za-scrim");
    expect(opened).toContain("za-scrim--center");
    expect(opened).toContain("za-sheet");
    expect(opened).toContain("za-sheet--wide");
    expect(opened).toContain("Твой ритм в ИИ");
  });

  it("Palette рендерит .za-pal/.za-palette и filterPaletteItems фильтрует команды без DOM", () => {
    const items = [
      { id: "site", label: "Добавить сайт", where: "Программы", icon: "globe" as const, onSelect: () => {} },
      { id: "bunker", label: "Создать копию", where: "Бункер", icon: "lock" as const, onSelect: () => {} },
      { id: "tz", label: "Сверить часовой пояс", where: "Настройки", icon: "key" as const, keywords: "timezone", onSelect: () => {} },
    ];

    expect(filterPaletteItems(items, "")).toHaveLength(3);
    expect(filterPaletteItems(items, "бункер").map((i) => i.id)).toEqual(["bunker"]);
    expect(filterPaletteItems(items, "TIMEZONE").map((i) => i.id)).toEqual(["tz"]);
    expect(filterPaletteItems(items, "несуществующее")).toHaveLength(0);

    const html = renderToStaticMarkup(
      createElement(Palette, { open: true, onClose: () => {}, items }),
    );
    expect(html).toContain("za-palette");
    expect(html).toContain("za-pal");
    expect(html).toContain("za-palette__input");
    expect(html).toContain("za-palette__list");
    expect(html).toContain("Добавить сайт");
  });

  it("Collapse рендерит .za-collapse и переключает .za-collapse--open", () => {
    const closed = renderToStaticMarkup(
      createElement(Collapse, { open: false, children: "Скрытый блок" }),
    );
    expect(closed).toContain("za-collapse");
    expect(closed).not.toContain("za-collapse--open");
    expect(closed).toContain('aria-hidden="true"');

    const opened = renderToStaticMarkup(
      createElement(Collapse, { open: true, children: "Открытый блок" }),
    );
    expect(opened).toContain("za-collapse");
    expect(opened).toContain("za-collapse--open");
    expect(opened).not.toContain('aria-hidden="true"');
  });

  it("RiskRing рендерит .za-ring, тона по порогам и stroke-dasharray", () => {
    expect(riskToneForScore(12)).toBe("ok");
    expect(riskToneForScore(25)).toBe("warn");
    expect(riskToneForScore(55)).toBe("danger");
    expect(computeRiskDash(0)).toBe("0.0");
    expect(computeRiskDash(50)).toBe("94.2");
    expect(computeRiskDash(100)).toBe("188.5");

    const okHtml = renderToStaticMarkup(createElement(RiskRing, { score: 12 }));
    expect(okHtml).toContain("za-ring");
    expect(okHtml).not.toContain("za-ring--warn");
    expect(okHtml).not.toContain("za-ring--danger");
    expect(okHtml).toContain("za-ring__val");
    expect(okHtml).toContain("stroke-dasharray:22.6 188.5");

    const dangerHtml = renderToStaticMarkup(createElement(RiskRing, { score: 80 }));
    expect(dangerHtml).toContain("za-ring--danger");
    expect(dangerHtml).toContain('aria-label="Риск: 80 из 100"');
  });
});
