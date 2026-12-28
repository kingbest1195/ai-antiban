import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { FLAG_ASSET_COUNT, Flag, resolveFlagUrl } from "./Flag";

describe("Flag", () => {
  it("подключает все SVG-флаги из комплекта design/desktop-v5.1/flags (59 файлов)", () => {
    expect(FLAG_ASSET_COUNT).toBe(59);
  });

  it("нормализует поддерживаемые коды и возвращает непустой URL", () => {
    for (const code of ["NL", "nl", "UK", "US", "FI"]) {
      const url = resolveFlagUrl(code);
      expect(typeof url).toBe("string");
      expect(url && url.length > 0).toBe(true);
    }
    expect(resolveFlagUrl("UK")).toBe(resolveFlagUrl("GB"));
  });

  it("возвращает null для пустых, служебных и неизвестных кодов", () => {
    for (const code of ["", "--", "ZZ", null, undefined]) {
      expect(resolveFlagUrl(code)).toBeNull();
    }
  });

  it("рендерит img для известной страны и Globe-fallback для неизвестной", () => {
    const knownHtml = renderToStaticMarkup(
      createElement(Flag, { code: "uk", size: "lg", title: "Великобритания" }),
    );
    expect(knownHtml).toContain('data-country="GB"');
    expect(knownHtml).toContain('class="za-flag za-flag--lg za-flag--img"');
    expect(knownHtml).toContain('title="Великобритания"');
    expect(knownHtml).toContain('width="24"');
    expect(knownHtml).toContain('height="24"');
    expect(knownHtml).toContain("<img");
    expect(knownHtml).toContain('aria-hidden="true"');

    const fallbackHtml = renderToStaticMarkup(
      createElement(Flag, { code: "ZZ", size: 28 }),
    );
    expect(fallbackHtml).toContain('data-country="ZZ"');
    expect(fallbackHtml).toContain("za-flag--fallback");
    expect(fallbackHtml).toContain("<svg");
    expect(fallbackHtml).not.toContain("<img");
  });
});
