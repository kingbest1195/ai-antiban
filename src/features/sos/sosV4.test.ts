import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SosV4Screen } from "./SosV4Screen";

describe("SosV4Screen", () => {
  it("renders 4 Segmented tabs, anti-KYC PersonaBranch, and Gemini403Card", () => {
    const html = renderToStaticMarkup(
      createElement(SosV4Screen, {
        initialBranch: "persona",
        onNavigateToBunker: () => {},
      }),
    );

    expect(html).toContain("za-page");
    expect(html).toContain("za-seg");
    expect(html).toContain("Проверка личности");
    expect(html).toContain("СМС");
    expect(html).toContain("Оплата");
    expect(html).toContain("Бан");
    expect(html).toContain("Открыть Бункер");
    expect(html).toContain("Снять гео-лок");
  });

  it("renders BannedBranch with Clean Room jump when initialBranch=banned", () => {
    const html = renderToStaticMarkup(
      createElement(SosV4Screen, {
        initialBranch: "banned",
        onNavigateToCleanRoom: () => {},
      }),
    );

    expect(html).toContain("Чистую комнату");
    expect(html).toContain("Снять гео-лок");
  });
});
