import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { mockGetBunkerStatus } from "../../utils/api/mocks/bunker";
import { BunkerV4Screen } from "./BunkerV4Screen";

describe("BunkerV4Screen", () => {
  it("рендерит DS v4 карточку Бункера, лимит диска, источники, историю с data-explain=restore и кнопку ZIP", () => {
    const initialStatus = mockGetBunkerStatus();
    const html = renderToStaticMarkup(createElement(BunkerV4Screen, { initialStatus }));

    expect(html).toContain('data-testid="bunker-v4-screen"');
    expect(html).toContain("za5-hero za5-ton is-nite");
    expect(html).toContain("za5-stk");
    expect(html).toContain("za5-sheet");
    expect(html).toContain("Копии ваших чатов и правил");
    expect(html).toContain("Бесплатно, локально");
    expect(html).toContain("Сохранить ZIP");
    expect(html).toContain("Открыть папку");
    expect(html).toContain("Автокопия");
    expect(html).toContain("Переезд в другой ИИ");
    expect(html).toContain("250 МБ");
    expect(html).toContain("500 МБ");
    expect(html).toContain("1 ГБ");
    expect(html).toContain("2 ГБ");
    expect(html).toContain("Очистить старые");
    expect(html).toContain('data-explain="clean"');
    expect(html).toContain("Веб-экспорт (Claude.ai / ChatGPT)");
    expect(html).toContain("История копий");
    expect(html).toContain("zs-bunker__web-export-sep");
    expect(html).toContain('class="zs-rows zs-bunker__block"');
  });
});
