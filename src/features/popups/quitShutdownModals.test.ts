import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Popups } from "./index";

describe("QuitModal и ShutdownModal DS v5.1", () => {
  it("L1B: QuitModal и ShutdownModal рендерятся в DS v5.1 (za5-sheet-dlg, za5-sh-dh, без legacy zp-win)", () => {
    const quitHtml = renderToStaticMarkup(
      createElement(Popups, {
        kind: "quit",
        quitProps: { tzSynced: true, homeTzLabel: "Москва" },
      }),
    );
    expect(quitHtml).toContain("za5-sheet-dlg");
    expect(quitHtml).toContain("za5-sh-dh");
    expect(quitHtml).toContain("za5-sh-db-wrap");
    expect(quitHtml).toContain("Выйти и отключить защиту?");
    expect(quitHtml).toContain("Часовой пояс вернём на Москва");
    expect(quitHtml).not.toContain("zp-win");

    const shutdownHtml = renderToStaticMarkup(
      createElement(Popups, {
        kind: "shutdown",
        shutdownProps: { homeTzLabel: "Москва" },
      }),
    );
    expect(shutdownHtml).toContain("za5-sheet-dlg");
    expect(shutdownHtml).toContain("za5-sh-dh");
    expect(shutdownHtml).toContain("za5-sh-list");
    expect(shutdownHtml).toContain('role="progressbar"');
    expect(shutdownHtml).toContain("Возвращаю настройки на место");
    expect(shutdownHtml).not.toContain("zp-win");
  });
});
