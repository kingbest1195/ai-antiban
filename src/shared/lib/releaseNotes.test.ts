import { describe, expect, it } from "vitest";
import { parseReleaseNotes, parseReleaseNotesBlocks } from "./releaseNotes";

const REAL_WORLD_NOTES = `## Застава v5.1.0 — DS v5.1 и защита ИИ

Крупное обновление интерфейса **Застава v5.1.0** для macOS и Windows (условие: 5 < 10 и 20 > 5).

<p align="center">
  <img src="https://raw.githubusercontent.com/kingbest1195/ai-antiban/main/docs/screenshots/v51/01-overview.png" alt="Главный экран Заставы v5.1.0" width="85%" />
</p>
<p align="center">
  <img src="https://raw.githubusercontent.com/kingbest1195/ai-antiban/main/docs/screenshots/v51/02-connect-full.png" alt="Подключение" width="58%" />
  <img src="https://raw.githubusercontent.com/kingbest1195/ai-antiban/main/docs/screenshots/v51/03-tray-popover.png" alt="Трей" width="30%" />
</p>

<picture>
  <source srcset="https://example.com/dark.png" media="(prefers-color-scheme: dark)" />
  <img src="https://example.com/light.png" alt="Схема" />
</picture>

<div align="center">
  <p>Текст внутри div с [полезной ссылкой](https://example.com/docs).</p>
</div>

<div align="center">
  <img src="https://example.com/banner.png" alt="Баннер" />
</div>

![Markdown screenshot](https://example.com/shot.png)
[![Linked badge](https://example.com/badge.svg)](https://example.com/target)

<!-- Maintainer release checklist (F5.3): после публикации релиза обязательно подать релизный Windows .exe / установщик в Microsoft WDSI (Security Intelligence — False Positive). -->

---

### Главное в v5.1.0

* **Интерфейс DS v5.1:** 8 понятных состояний защиты и 3 вкладки в «Подключении».
* **Радар скрытых модулей:** 100% read-only проверка \`Claude Desktop\`.

---

### Скачать и обновиться

| Платформа | Файл релиза | Установка |
| :--- | :--- | :--- |
| **macOS** | \`Zastava_5.1.0_universal.dmg\` | Перетащите в \`/Applications\`, либо:<br>\`brew install --cask kingbest1195/zastava/zastava\` |
| **Windows** | \`Zastava_5.1.0_x64-setup.exe\` | Запустите установщик.<br>\`scoop install zastava\` |

> **Лицензия:** клиент открыт под **MIT**. Подробности — в [CHANGELOG.md](https://github.com/kingbest1195/ai-antiban/blob/main/CHANGELOG.md).
`;

const FORBIDDEN_SUBSTRINGS = ["<p", "<img", "<source", "<picture", "<div", "<!--", "/>", "![", "raw.githubusercontent.com"];

describe("releaseNotes HTML & image stripping", () => {
  it("strips HTML comments, images, and wrappers in parseReleaseNotesBlocks while keeping text and links", () => {
    const blocks = parseReleaseNotesBlocks(REAL_WORLD_NOTES);
    const serialized = JSON.stringify(blocks);

    for (const token of FORBIDDEN_SUBSTRINGS) {
      expect(serialized, `unexpected token ${token} in blocks`).not.toContain(token);
    }

    expect(serialized).toContain("Застава v5.1.0");
    expect(serialized).toContain("5 < 10 и 20 > 5");
    expect(serialized).toContain("Главное в v5.1.0");
    expect(serialized).toContain("Интерфейс DS v5.1");
    expect(serialized).toContain("[полезной ссылкой](https://example.com/docs)");
    expect(serialized).toContain("[CHANGELOG.md](https://github.com/kingbest1195/ai-antiban/blob/main/CHANGELOG.md)");
    expect(serialized).not.toContain("badge.svg");
    expect(serialized).not.toContain("example.com/target");
    expect(serialized).not.toContain("Zastava_5.1.0_universal.dmg");
    expect(blocks.some((b) => b.kind === "heading" && b.text === "Главное в v5.1.0")).toBe(true);
    expect(blocks.some((b) => b.kind === "ul" && b.items.length === 2)).toBe(true);
    expect(blocks.some((b) => b.kind === "blockquote")).toBe(true);
  });

  it("strips HTML comments, images, and wrappers in parseReleaseNotes while keeping sections and bullets", () => {
    const sections = parseReleaseNotes(REAL_WORLD_NOTES);
    const serialized = JSON.stringify(sections);

    for (const token of FORBIDDEN_SUBSTRINGS) {
      expect(serialized, `unexpected token ${token} in sections`).not.toContain(token);
    }

    expect(sections).toEqual([
      {
        title: "Главное в v5.1.0",
        items: [
          "Интерфейс DS v5.1: 8 понятных состояний защиты и 3 вкладки в «Подключении».",
          "Радар скрытых модулей: 100% read-only проверка `Claude Desktop`.",
        ],
      },
    ]);
  });

  it("falls back cleanly when release notes contain only HTML images and comments", () => {
    const onlyImages = `
      <!-- comment -->
      <p align="center">
        <img src="https://example.com/a.png" alt="a" />
      </p>
      ![alt](https://example.com/b.png)
      [![alt](https://example.com/c.png)](https://example.com/link)
    `;

    expect(parseReleaseNotesBlocks(onlyImages)).toEqual([]);
    const fallback = parseReleaseNotes(onlyImages);
    const serialized = JSON.stringify(fallback);
    for (const token of FORBIDDEN_SUBSTRINGS) {
      expect(serialized).not.toContain(token);
    }
    expect(fallback).toEqual([{ items: ["Улучшения стабильности и безопасности сетевого шлюза."] }]);
  });

  it("falls back cleanly without leaking wrapper tags on short HTML-only paragraphs", () => {
    expect(parseReleaseNotes("<p>Короткое обновление без списков.</p>")).toEqual([
      { items: ["Короткое обновление без списков."] },
    ]);
  });

  it("preserves inline <br /> handling outside stripped HTML blocks while keeping normal links", () => {
    const blocks = parseReleaseNotesBlocks("Строка 1<br />Строка 2 с [сайтом](https://example.com).");
    expect(blocks).toEqual([
      {
        kind: "paragraph",
        text: "Строка 1<br />Строка 2 с [сайтом](https://example.com).",
      },
    ]);
  });
});
