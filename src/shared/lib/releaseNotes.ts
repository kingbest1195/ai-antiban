export interface ParsedChangelogSection {
  title?: string;
  items: string[];
}

export type ReleaseNoteBlock =
  | { kind: "heading"; level: 2 | 3 | 4; text: string }
  | { kind: "paragraph"; text: string }
  | { kind: "ul"; items: string[] }
  | { kind: "ol"; items: string[] }
  | { kind: "blockquote"; lines: string[] }
  | { kind: "hr" };

const DOWNLOAD_HEADING_RE = /^(?:Скачать|Загрузка|Ссылки|Assets|Downloads)(?=$|[\s:.,—–-])/i;
const DOWNLOAD_ARTIFACT_RE = /(?:\.dmg|\.exe|\.msi|\.zip|\.tar\.gz|\.sig|latest\.json|brew install|scoop install|winget install)/i;

/** Удаляет HTML-комментарии, изображения и обёртки `<p>`/`<div>` (строгий CSP без внешних запросов). */
function stripReleaseNotesHtmlAndImages(notes: string): string {
  return notes
    .replace(/\r\n?/g, "\n")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<picture\b[^>]*>[\s\S]*?<\/picture>/gi, "")
    .replace(/\[!\[[^\]]*\]\([^)]+\)\]\([^)]+\)/g, "")
    .replace(/!\[[^\]]*\]\([^)]+\)/g, "")
    .replace(/<(?:img|source)\b[^>]*\/?>/gi, "")
    .replace(/<\/?(?:p|div)\b[^>]*>/gi, "\n")
    .replace(/\n[ \t]+(?=\n)/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function isMarkdownTableLine(trimmed: string): boolean {
  return trimmed.startsWith("|") && trimmed.endsWith("|") && trimmed.length >= 2;
}

/** Разбирает GitHub Release Notes в структурированные Markdown-блоки, отсекая секцию «Скачать» и таблицы релизных файлов. */
export function parseReleaseNotesBlocks(notes: string): ReleaseNoteBlock[] {
  const cleaned = notes ? stripReleaseNotesHtmlAndImages(notes) : "";
  if (!cleaned) {
    return [];
  }

  const rawLines = cleaned.split("\n");
  const blocks: ReleaseNoteBlock[] = [];

  let inDownloadSection = false;
  let paragraphBuf: string[] = [];
  let ulBuf: string[] = [];
  let olBuf: string[] = [];
  let quoteBuf: string[] = [];
  let tableBuf: string[] = [];

  const flushParagraph = () => {
    if (paragraphBuf.length > 0) {
      blocks.push({ kind: "paragraph", text: paragraphBuf.join(" ") });
      paragraphBuf = [];
    }
  };
  const flushUl = () => {
    if (ulBuf.length > 0) {
      blocks.push({ kind: "ul", items: ulBuf });
      ulBuf = [];
    }
  };
  const flushOl = () => {
    if (olBuf.length > 0) {
      blocks.push({ kind: "ol", items: olBuf });
      olBuf = [];
    }
  };
  const flushQuote = () => {
    if (quoteBuf.length > 0) {
      blocks.push({ kind: "blockquote", lines: quoteBuf });
      quoteBuf = [];
    }
  };
  const flushTextBlocks = () => {
    flushParagraph();
    flushUl();
    flushOl();
    flushQuote();
  };
  const flushTable = () => {
    if (tableBuf.length === 0) return;
    const joined = tableBuf.join("\n");
    const isArtifactTable = inDownloadSection || DOWNLOAD_ARTIFACT_RE.test(joined);
    if (!isArtifactTable) {
      for (const row of tableBuf) {
        if (/^\|[\s:|-]+\|$/.test(row)) continue;
        const cells = row
          .slice(1, -1)
          .split("|")
          .map((c) => c.trim())
          .filter(Boolean);
        if (cells.length > 0) {
          blocks.push({ kind: "paragraph", text: cells.join(" — ") });
        }
      }
    }
    tableBuf = [];
  };

  for (const rawLine of rawLines) {
    const trimmed = rawLine.trim();

    if (isMarkdownTableLine(trimmed)) {
      flushTextBlocks();
      tableBuf.push(trimmed);
      continue;
    }
    flushTable();

    if (!trimmed) {
      flushTextBlocks();
      continue;
    }

    const headingMatch = trimmed.match(/^(#{1,6})\s+(.+)$/);
    if (headingMatch) {
      flushTextBlocks();
      const title = headingMatch[2].replace(/\s*#+\s*$/, "").trim();
      if (DOWNLOAD_HEADING_RE.test(title)) {
        inDownloadSection = true;
        continue;
      }
      inDownloadSection = false;
      const rawLevel = headingMatch[1].length;
      const level: 2 | 3 | 4 = rawLevel <= 2 ? 2 : rawLevel >= 4 ? 4 : 3;
      blocks.push({ kind: "heading", level, text: title });
      continue;
    }

    const quoteMatch = trimmed.match(/^>\s?(.*)$/);
    if (quoteMatch) {
      inDownloadSection = false;
      flushParagraph();
      flushUl();
      flushOl();
      const qText = quoteMatch[1].trim();
      if (qText) quoteBuf.push(qText);
      continue;
    }

    if (inDownloadSection) {
      continue;
    }

    if (/^(?:---+|\*\*\*+|___+)\s*$/.test(trimmed)) {
      flushTextBlocks();
      const prev = blocks[blocks.length - 1];
      if (prev && prev.kind !== "hr") {
        blocks.push({ kind: "hr" });
      }
      continue;
    }

    const ulMatch = trimmed.match(/^[-*•]\s+(.+)$/);
    if (ulMatch) {
      flushParagraph();
      flushOl();
      flushQuote();
      ulBuf.push(ulMatch[1].trim());
      continue;
    }

    const olMatch = trimmed.match(/^\d+\.\s+(.+)$/);
    if (olMatch) {
      flushParagraph();
      flushUl();
      flushQuote();
      olBuf.push(olMatch[1].trim());
      continue;
    }

    flushUl();
    flushOl();
    flushQuote();
    paragraphBuf.push(trimmed);
  }

  flushTable();
  flushTextBlocks();

  while (blocks[0]?.kind === "hr") blocks.shift();
  while (blocks[blocks.length - 1]?.kind === "hr") blocks.pop();

  return blocks;
}

export function parseReleaseNotes(notes: string): ParsedChangelogSection[] {
  const cleaned = notes ? stripReleaseNotesHtmlAndImages(notes) : "";
  if (!cleaned) {
    return [{ items: ["Улучшения стабильности и безопасности сетевого шлюза."] }];
  }

  const lines = cleaned.split("\n");
  const sections: ParsedChangelogSection[] = [];
  let currentTitle: string | undefined = undefined;
  let currentItems: string[] = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    if (
      isMarkdownTableLine(line) ||
      line.includes(".dmg") ||
      line.includes(".exe") ||
      line.includes(".tar.gz") ||
      line.includes(".zip") ||
      line.startsWith("---") ||
      line.startsWith("***") ||
      /^#{1,6}\s*(Скачать|Загрузка|Ссылки|Assets|Downloads)/i.test(line)
    ) {
      continue;
    }

    if (line.startsWith("#")) {
      if (currentItems.length > 0) {
        sections.push({ title: currentTitle, items: currentItems });
        currentItems = [];
      }
      currentTitle = line.replace(/^#+\s*/, "").replace(/[*_]/g, "").trim();
      continue;
    }

    if (/^[-*•]\s+/.test(line)) {
      const cleanItem = line.replace(/^[-*•]\s+/, "").replace(/[*_]/g, "").trim();
      if (cleanItem) {
        currentItems.push(cleanItem);
      }
    } else if (/^\d+\.\s+/.test(line)) {
      const cleanItem = line.replace(/^\d+\.\s+/, "").replace(/[*_]/g, "").trim();
      if (cleanItem) {
        currentItems.push(cleanItem);
      }
    } else if (currentItems.length > 0 && !line.startsWith(">") && !line.includes("http")) {
      const cleanItem = line.replace(/[*_]/g, "").trim();
      if (cleanItem.length > 3 && !cleanItem.toLowerCase().startsWith("для новых")) {
        currentItems.push(cleanItem);
      }
    }
  }

  if (currentItems.length > 0) {
    sections.push({ title: currentTitle, items: currentItems });
  }

  if (sections.length === 0 || sections.every((s) => s.items.length === 0)) {
    return [{ items: [cleaned.slice(0, 300).trim()] }];
  }

  return sections;
}
