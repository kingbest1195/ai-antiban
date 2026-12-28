import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import aiMarkCss from "./AiMark.css?raw";
import srcManifestRaw from "../assets/ai-icons/official/manifest.json?raw";
import { AiMark, resolveAiMark, type AiManifest, type AiMarkId } from "./AiMark";

const designManifestGlobs = import.meta.glob<string>(
  "../../design/desktop-v5.1/ai-icons/official/manifest.json",
  { query: "?raw", import: "default", eager: true },
);

const PROVIDERS: AiMarkId[] = ["claude", "chatgpt", "gemini", "antigravity", "codex", "cursor"];

const HEX_PATTERN = /#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})(?![0-9a-zA-Z_-])/;
const RGB_PATTERN = /\brgba?\s*\(/i;

describe("AiMark", () => {
  it("все 6 провайдеров в дефолтном манифесте возвращают fallback", () => {
    for (const provider of PROVIDERS) {
      const resolved = resolveAiMark(provider);
      expect(resolved.mode).toBe("fallback");
      expect(resolved.file).toBe(`${provider}.svg`);
      if (resolved.mode === "fallback") {
        expect(resolved.svgRaw.length).toBeGreaterThan(0);
      }
    }
  });

  it("codex и cursor используют разные файлы и разные SVG-знаки", () => {
    const codex = resolveAiMark("codex");
    const cursor = resolveAiMark("cursor");

    expect(codex.mode).toBe("fallback");
    expect(cursor.mode).toBe("fallback");
    expect(codex.file).toBe("codex.svg");
    expect(cursor.file).toBe("cursor.svg");
    expect(codex.file).not.toBe(cursor.file);

    if (codex.mode === "fallback" && cursor.mode === "fallback") {
      expect(codex.svgRaw).not.toBe(cursor.svgRaw);
    }
  });

  it("все 6 fallback SVG корректны по viewBox, currentColor и не содержат сырых цветов", () => {
    for (const provider of PROVIDERS) {
      const resolved = resolveAiMark(provider);
      expect(resolved.mode).toBe("fallback");
      if (resolved.mode === "fallback") {
        expect(resolved.svgRaw).toContain("<svg");
        expect(resolved.svgRaw).toContain('viewBox="0 0 24 24"');
        expect(resolved.svgRaw).toContain("currentColor");
        expect(resolved.svgRaw).not.toMatch(HEX_PATTERN);
        expect(resolved.svgRaw).not.toMatch(RGB_PATTERN);
        expect(resolved.svgRaw).not.toContain("var(");
        expect(resolved.svgRaw).not.toContain("<image");
        expect(resolved.svgRaw.toLowerCase()).not.toContain("gradient");
      }
    }
  });

  it("при enabled: true и наличии ассета возвращает official", () => {
    const manifest: Partial<AiManifest> = {
      claude: {
        enabled: true,
        file: "claude.svg",
        fallback: "claude.svg",
        permission: "written approval",
      },
    };
    const resolved = resolveAiMark("claude", manifest, {
      "claude.svg": "/assets/official-claude.svg",
    });

    expect(resolved).toEqual({
      mode: "official",
      src: "/assets/official-claude.svg",
      file: "claude.svg",
    });
  });

  it("при enabled: true и отсутствии ассета безопасно откатывается на fallback", () => {
    const manifest: Partial<AiManifest> = {
      cursor: {
        enabled: true,
        file: "cursor.svg",
        fallback: "cursor.svg",
        permission: "written approval",
      },
    };
    const resolved = resolveAiMark("cursor", manifest, {});

    expect(resolved.mode).toBe("fallback");
    expect(resolved.file).toBe("cursor.svg");
    if (resolved.mode === "fallback") {
      expect(resolved.svgRaw).toContain("<svg");
    }
  });

  it("AiMark.css не приглушает и не фильтрует .z5-ai-official.is-paused", () => {
    const officialPausedBlocks = aiMarkCss.match(/\.z5-ai-official\.is-paused\s*\{[^}]*\}/g) ?? [];
    for (const block of officialPausedBlocks) {
      expect(block).not.toMatch(/\bopacity\s*:/i);
      expect(block).not.toMatch(/\bfilter\s*:/i);
      expect(block).not.toMatch(/\banimation\s*:/i);
    }

    const html = renderToStaticMarkup(
      createElement(AiMark, { provider: "claude", size: "md", mono: true, paused: true, title: "Claude" }),
    );
    expect(html).toContain("z5-ai-tile");
    expect(html).toContain("z5-ai-tile--claude");
    expect(html).toContain("z5-ai--md");
    expect(html).toContain("z5-ai-tile--mono");
    expect(html).toContain("is-paused");
    expect(html).toContain('title="Claude"');
    expect(html).toContain("<svg");
  });

  it("оба manifest.json совпадают по ключам и содержимому, без codex-cursor.svg", () => {
    const srcManifest = JSON.parse(srcManifestRaw) as Record<
      string,
      { enabled: boolean; file: string; fallback: string; permission: string }
    >;

    expect(Object.keys(srcManifest).sort()).toEqual([...PROVIDERS].sort());
    for (const provider of PROVIDERS) {
      expect(srcManifest[provider].enabled).toBe(false);
      expect(srcManifest[provider].permission).toBe("");
      expect(srcManifest[provider].file).toBe(`${provider}.svg`);
      expect(srcManifest[provider].fallback).toBe(`${provider}.svg`);
      expect(srcManifest[provider].fallback).not.toBe("codex-cursor.svg");
    }

    const designManifestRaw = Object.values(designManifestGlobs)[0];
    if (designManifestRaw !== undefined) {
      expect(srcManifestRaw).toBe(designManifestRaw);
      const designManifest = JSON.parse(designManifestRaw) as Record<
        string,
        { enabled: boolean; file: string; fallback: string; permission: string }
      >;
      expect(Object.keys(designManifest).sort()).toEqual([...PROVIDERS].sort());
    }
  });
});
