// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { filterPaletteItems } from "../../ui/Palette";
import {
  ALL_12_SECTIONS,
  Topbar,
  buildCommandPaletteItems,
} from "./index";
import type { ShellV4Status } from "./index";

const BASE_STATUS: ShellV4Status = {
  protectionOn: true,
  checksPassed: 12,
  checksTotal: 13,
  attentionCount: 1,
  locationLabel: "Нидерланды",
  compactLocationLabel: "NL",
  latencyMs: 18,
  version: "4.3.0",
};

function findButtonByClass(
  node: unknown,
  cls: string,
): { props?: { onClick?: () => void } } | null {
  if (!node || typeof node !== "object") return null;
  if (Array.isArray(node)) {
    for (const item of node) {
      const hit = findButtonByClass(item, cls);
      if (hit) return hit;
    }
    return null;
  }
  const el = node as {
    type?: unknown;
    props?: { className?: string; onClick?: () => void; children?: unknown };
  };
  if (el.type === "button" && typeof el.props?.className === "string" && el.props.className.includes(cls)) {
    return el;
  }
  return findButtonByClass(el.props?.children, cls);
}

describe("F0.6.3: Topbar «Нашли баг?» и CommandPalette quick:bug-report", () => {
  it("рендерит кнопку «Нашли баг?» на всех 12 разделах (пилюля на десктопе, icon-only в compact) и вызывает onOpenBugReport", () => {
    const onOpenBugReport = vi.fn();

    for (const section of ALL_12_SECTIONS) {
      const html = renderToStaticMarkup(
        createElement(Topbar, {
          section,
          status: BASE_STATUS,
          isCompact: false,
          onRefresh: vi.fn(),
          onOpenBugReport,
        }),
      );
      expect(html).toContain("za-top__bug");
      expect(html).toContain('aria-label="Нашли баг?"');
      expect(html).toContain('data-explain="bugReport"');
      expect(html).toContain("<span>Нашли баг?</span>");
    }

    const desktopTree = Topbar({
      section: "apps",
      status: BASE_STATUS,
      isCompact: false,
      onRefresh: vi.fn(),
      onOpenBugReport,
    });
    const bugBtn = findButtonByClass(desktopTree, "za-top__bug");
    expect(bugBtn).not.toBeNull();
    bugBtn?.props?.onClick?.();
    expect(onOpenBugReport).toHaveBeenCalledTimes(1);

    const compactHtml = renderToStaticMarkup(
      createElement(Topbar, {
        section: "overview",
        status: BASE_STATUS,
        isCompact: true,
        onRefresh: vi.fn(),
        onOpenBugReport,
      }),
    );
    expect(compactHtml).toContain("za-top__bug");
    expect(compactHtml).toContain('aria-label="Нашли баг?"');
    expect(compactHtml).toContain('title="Нашли баг?"');
    expect(compactHtml).not.toContain("<span>Нашли баг?</span>");

    const heroCss = readFileSync(new URL("../../styles/za-hero.css", import.meta.url), "utf8");
    expect(heroCss).toContain(".za-mascot-btn:focus-visible .za-bubble");
    expect(heroCss).toMatch(/\.za-say--compact\s*\{[^}]*left:\s*72px;[^}]*top:\s*62px;/s);
  });

  it("рендерит кнопку «Тур» на всех 12 разделах (подпись на десктопе, icon-only в compact) и вызывает onStartTour", () => {
    const onStartTour = vi.fn();

    for (const section of ALL_12_SECTIONS) {
      const html = renderToStaticMarkup(
        createElement(Topbar, {
          section,
          status: BASE_STATUS,
          isCompact: false,
          onRefresh: vi.fn(),
          onStartTour,
        }),
      );
      expect(html).toContain("za-top__tour");
      expect(html).toContain('aria-label="Интерактивный тур по Заставе"');
      expect(html).toContain("<span>Тур</span>");
    }

    const desktopTree = Topbar({
      section: "connect",
      status: BASE_STATUS,
      isCompact: false,
      onRefresh: vi.fn(),
      onStartTour,
    });
    const tourBtn = findButtonByClass(desktopTree, "za-top__tour");
    expect(tourBtn).not.toBeNull();
    tourBtn?.props?.onClick?.();
    expect(onStartTour).toHaveBeenCalledTimes(1);

    const compactHtml = renderToStaticMarkup(
      createElement(Topbar, {
        section: "overview",
        status: BASE_STATUS,
        isCompact: true,
        onRefresh: vi.fn(),
        onStartTour,
      }),
    );
    expect(compactHtml).toContain("za-top__tour");
    expect(compactHtml).toContain('aria-label="Интерактивный тур по Заставе"');
    expect(compactHtml).not.toContain("<span>Тур</span>");
  });

  it("включает quick:bug-report в CommandPalette и открывает BugReportV4Modal через onOpenBugReport", () => {
    const onOpenBugReport = vi.fn();
    const items = buildCommandPaletteItems({
      onNavigate: vi.fn(),
      onOpenBugReport,
    });

    const bugItem = items.find((item) => item.id === "quick:bug-report");
    expect(bugItem).toBeDefined();
    expect(bugItem?.label).toBe("Нашли баг / отправить диагностику");
    bugItem?.onSelect();
    expect(onOpenBugReport).toHaveBeenCalledTimes(1);

    for (const q of ["баг", "диагностика", "ошибка"]) {
      const matched = filterPaletteItems(items, q);
      expect(matched.some((i) => i.id === "quick:bug-report")).toBe(true);
    }
  });
});
