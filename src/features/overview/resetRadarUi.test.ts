import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import resetRadarCss from "./resetRadarUi.css?raw";

const tauriMocks = vi.hoisted(() => ({
  isTauri: vi.fn(() => false),
  invoke: vi.fn(async () => null as unknown),
}));

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: tauriMocks.isTauri,
  invoke: tauriMocks.invoke,
}));

import { copyOrSaveFlexCardPng } from "../ai-dna/renderFlexCard";
import { buildAiRhythmViewModel } from "../ai-dna/aiDnaModel";
import { FlexCardPreview } from "../popups/FlexCardPreview";
import type { PlanRoiSummary, ResetRadarEvent } from "../../utils/api/quotaCockpitTypes";
import type { ResetWaveNotice } from "../../utils/api/clientSignals";
import { PlanRoiCard } from "./PlanRoiCard";
import { ResetRadarBanner } from "./ResetRadarBanner";

const HEX_RE = /#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})(?![0-9a-zA-Z_-])/;
const RGB_RE = /\brgba?\s*\(/i;

const sampleEvent: ResetRadarEvent = {
  id: "claude:5h:hash1:2000000000",
  provider: "claude",
  windowKind: "5h",
  sourceHash: "hash1",
  prevUsedPct: 82,
  currUsedPct: 2,
  scheduledResetAtUtc: 2000000000,
  detectedAtUtc: 1999990000,
};

const sampleWave: ResetWaveNotice = {
  id: "wave-codex-2026-12",
  provider: "codex",
  window: "5h",
  detected_at_utc: "2026-12-27T18:00:00Z",
  expires_at_utc: "2026-12-28T06:00:00Z",
  title_ru: "Массовый сброс квот Codex",
  note_ru: "Пользователи отмечают внеплановое обновление 5ч-окна.",
};

const allRoiSummaries: PlanRoiSummary[] = [
  {
    provider: "claude",
    verdict: "collecting_data",
    label: "Копим данные: 2/5 дней",
    observedDays: 2,
    completedWindows: 1,
    ceilingHits: 0,
    avgPeakUsedPct: 20,
    avgUnusedPct: 80,
    idleSharePct: 100,
    sampleCount: 4,
  },
  {
    provider: "codex",
    verdict: "hitting_ceiling",
    label: "Часто упираетесь в 5ч-потолок",
    observedDays: 12,
    completedWindows: 10,
    ceilingHits: 5,
    avgPeakUsedPct: 88,
    avgUnusedPct: 12,
    idleSharePct: 10,
    sampleCount: 40,
  },
  {
    provider: "gemini",
    verdict: "overpaying_reserve",
    label: "Есть запас — возможно хватит более простого тарифа",
    observedDays: 15,
    completedWindows: 14,
    ceilingHits: 0,
    avgPeakUsedPct: 24,
    avgUnusedPct: 76,
    idleSharePct: 78,
    sampleCount: 55,
  },
  {
    provider: "antigravity",
    verdict: "optimal",
    label: "Тариф оптимален",
    observedDays: 20,
    completedWindows: 18,
    ceilingHits: 1,
    avgPeakUsedPct: 62,
    avgUnusedPct: 38,
    idleSharePct: 20,
    sampleCount: 72,
  },
];

describe("ResetRadarBanner, PlanRoiCard и WKWebView fallback", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    tauriMocks.isTauri.mockReturnValue(false);
    tauriMocks.invoke.mockReset();
  });

  it("resetRadarUi.css не содержит сырых hex/rgb даже в комментариях", () => {
    expect(resetRadarCss).not.toMatch(HEX_RE);
    expect(resetRadarCss).not.toMatch(RGB_RE);
  });

  it("ResetRadarBanner показывает локальные события + reset_waves, уважает dismissedIds и рендерит AiMark", () => {
    const html = renderToStaticMarkup(
      createElement(ResetRadarBanner, {
        events: [sampleEvent],
        initialGlobalWaves: [sampleWave],
        initialDismissedIds: [],
      }),
    );
    expect(html).toContain('data-testid="reset-radar-banner"');
    expect(html).toContain("Лимит Claude сбросился раньше срока");
    expect(html).toContain("Было 82% → стало 2%");
    expect(html).toContain("Массовый сброс квот Codex");
    expect(html).toContain('data-provider="claude"');
    expect(html).toContain('data-provider="codex"');
    expect(html).toContain("z5-ai--sm");

    const partial = renderToStaticMarkup(
      createElement(ResetRadarBanner, {
        events: [sampleEvent],
        initialGlobalWaves: [sampleWave],
        initialDismissedIds: [sampleEvent.id],
      }),
    );
    expect(partial).not.toContain(sampleEvent.id);
    expect(partial).toContain(sampleWave.id);

    const empty = renderToStaticMarkup(
      createElement(ResetRadarBanner, {
        events: [sampleEvent],
        initialGlobalWaves: [sampleWave],
        initialDismissedIds: [sampleEvent.id, sampleWave.id],
      }),
    );
    expect(empty).toBe("");
  });

  it("PlanRoiCard («Темп и сбросы лимитов») рендерит все 4 вердикта, волны сбросов и пустое состояние без рекламы", () => {
    expect(renderToStaticMarkup(createElement(PlanRoiCard, { summaries: [] }))).toBe("");

    const html = renderToStaticMarkup(createElement(PlanRoiCard, { summaries: allRoiSummaries }));
    expect(html).toContain('data-testid="plan-roi-card"');
    expect(html).toContain('data-explain="paceAndResets"');
    expect(html).toContain("Темп и сбросы лимитов");
    expect(html).toContain("Локально · без MITM");
    expect(html).toContain('data-roi-verdict="collecting_data"');
    expect(html).toContain('data-roi-verdict="hitting_ceiling"');
    expect(html).toContain('data-roi-verdict="overpaying_reserve"');
    expect(html).toContain('data-roi-verdict="optimal"');
    expect(html).toContain("Следим за темпом");
    expect(html).toContain("Собираем ритм локально, без перехвата трафика");
    expect(html).toContain("Притормозите с тратами");
    expect(html).toContain("Лимит тает быстро — сбавьте темп до сброса");
    expect(html).toContain("Можно на всю котлету");
    expect(html).toContain("Запас большой, до сброса не успеете сжечь");
    expect(html).toContain("Ровный темп");
    expect(html).toContain("Расход идёт спокойно, до сброса хватит");
    expect(html).not.toMatch(/<a\b/i);
    const htmlWithoutSvg = html.replace(/<svg\b[\s\S]*?<\/svg>/gi, "");
    expect(htmlWithoutSvg).not.toMatch(/https?:\/\//i);
    expect(htmlWithoutSvg).not.toMatch(/промокод|реферал|партнёрск|купить сейчас/i);

    // Wave-only state when planRoi is empty
    const waveOnlyHtml = renderToStaticMarkup(
      createElement(PlanRoiCard, { summaries: [], activeResetWaves: [sampleWave] }),
    );
    expect(waveOnlyHtml).toContain('data-testid="plan-roi-card"');
    expect(waveOnlyHtml).toContain('data-roi-verdict="reset_wave"');
    expect(waveOnlyHtml).toContain("Можно на всю котлету");
    expect(waveOnlyHtml).toContain("Зафиксирован сброс лимитов — смело запускайте тяжёлые задачи");
    expect(waveOnlyHtml).toContain("Массовый сброс квот Codex");

    // Matching provider override (anthropic wave matches claude summary; local reset matches claude)
    const matchedHtml = renderToStaticMarkup(
      createElement(PlanRoiCard, {
        summaries: [allRoiSummaries[0]], // claude collecting_data
        activeResetWaves: [
          { ...sampleWave, id: "wave-anthropic", provider: "anthropic", title_ru: "Сброс Claude" },
        ],
        resetRadarEvents: [sampleEvent],
      }),
    );
    expect(matchedHtml).toContain('data-roi-verdict="reset_wave"');
    expect(matchedHtml).toContain("Можно на всю котлету");
    expect(matchedHtml).toContain("Зафиксирован сброс лимитов — смело запускайте тяжёлые задачи");
    expect((matchedHtml.match(/data-roi-provider=/g) ?? []).length).toBe(1);
  });

  it("copyOrSaveFlexCardPng копирует через ClipboardItem или падает в saveShareCardPng на WKWebView", async () => {
    const blob = new Blob([new Uint8Array([137, 80, 78, 71])], { type: "image/png" });

    // 1. Успешное копирование через ClipboardItem
    const writeMock = vi.fn(async () => {});
    class FakeClipboardItem {
      constructor(public items: Record<string, Blob>) {}
    }
    vi.stubGlobal("ClipboardItem", FakeClipboardItem);
    vi.stubGlobal("navigator", { clipboard: { write: writeMock } });
    const copiedRes = await copyOrSaveFlexCardPng(blob, "zastava-flex.png");
    expect(copiedRes).toEqual({ mode: "copied", savedPath: null, filename: "zastava-flex.png" });
    expect(writeMock).toHaveBeenCalledTimes(1);

    // 2. macOS WKWebView: ClipboardItem отсутствует -> автосохранение через saveShareCardPng
    vi.stubGlobal("ClipboardItem", undefined);
    vi.stubGlobal("navigator", {});
    vi.stubGlobal("window", {});
    tauriMocks.isTauri.mockReturnValue(true);
    tauriMocks.invoke.mockResolvedValueOnce("/Users/dev/Downloads/zastava-flex.png");
    const savedNoApi = await copyOrSaveFlexCardPng(blob, "zastava-flex.png");
    expect(savedNoApi).toEqual({
      mode: "saved",
      savedPath: "/Users/dev/Downloads/zastava-flex.png",
      filename: "zastava-flex.png",
    });
    expect(tauriMocks.invoke).toHaveBeenCalledWith("save_share_card_png", {
      filename: "zastava-flex.png",
      pngBase64: expect.any(String),
    });

    // 3. clipboard.write отклоняется -> автосохранение через saveShareCardPng
    vi.stubGlobal("ClipboardItem", FakeClipboardItem);
    vi.stubGlobal("navigator", {
      clipboard: { write: vi.fn(async () => { throw new Error("WKWebView denied"); }) },
    });
    tauriMocks.invoke.mockResolvedValueOnce("/Users/dev/Downloads/zastava-flex-2.png");
    const savedRejected = await copyOrSaveFlexCardPng(blob, "zastava-flex-2.png");
    expect(savedRejected).toEqual({
      mode: "saved",
      savedPath: "/Users/dev/Downloads/zastava-flex-2.png",
      filename: "zastava-flex-2.png",
    });
  });

  it("FlexCardPreview содержит переключатели 4:5/16:9, Тёмная/Светлая и бейдж Zero-Leak", () => {
    const model = buildAiRhythmViewModel(
      {
        window_days: 7,
        product_totals: [{ product: "claude", hits: 10, share_pct: 100 }],
        top_product: "claude",
        top_stack: ["claude"],
        peak_local_hour: 21,
        hours_local: Array(24).fill(0),
        total_ai_hits: 10,
        active_days: 4,
        estimated_ai_hours: 3,
        longest_session_mins: 45,
        night_hours_count: 0,
        total_intercepted_leaks: 2,
        window_intercepted_leaks: 2,
        leak_free_streak_days: 7,
        payments_without_kyc: 0,
        is_first_session: false,
      },
      true,
    );
    const html = renderToStaticMarkup(
      createElement(FlexCardPreview, {
        model,
        format: "4:5",
        onFormatChange: () => {},
        theme: "dark",
      }),
    );
    expect(html).toContain("4:5 (Threads)");
    expect(html).toContain("16:9");
    expect(html).toContain("Тёмная");
    expect(html).toContain("Светлая");
    expect(html).toContain("Без IP и личных данных");
    expect(html).toContain("Копировать картинку");
    expect(html).toContain("Сохранить PNG");
    expect(html).toContain('data-fallback-icon="claude"');
  });
});
