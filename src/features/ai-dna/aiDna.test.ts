import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import aiDnaCss from "./aiDna.css?raw";

const tauriMocks = vi.hoisted(() => ({
  isTauri: vi.fn(() => false),
  invoke: vi.fn(async () => null as unknown),
}));

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: tauriMocks.isTauri,
  invoke: tauriMocks.invoke,
}));

vi.mock("../../ui/Modal", () => ({
  Modal: ({
    open,
    title,
    children,
    footer,
  }: {
    open: boolean;
    title: string;
    children?: unknown;
    footer?: unknown;
  }) => (open ? createElement("div", { "data-modal": title }, children as never, footer as never) : null),
}));

import {
  dismissStarPrompt,
  getAiRhythmStats,
  getV33State,
  saveShareCardPng,
  setAiDnaHideVpn,
} from "../../utils/api/aiDna";
import type { AiRhythmSummary } from "../../utils/api/aiDna";
import { WeekInAiSheet } from "../popups/WeekInAiSheet";
import { OverviewWeekTeaser } from "../overview/OverviewCardsV4";
import {
  AiRhythmModal,
  SHARE_CARD_16_9_HEIGHT,
  SHARE_CARD_16_9_WIDTH,
  SHARE_CARD_HEIGHT,
  SHARE_CARD_WIDTH,
  VpnBetrayalsCard,
  buildAiRhythmViewModel,
  buildVpnBetrayalsViewModel,
  formatShareSummaryText,
  renderShareCardToCanvas,
  resolveShareCardPalette,
  resolveVpnBetrayalsFilename,
  saveOrDownloadShareCardPng,
} from "./index";

function makeSummary(overrides: Partial<AiRhythmSummary> = {}): AiRhythmSummary {
  const hours = Array(24).fill(0);
  hours[23] = 28;
  hours[0] = 14;
  return {
    window_days: 7,
    product_totals: [
      { product: "claude", hits: 140, share_pct: 70 },
      { product: "chatgpt", hits: 60, share_pct: 30 },
    ],
    top_product: "claude",
    top_stack: ["claude", "chatgpt"],
    peak_local_hour: 23,
    hours_local: hours,
    total_ai_hits: 200,
    active_days: 7,
    estimated_ai_hours: 16,
    longest_session_mins: 200,
    night_hours_count: 3,
    total_intercepted_leaks: 0,
    window_intercepted_leaks: 0,
    leak_free_streak_days: 9,
    payments_without_kyc: 1,
    is_first_session: false,
    ...overrides,
  };
}

const JARGON_RE = /\b(ASN|DNSBL|SOCKS5|Clean Room|WebRTC)\b/i;
const VPN_COUNTRY_RE = /(vpn|впн|стран[аеыуой]|обход|\bip\b)/i;
const HEX_RE = /#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})(?![0-9a-zA-Z_-])/;
const RGB_RE = /\brgba?\s*\(/i;

function createMockCanvas() {
  const calls: string[] = [];
  const fills: string[] = [];
  const ctx = {
    fillStyle: "",
    strokeStyle: "",
    lineWidth: 1,
    font: "",
    globalAlpha: 1,
    save: () => calls.push("save"),
    restore: () => calls.push("restore"),
    translate: () => {},
    scale: () => {},
    beginPath: () => {},
    closePath: () => {},
    moveTo: () => {},
    lineTo: () => {},
    bezierCurveTo: () => {},
    arc: () => {},
    ellipse: () => {},
    quadraticCurveTo: () => {},
    roundRect: () => {},
    fillRect: () => calls.push("fillRect"),
    fill: () => {
      calls.push("fill");
      fills.push(String(ctx.fillStyle));
    },
    stroke: () => calls.push("stroke"),
    fillText: (text: string) => calls.push(`text:${text}`),
    measureText: (text: string) => ({ width: text.length * 10 }),
  };
  const canvas = { width: 0, height: 0, getContext: () => ctx } as unknown as HTMLCanvasElement;
  return { canvas, calls, fills };
}

describe("aiDnaModel: анти-токсичные архетипы, 3 честные метрики и гейт перехватов", () => {
  it("распознаёт все 5 анти-токсичных архетипов без жаргона и честные 3 метрики", () => {
    const night = buildAiRhythmViewModel(makeSummary({ peak_local_hour: 1, night_hours_count: 4 }), true);
    expect(night.archetype.title).toBe("Ночная смена");
    expect(night.metrics[0].value).toBe("01:00");
    expect(night.metrics[0].hint).toContain("после 00:00");
    expect(night.metrics[1].value).toBe("3ч 20м");
    expect(night.metrics[2].label).toBe("Активных дней");
    expect(night.metrics[2].value).toBe("7 из 7");

    const early = buildAiRhythmViewModel(makeSummary({ peak_local_hour: 7, night_hours_count: 0 }), true);
    expect(early.archetype.title).toBe("Ранняя пташка");

    const juggler = buildAiRhythmViewModel(
      makeSummary({
        peak_local_hour: 16,
        top_product: "claude",
        product_totals: [
          { product: "claude", hits: 90, share_pct: 40 },
          { product: "antigravity", hits: 75, share_pct: 33 },
          { product: "codex", hits: 60, share_pct: 27 },
        ],
        top_stack: ["claude", "antigravity", "codex"],
      }),
      true,
    );
    expect(juggler.archetype.title).toBe("Жонглёр моделей");

    const loyal = buildAiRhythmViewModel(
      makeSummary({
        peak_local_hour: 14,
        top_product: "claude",
        product_totals: [{ product: "claude", hits: 140, share_pct: 80 }],
        top_stack: ["claude"],
      }),
      true,
    );
    expect(loyal.archetype.title).toBe("Верный напарник");

    const steady = buildAiRhythmViewModel(
      makeSummary({
        peak_local_hour: 15,
        top_product: "claude",
        product_totals: [
          { product: "claude", hits: 110, share_pct: 55 },
          { product: "codex", hits: 90, share_pct: 45 },
        ],
        top_stack: ["claude", "codex"],
        longest_session_mins: undefined,
      }),
      false,
    );
    expect(steady.archetype.title).toBe("Ровный ритм");
    // Без longest_session_mins не подставляет фейковые слотовые часы
    expect(steady.metrics[1].value).toBe("—");
    expect(steady.metrics[2].label).toBe("Дней без сбоев");

    for (const vm of [night, early, juggler, loyal, steady]) {
      expect(vm.metrics).toHaveLength(3);
      expect(JSON.stringify(vm)).not.toMatch(JARGON_RE);
      expect(JSON.stringify(vm)).not.toContain("паспорт");
    }
  });

  it("поддерживает ранних пользователей <7д (is_first_session) и переключение окна 7/30 дней", () => {
    const first = buildAiRhythmViewModel(makeSummary({ is_first_session: true, active_days: 1, window_days: 7 }), false);
    expect(first.isFirstSession).toBe(true);
    expect(first.sessionBadge).toBe("Первая сессия");
    expect(first.title).toBe("Ваша неделя в ИИ");

    const monthly = buildAiRhythmViewModel(makeSummary({ is_first_session: false, active_days: 18, window_days: 30 }), false);
    expect(monthly.windowDays).toBe(30);
    expect(monthly.title).toBe("Твой месяц в ИИ");
    expect(monthly.sessionBadge).toBeNull();
  });

  it("жёстко скрывает «Предательства моего VPN» при 0 и 1 перехвате и показывает при >= 2", () => {
    const zero = buildVpnBetrayalsViewModel(makeSummary({ total_intercepted_leaks: 0 }), false);
    const one = buildVpnBetrayalsViewModel(makeSummary({ total_intercepted_leaks: 1 }), false);
    const two = buildVpnBetrayalsViewModel(makeSummary({ total_intercepted_leaks: 2 }), false);

    expect(zero.visible).toBe(false);
    expect(one.visible).toBe(false);
    expect(two.visible).toBe(true);
    expect(two.triggers.join(" ")).toContain("Wi-Fi проснулся раньше VPN");
    expect(two.triggers.join(" ")).toContain("Авито/Озон");
    expect(two.trustBadge).toContain("без единого сбоя");

    expect(renderToStaticMarkup(createElement(VpnBetrayalsCard, { model: zero }))).toBe("");
    expect(renderToStaticMarkup(createElement(VpnBetrayalsCard, { model: one }))).toBe("");

    const htmlTwo = renderToStaticMarkup(createElement(VpnBetrayalsCard, { model: two }));
    expect(htmlTwo).toContain("Предательства моего VPN");
    expect(htmlTwo).toContain("Wi-Fi проснулся раньше VPN");
    expect(htmlTwo).not.toMatch(JARGON_RE);
  });

  it("hideVpn полностью удаляет упоминания VPN, страны и IP из обеих карточек и текста", () => {
    const summary = makeSummary({ total_intercepted_leaks: 4, window_intercepted_leaks: 3, payments_without_kyc: 2 });
    const rhythmHidden = buildAiRhythmViewModel(summary, true);
    const betrayalsHidden = buildVpnBetrayalsViewModel(summary, true);

    expect(rhythmHidden.metrics[2].label).toBe("Активных дней");
    const visibleRhythmText = [
      rhythmHidden.title,
      rhythmHidden.subtitle,
      rhythmHidden.sessionBadge ?? "",
      rhythmHidden.archetype.title,
      rhythmHidden.archetype.tagline,
      rhythmHidden.stackLine,
      rhythmHidden.calmProtectionLine,
      ...rhythmHidden.metrics.flatMap((m) => [m.label, m.value, m.hint]),
    ].join("\n");
    expect(visibleRhythmText).not.toMatch(VPN_COUNTRY_RE);

    expect(betrayalsHidden.visible).toBe(true);
    const visibleBetrayalText = [
      betrayalsHidden.title,
      betrayalsHidden.subtitle,
      betrayalsHidden.summaryLine,
      betrayalsHidden.trustBadge,
      betrayalsHidden.calmFooter,
      ...betrayalsHidden.triggers,
    ].join("\n");
    expect(visibleBetrayalText).not.toMatch(VPN_COUNTRY_RE);

    const rhythmCaption = formatShareSummaryText({ variant: "ai-rhythm", model: rhythmHidden });
    expect(rhythmCaption).not.toMatch(VPN_COUNTRY_RE);
    expect(rhythmCaption).toContain("?");
    expect(rhythmCaption).not.toContain("•");
    expect(formatShareSummaryText({ variant: "vpn-betrayals", model: betrayalsHidden })).not.toMatch(VPN_COUNTRY_RE);

    expect(resolveVpnBetrayalsFilename(true)).toBe("zastava-saved-sessions.png");
    expect(resolveVpnBetrayalsFilename(true)).not.toMatch(VPN_COUNTRY_RE);
    expect(resolveVpnBetrayalsFilename(false)).toBe("zastava-vpn-betrayals.png");

    const allCardCopy = [
      visibleRhythmText,
      visibleBetrayalText,
      JSON.stringify(buildAiRhythmViewModel(summary, false)),
      JSON.stringify(buildVpnBetrayalsViewModel(summary, false)),
    ].join("\n");
    for (const banned of ["чистота домашнего маршрута", "0 байт", "страховка маршрута", "Сработало щитов"]) {
      expect(allCardCopy).not.toContain(banned);
    }
  });
});

describe("AiRhythmModal UI, Canvas 4:5 и API", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    tauriMocks.isTauri.mockReturnValue(false);
    tauriMocks.invoke.mockReset();
  });

  it("рендерит AiRhythmModal со всеми 3 метриками и скрывает VpnBetrayalsCard при 1 перехвате", () => {
    const htmlOne = renderToStaticMarkup(
      createElement(AiRhythmModal, {
        open: true,
        onClose: () => {},
        initialSummary: makeSummary({ total_intercepted_leaks: 1, window_intercepted_leaks: 1 }),
        initialHideVpn: false,
      }),
    );
    expect(htmlOne).toContain("Ваша неделя в ИИ");
    expect(htmlOne).toContain("Пик ритма");
    expect(htmlOne).toContain("Самая длинная сессия");
    expect(htmlOne).toContain("Дней без сбоев");
    expect(htmlOne).not.toContain('data-testid="vpn-betrayals-card"');
    expect(htmlOne).not.toMatch(JARGON_RE);
    expect(htmlOne).not.toMatch(HEX_RE);
    expect(htmlOne).not.toMatch(RGB_RE);

    const htmlThree = renderToStaticMarkup(
      createElement(AiRhythmModal, {
        open: true,
        onClose: () => {},
        initialSummary: makeSummary({ total_intercepted_leaks: 3, window_intercepted_leaks: 2 }),
        initialHideVpn: false,
      }),
    );
    expect(htmlThree).toContain('data-testid="vpn-betrayals-card"');
    expect(htmlThree).toContain("Предательства моего VPN");
    expect(htmlThree).not.toMatch(JARGON_RE);
  });

  it("отрисовывает PNG-карточки 4:5 (1080x1350) и 16:9 (1600x900) без сырых hex/rgb в палитре и CSS", () => {
    expect(aiDnaCss).not.toMatch(HEX_RE);
    expect(aiDnaCss).not.toMatch(RGB_RE);

    const palette = resolveShareCardPalette();
    for (const val of Object.values(palette)) {
      expect(val).not.toMatch(HEX_RE);
      expect(val).not.toMatch(RGB_RE);
    }

    const summary = makeSummary({ total_intercepted_leaks: 3, window_intercepted_leaks: 2 });
    const { canvas: c1, calls: calls1 } = createMockCanvas();
    renderShareCardToCanvas(c1, { variant: "ai-rhythm", model: buildAiRhythmViewModel(summary, true) }, palette);
    expect(c1.width).toBe(SHARE_CARD_WIDTH);
    expect(c1.height).toBe(SHARE_CARD_HEIGHT);
    expect(calls1.some((c) => c === "text:Ночная смена")).toBe(true);
    expect(calls1.some((c) => c === "text:ЗАСТАВА · НЕДЕЛЯ В ИИ")).toBe(true);
    expect(calls1.some((c) => c === "text:Баланс инструментов")).toBe(true);
    expect(calls1.some((c) => c === "text:zastava.site")).toBe(true);

    const { canvas: c169, calls: calls169 } = createMockCanvas();
    renderShareCardToCanvas(
      c169,
      { variant: "ai-rhythm", model: buildAiRhythmViewModel(summary, true), format: "16:9" },
      palette,
    );
    expect(c169.width).toBe(SHARE_CARD_16_9_WIDTH);
    expect(c169.height).toBe(SHARE_CARD_16_9_HEIGHT);
    expect(c169.width).toBe(1600);
    expect(c169.height).toBe(900);
    expect(calls169.some((c) => c === "text:Ночная смена")).toBe(true);
    expect(calls169.some((c) => c === "text:zastava.site")).toBe(true);

    const { canvas: c30, calls: calls30 } = createMockCanvas();
    renderShareCardToCanvas(c30, { variant: "ai-rhythm", model: buildAiRhythmViewModel(makeSummary({ window_days: 30 }), true) }, palette);
    expect(calls30.some((c) => c === "text:ЗАСТАВА · МЕСЯЦ В ИИ")).toBe(true);

    const { canvas: c2, calls: calls2 } = createMockCanvas();
    renderShareCardToCanvas(c2, { variant: "vpn-betrayals", model: buildVpnBetrayalsViewModel(summary, false) }, palette);
    expect(c2.width).toBe(1080);
    expect(c2.height).toBe(1350);
    expect(calls2.some((c) => c.startsWith("text:Предательства моего VPN"))).toBe(true);
    expect(calls2.some((c) => c === "text:ЗАСТАВА · ПРЕДАТЕЛЬСТВА VPN")).toBe(true);
    expect(calls2.some((c) => c === "text:Страж Заставы")).toBe(false);

    const { canvas: cGuardian, calls: callsGuardian, fills: fillsGuardian } = createMockCanvas();
    renderShareCardToCanvas(
      cGuardian,
      { variant: "ai-rhythm", model: buildAiRhythmViewModel(summary, false), guardian: true },
      palette,
    );
    expect(callsGuardian.some((c) => c === "text:Страж Заставы")).toBe(true);
    expect(fillsGuardian).toContain(palette.mascotGold);
    expect(fillsGuardian).toContain(palette.mascotGoldShade);

    const { canvas: cObsidian, calls: callsObsidian, fills: fillsObsidian } = createMockCanvas();
    renderShareCardToCanvas(
      cObsidian,
      { variant: "ai-rhythm", model: buildAiRhythmViewModel(summary, false), guardian: true, cloak: "obsidian" },
      palette,
    );
    expect(callsObsidian.some((c) => c === "text:Страж Заставы")).toBe(true);
    expect(fillsObsidian).toContain(palette.mascotObsidian);
    expect(fillsObsidian).toContain(palette.mascotObsidianShade);

    const { canvas: cBetrayalGuardian, calls: callsBetrayalGuardian } = createMockCanvas();
    renderShareCardToCanvas(
      cBetrayalGuardian,
      { variant: "vpn-betrayals", model: buildVpnBetrayalsViewModel(summary, false), guardian: true, cloak: "obsidian" },
      palette,
    );
    expect(callsBetrayalGuardian.some((c) => c === "text:Страж Заставы")).toBe(true);
  });

  it("обёртки src/utils/api/aiDna.ts работают в браузерном режиме без Tauri", async () => {
    const stats = await getAiRhythmStats(30);
    expect(stats.window_days).toBe(30);
    expect(stats.top_stack.length).toBeGreaterThan(0);

    const initial = await getV33State();
    expect(initial.ai_dna_hide_vpn).toBe(false);

    const hidden = await setAiDnaHideVpn(true);
    expect(hidden.ai_dna_hide_vpn).toBe(true);

    const dismissed = await dismissStarPrompt();
    expect(dismissed.star_prompt_dismissed).toBe(true);

    await setAiDnaHideVpn(false);
  });

  it("saveShareCardPng и saveOrDownloadShareCardPng используют нативный Tauri-путь и фоллбэки в браузере", async () => {
    const sampleBlob = new Blob([new Uint8Array([137, 80, 78, 71])], { type: "image/png" });

    expect(await saveShareCardPng("card.png", "iVBORw==")).toBeNull();

    // 1. Tauri runtime -> save_share_card_png возвращает сохранённый путь
    vi.stubGlobal("window", {});
    tauriMocks.isTauri.mockReturnValue(true);
    tauriMocks.invoke.mockResolvedValueOnce("/Users/dev/Downloads/zastava-ai-rhythm-7d.png");
    const nativeRes = await saveOrDownloadShareCardPng(sampleBlob, "zastava-ai-rhythm-7d.png");
    expect(nativeRes).toEqual({
      method: "native",
      savedPath: "/Users/dev/Downloads/zastava-ai-rhythm-7d.png",
      filename: "zastava-ai-rhythm-7d.png",
    });
    expect(tauriMocks.invoke).toHaveBeenCalledWith("save_share_card_png", {
      filename: "zastava-ai-rhythm-7d.png",
      pngBase64: expect.any(String),
    });

    // Ошибка нативной записи в Tauri не маскируется тихим <a download>
    tauriMocks.invoke.mockRejectedValueOnce(new Error("disk full"));
    await expect(saveOrDownloadShareCardPng(sampleBlob, "zastava-ai-rhythm-7d.png")).rejects.toThrow("disk full");

    // 2. Фоллбэк navigator.share({ files }) когда Tauri недоступен
    vi.unstubAllGlobals();
    tauriMocks.isTauri.mockReturnValue(false);
    const shareMock = vi.fn(async () => {});
    const canShareMock = vi.fn(() => true);
    class FakeFile {
      name: string;
      type: string;
      constructor(_parts: BlobPart[], name: string, opts?: FilePropertyBag) {
        this.name = name;
        this.type = opts?.type ?? "";
      }
    }
    vi.stubGlobal("File", FakeFile);
    vi.stubGlobal("navigator", { share: shareMock, canShare: canShareMock });
    const shareRes = await saveOrDownloadShareCardPng(sampleBlob, "zastava-ai-rhythm-7d.png");
    expect(shareRes).toEqual({ method: "share", savedPath: null, filename: "zastava-ai-rhythm-7d.png" });
    expect(shareMock).toHaveBeenCalledTimes(1);

    // 3. Фоллбэк <a download> когда ни Tauri, ни navigator.share недоступны
    vi.stubGlobal("navigator", {});
    const linkEl = { href: "", download: "", style: { display: "" }, click: vi.fn() };
    vi.stubGlobal("document", {
      createElement: vi.fn(() => linkEl),
      body: { appendChild: vi.fn(), removeChild: vi.fn() },
    });
    vi.stubGlobal("URL", {
      createObjectURL: vi.fn(() => "blob:mock-card"),
      revokeObjectURL: vi.fn(),
    });
    const downloadRes = await saveOrDownloadShareCardPng(sampleBlob, "zastava-vpn-betrayals.png");
    expect(downloadRes).toEqual({ method: "download", savedPath: null, filename: "zastava-vpn-betrayals.png" });
    expect(linkEl.download).toBe("zastava-vpn-betrayals.png");
    expect(linkEl.click).toHaveBeenCalledTimes(1);
  });

  it("#5: универсальные архетипы, weekday_hits, интерактивная WeekInAiSheet и живые мини-цифры тизера", () => {
    const summary = makeSummary({
      peak_local_hour: 9,
      night_hours_count: 0,
      weekday_hits: [18, 24, 56, 30, 28, 12, 8],
      estimated_ai_hours: 14,
      window_intercepted_leaks: 2,
    });
    const vm = buildAiRhythmViewModel(summary, false);
    expect(vm.weekdayActivity).toEqual([18, 24, 56, 30, 28, 12, 8]);
    expect(vm.peakWeekday).toBe(2);
    expect(vm.archetype.tagline).not.toMatch(/коммит|код и тексты/i);

    const nightVm = buildAiRhythmViewModel(makeSummary({ peak_local_hour: 1, night_hours_count: 3 }), true);
    expect(nightVm.archetype.tagline).not.toMatch(/коммит/i);

    const sheetHtml = renderToStaticMarkup(
      createElement(WeekInAiSheet, {
        open: true,
        onClose: vi.fn(),
        initialSummary: summary,
        initialHideVpn: false,
      }),
    );
    expect(sheetHtml).toContain("По часам (0–23)");
    expect(sheetHtml).toContain("По дням (Пн–Вс)");
    expect(sheetHtml).toContain('data-testid="week-bar-hour-9"');
    expect(sheetHtml).toContain('data-testid="week-chart-callout"');
    expect(sheetHtml).toContain("09:00 — 0 запросов");
    expect(sheetHtml).toContain('data-testid="week-tool-claude"');
    expect(sheetHtml).toContain('data-testid="week-tool-detail"');
    expect(sheetHtml).toContain("Время в ИИ: 14 ч");
    expect(sheetHtml).toContain("Отражено сбоев: 2");
    expect(sheetHtml).not.toContain('class="za-bars" aria-hidden="true"');

    const teaserHtml = renderToStaticMarkup(
      createElement(OverviewWeekTeaser, {
        initialSummary: summary,
        onOpenWeek: vi.fn(),
      }),
    );
    expect(teaserHtml).toContain('data-testid="week-teaser-metrics"');
    expect(teaserHtml).toContain("~14 ч в ИИ");
    expect(teaserHtml).toContain("2 сбоя отражено");
    expect(teaserHtml).toContain("Лидер: Claude");
  });
});
