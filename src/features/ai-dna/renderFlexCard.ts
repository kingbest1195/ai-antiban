import { formatAiHours, pluralRu, type AiProductBalanceItem, type AiRhythmViewModel } from "./aiDnaModel";
import { drawBox, drawFooter, drawHairline, drawShareCardMascot, drawWrapped, getShareCardDims } from "./drawShareCardMascot";
import {
  copyShareCardImage, resolveShareCardPalette, saveOrDownloadShareCardPng,
  type ShareCardFormat, type ShareCardPalette, type ShareCardTheme,
} from "./shareCardPrimitives";
import { assertZeroLeakClean, sanitizeZeroLeakText, type ZeroLeakOptions } from "./zeroLeakSanitizer";
import type { GuardianCloak } from "../mascot/mascotModel";

export const FLEX_CARD_FALLBACK_ICON_IDS = [
  "claude", "chatgpt", "gemini", "antigravity", "codex", "cursor",
] as const;
export type FlexCardIconId = (typeof FLEX_CARD_FALLBACK_ICON_IDS)[number];

// Строго авторские fallback-иконки из src/assets/ai-icons/*.svg (официальные лого не попадают на карточку).
const rawFallbackSvgs = import.meta.glob<string>("../../assets/ai-icons/*.svg", {
  query: "?raw", import: "default", eager: true,
});
const FALLBACK_ICON_MAP: Record<string, string> = Object.fromEntries(
  Object.entries(rawFallbackSvgs).map(([p, svg]) => [(p.split("/").pop() ?? p).replace(/\.svg$/i, "").toLowerCase(), svg]),
);
export function getFlexCardFallbackIconSvg(id: string): string {
  return FALLBACK_ICON_MAP[id.toLowerCase()] ?? "";
}

export interface FlexCardPayload {
  model: AiRhythmViewModel;
  format?: ShareCardFormat;
  theme?: ShareCardTheme;
  guardian?: boolean;
  cloak?: GuardianCloak;
  systemHostname?: string;
}

export interface SanitizedFlexContent {
  kicker: string;
  title: string;
  tagline: string;
  streakValue: string;
  streakLabel: string;
  preventedValue: string;
  preventedLabel: string;
  hoursValue: string;
  hoursLabel: string;
  peakValue: string;
  peakLabel: string;
  privacyBadge: string;
  footerLeft: string;
  products: Array<AiProductBalanceItem & { safeName: string }>;
  allTexts: string[];
}

export type CopyOrSaveFlexResult =
  | { mode: "copied"; savedPath: null; filename: string }
  | { mode: "saved"; savedPath: string | null; filename: string };

/** Прогоняет ВСЕ строки карточки через Zero-Leak санитайзер и fail-closed скан. */
export function prepareSanitizedFlexContent(
  model: AiRhythmViewModel,
  opts?: ZeroLeakOptions,
): SanitizedFlexContent {
  const s = (v: string) => sanitizeZeroLeakText(v, opts);
  const rawPeriod = model.windowDays === 30 ? "МЕСЯЦ В ИИ" : "НЕДЕЛЯ В ИИ";
  const streak = Math.max(0, Math.round(model.leakFreeStreakDays));
  const prevented = Math.max(0, Math.round(model.windowInterceptedLeaks));

  const kicker = s(`ЗАСТАВА · ВАШ ${rawPeriod}`.replace("ВАШ НЕДЕЛЯ", "ВАША НЕДЕЛЯ"));
  const title = s(model.archetype.title) || "Спокойный ритм";
  const tagline = s(model.archetype.tagline);
  const streakValue = s(String(streak));
  const streakLabel = s(`${pluralRu(streak, "день", "дня", "дней")} под защитой`);
  const preventedValue = s(String(prevented));
  const preventedLabel = s(pluralRu(prevented, "сбой предотвращён", "сбоя предотвращено", "сбоев предотвращено"));
  const hoursValue = s(formatAiHours(model.estimatedAiHours));
  const hoursLabel = s("в ИИ за период");
  const peakValue = s(model.metrics[0]?.value ?? "—");
  const peakLabel = s("пик ритма");
  const privacyBadge = s("Без IP и личных данных");
  const footerLeft = s("Без IP и личных данных · локальная сборка");
  const products = model.products.slice(0, 6).map((item) => ({ ...item, safeName: s(item.name) || item.product }));

  const allTexts = [
    kicker, title, tagline, streakValue, streakLabel, preventedValue, preventedLabel,
    hoursValue, hoursLabel, peakValue, peakLabel, privacyBadge, footerLeft, "zastava.site",
    ...products.map((p) => p.safeName),
  ];
  assertZeroLeakClean(allTexts, opts);

  return {
    kicker, title, tagline, streakValue, streakLabel, preventedValue, preventedLabel,
    hoursValue, hoursLabel, peakValue, peakLabel, privacyBadge, footerLeft, products, allTexts,
  };
}

function drawFallbackSvgIcon(
  ctx: CanvasRenderingContext2D, productId: string, x: number, y: number, size: number, color: string,
): void {
  const svg = getFlexCardFallbackIconSvg(productId);
  ctx.save();
  ctx.translate(x, y);
  ctx.scale(size / 24, size / 24);
  if (svg && typeof Path2D !== "undefined") {
    const isStroke = svg.includes('fill="none"') && svg.includes("stroke=");
    ctx.fillStyle = color; ctx.strokeStyle = color; ctx.lineWidth = 1.8; ctx.lineCap = "round"; ctx.lineJoin = "round";
    for (const cm of svg.matchAll(/<circle[^>]*cx="([^"]+)"[^>]*cy="([^"]+)"[^>]*r="([^"]+)"/gi)) {
      ctx.beginPath(); ctx.arc(Number(cm[1]), Number(cm[2]), Number(cm[3]), 0, Math.PI * 2); ctx.fill();
    }
    for (const pm of svg.matchAll(/<path[^>]*d="([^"]+)"[^>]*>/gi)) {
      const path = new Path2D(pm[1]);
      if (isStroke) ctx.stroke(path);
      else ctx.fill(path, pm[0].includes("evenodd") ? "evenodd" : "nonzero");
    }
  } else {
    ctx.fillStyle = color; ctx.beginPath(); ctx.arc(12, 12, 8, 0, Math.PI * 2); ctx.fill();
  }
  ctx.restore();
}

function drawPrivacyChip(ctx: CanvasRenderingContext2D, p: ShareCardPalette, label: string, x: number, y: number): void {
  ctx.save();
  ctx.font = `600 17px ${p.fontSans}`;
  drawBox(ctx, x, y, Math.ceil(ctx.measureText(label).width) + 32, 34, 17, p.brandSoft, p.brand, 1.2);
  ctx.fillStyle = p.brandText;
  ctx.fillText(label, x + 16, y + 23);
  ctx.restore();
}

function drawFlexProductBars(
  ctx: CanvasRenderingContext2D, c: SanitizedFlexContent, p: ShareCardPalette,
  x: number, y: number, width: number, compact: boolean,
): void {
  ctx.fillStyle = p.ink3;
  ctx.font = `600 ${compact ? 18 : 20}px ${p.fontSans}`;
  ctx.fillText("Распределение по ИИ", x, y + 20);
  if (c.products.length === 0) {
    ctx.fillStyle = p.ink2; ctx.font = `400 ${compact ? 18 : 20}px ${p.fontSans}`;
    ctx.fillText("Появится после первой рабочей сессии", x, y + 62);
    return;
  }
  const iconSize = compact ? 26 : 30;
  const labelW = compact ? 156 : 180;
  const pctW = compact ? 62 : 70;
  const trackW = Math.max(90, width - iconSize - 12 - labelW - pctW - 18);
  const step = compact ? 56 : 64;
  let rowY = y + (compact ? 64 : 74);

  c.products.forEach((item, idx) => {
    const tone = idx === 0 ? p.brandText : p.ink2;
    drawBox(ctx, x, rowY - iconSize + 6, iconSize + 8, iconSize + 8, 9, p.bg2, p.line, 1);
    drawFallbackSvgIcon(ctx, item.product, x + 4, rowY - iconSize + 10, iconSize, tone);
    const textX = x + iconSize + 20;
    ctx.fillStyle = idx === 0 ? p.ink : p.ink2;
    ctx.font = `500 ${compact ? 21 : 23}px ${p.fontSans}`;
    ctx.fillText(item.safeName, textX, rowY, labelW - 12);
    const barX = textX + labelW;
    drawBox(ctx, barX, rowY - 11, trackW, 8, 4, p.bg3);
    drawBox(ctx, barX, rowY - 11, Math.max(10, Math.round((Math.min(100, Math.max(0, item.sharePct)) / 100) * trackW)), 8, 4, idx === 0 ? p.brand : p.ink3);
    const pct = `${item.sharePct}%`;
    ctx.fillStyle = idx === 0 ? p.brandText : p.ink2;
    ctx.font = `600 ${compact ? 19 : 21}px ${p.fontMono}`;
    ctx.fillText(pct, x + width - ctx.measureText(pct).width, rowY);
    rowY += step;
  });
}

function drawStatTile(
  ctx: CanvasRenderingContext2D, p: ShareCardPalette,
  value: string, label: string, x: number, y: number, w: number, h: number, accent: boolean,
): void {
  drawBox(ctx, x, y, w, h, 18, accent ? p.brandSoft : p.bg2, accent ? p.brand : p.line, 1.2);
  ctx.fillStyle = accent ? p.brandText : p.ink;
  ctx.font = `700 ${accent ? 52 : 36}px ${p.fontMono}`;
  ctx.fillText(value, x + 22, y + (accent ? 64 : 52), w - 44);
  ctx.fillStyle = p.ink2;
  ctx.font = `500 ${accent ? 19 : 17}px ${p.fontSans}`;
  drawWrapped(ctx, label, x + 22, y + (accent ? 98 : 84), w - 44, 24, 2);
}

/** Отрисовка Zero-Leak Flex Card (`4:5` 1080×1350 или `16:9` 1600×900, темы `dark`/`light`). */
export function renderFlexCardToCanvas(
  canvas: HTMLCanvasElement,
  payload: FlexCardPayload,
  palette: ShareCardPalette = resolveShareCardPalette(payload.theme ?? "dark"),
): SanitizedFlexContent {
  const format: ShareCardFormat = payload.format ?? "4:5";
  const { width, height } = getShareCardDims(format);
  const content = prepareSanitizedFlexContent(payload.model, { systemHostname: payload.systemHostname });
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Не удалось инициализировать 2D-контекст Canvas");

  const pad = 64;
  const innerW = width - pad * 2;
  ctx.fillStyle = palette.bg0 || "hsl(220 23% 5%)";
  ctx.fillRect(0, 0, width, height);
  drawBox(ctx, 28, 28, width - 56, height - 56, 28, palette.bg1, palette.line, 1.5);

  if (format === "4:5") {
    drawShareCardMascot(ctx, palette, width - pad - 104, 64, 104, "night", payload.guardian, payload.cloak);
    ctx.fillStyle = palette.brandText; ctx.font = `600 20px ${palette.fontMono}`; ctx.fillText(content.kicker, pad, 96);
    drawPrivacyChip(ctx, palette, content.privacyBadge, pad, 114);
    ctx.fillStyle = palette.ink; ctx.font = `700 52px ${palette.fontSans}`; ctx.fillText(content.title, pad, 224, innerW - 120);
    ctx.fillStyle = palette.ink2; ctx.font = `400 24px ${palette.fontSans}`; drawWrapped(ctx, content.tagline, pad, 270, innerW - 120, 34, 2);
    drawStatTile(ctx, palette, content.streakValue, content.streakLabel, pad, 368, innerW, 146, true);
    const tileW = Math.floor((innerW - 24) / 2);
    drawStatTile(ctx, palette, content.preventedValue, content.preventedLabel, pad, 538, tileW, 128, false);
    drawStatTile(ctx, palette, `${content.hoursValue} · ${content.peakValue}`, `${content.hoursLabel} · ${content.peakLabel}`, pad + tileW + 24, 538, tileW, 128, false);
    drawHairline(ctx, pad, 706, pad + innerW, 706, palette.line);
    drawFlexProductBars(ctx, content, palette, pad, 742, innerW, false);
    drawFooter(ctx, palette, content.footerLeft, pad, height - 118, innerW, 21);
  } else {
    const splitX = 760;
    const leftW = splitX - pad - 36;
    drawShareCardMascot(ctx, palette, splitX - 36 - 92, 64, 92, "night", payload.guardian, payload.cloak);
    ctx.fillStyle = palette.brandText; ctx.font = `600 19px ${palette.fontMono}`; ctx.fillText(content.kicker, pad, 92);
    drawPrivacyChip(ctx, palette, content.privacyBadge, pad, 112);
    ctx.fillStyle = palette.ink; ctx.font = `700 48px ${palette.fontSans}`; ctx.fillText(content.title, pad, 218, leftW - 104);
    ctx.fillStyle = palette.ink2; ctx.font = `400 22px ${palette.fontSans}`; drawWrapped(ctx, content.tagline, pad, 266, leftW, 30, 3);
    drawStatTile(ctx, palette, content.streakValue, content.streakLabel, pad, 388, leftW, 142, true);
    const tileW = Math.floor((leftW - 20) / 2);
    drawStatTile(ctx, palette, content.preventedValue, content.preventedLabel, pad, 554, tileW, 126, false);
    drawStatTile(ctx, palette, content.peakValue, content.peakLabel, pad + tileW + 20, 554, tileW, 126, false);
    drawHairline(ctx, splitX, 68, splitX, height - 128, palette.line);
    drawFlexProductBars(ctx, content, palette, splitX + 36, 76, width - pad - splitX - 36, true);
    drawFooter(ctx, palette, content.footerLeft, pad, height - 108, innerW, 20);
  }
  return content;
}

export async function renderFlexCardBlob(payload: FlexCardPayload): Promise<Blob> {
  if (typeof document === "undefined") throw new Error("Экспорт изображения доступен только в окне приложения");
  if (document.fonts?.ready) await Promise.race([document.fonts.ready, new Promise((r) => setTimeout(r, 400))]);
  const canvas = document.createElement("canvas");
  renderFlexCardToCanvas(canvas, payload);
  return await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error("Не удалось сформировать PNG-файл"))), "image/png");
  });
}

/** Пробует буфер обмена; при отсутствии ClipboardItem или отказе (WKWebView) сохраняет через saveShareCardPng. */
export async function copyOrSaveFlexCardPng(blob: Blob, filename: string): Promise<CopyOrSaveFlexResult> {
  if (await copyShareCardImage(blob)) return { mode: "copied", savedPath: null, filename };
  const saved = await saveOrDownloadShareCardPng(blob, filename);
  return { mode: "saved", savedPath: saved.savedPath, filename: saved.filename };
}
