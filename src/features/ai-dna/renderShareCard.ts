import type { AiRhythmViewModel, VpnBetrayalsViewModel } from "./aiDnaModel";
import { readStoredGuardianCloak, type GuardianCloak } from "../mascot/mascotModel";
import {
  drawBox, drawFooter, drawGuardianBadge, drawHairline,
  drawShareCardMascot, drawVpnBetrayalsCard, drawWrapped, getShareCardDims,
} from "./drawShareCardMascot";
import {
  SHARE_CARD_16_9_HEIGHT, SHARE_CARD_16_9_WIDTH, SHARE_CARD_HEIGHT, SHARE_CARD_WIDTH,
  blobToPngBase64, copyShareCardImage, downloadShareCardPng, resolveShareCardPalette,
  saveOrDownloadShareCardPng, saveShareCardPng,
  type ShareCardExportMethod, type ShareCardExportResult, type ShareCardFormat,
  type ShareCardPalette, type ShareCardTheme,
} from "./shareCardPrimitives";

export {
  SHARE_CARD_16_9_HEIGHT, SHARE_CARD_16_9_WIDTH, SHARE_CARD_HEIGHT, SHARE_CARD_WIDTH,
  blobToPngBase64, copyShareCardImage, downloadShareCardPng, resolveShareCardPalette,
  saveOrDownloadShareCardPng, saveShareCardPng,
  type ShareCardExportMethod, type ShareCardExportResult, type ShareCardFormat,
  type ShareCardPalette, type ShareCardTheme,
};

export function getShareCardDimensions(format: ShareCardFormat = "4:5"): { width: number; height: number } {
  return getShareCardDims(format);
}

export type ShareCardPayload =
  | { variant: "ai-rhythm"; model: AiRhythmViewModel; guardian?: boolean; cloak?: GuardianCloak; format?: ShareCardFormat; theme?: ShareCardTheme }
  | { variant: "vpn-betrayals"; model: VpnBetrayalsViewModel; guardian?: boolean; cloak?: GuardianCloak; format?: ShareCardFormat; theme?: ShareCardTheme };

function drawMetricsRow(
  ctx: CanvasRenderingContext2D,
  m: AiRhythmViewModel,
  p: ShareCardPalette,
  x: number,
  y: number,
  width: number,
  compact = false,
): void {
  const colW = width / 3;
  m.metrics.forEach((metric, idx) => {
    const cx = x + idx * colW;
    if (idx > 0) drawHairline(ctx, cx, y + 6, cx, y + (compact ? 124 : 148), p.line);
    const padL = idx === 0 ? 0 : 22;
    ctx.fillStyle = p.ink3;
    ctx.font = `500 ${compact ? 18 : 20}px ${p.fontSans}`;
    ctx.fillText(metric.label, cx + padL, y + 26);

    ctx.fillStyle = idx === 0 ? p.brandText : p.ink;
    ctx.font = `600 ${compact ? 36 : 44}px ${p.fontMono}`;
    ctx.fillText(metric.value, cx + padL, y + (compact ? 78 : 90), colW - padL - 12);

    ctx.fillStyle = p.ink2;
    ctx.font = `400 ${compact ? 17 : 19}px ${p.fontSans}`;
    drawWrapped(ctx, metric.hint, cx + padL, y + (compact ? 112 : 128), colW - padL - 12, 24, 2);
  });
}

function drawProductBars(
  ctx: CanvasRenderingContext2D,
  m: AiRhythmViewModel,
  p: ShareCardPalette,
  x: number,
  y: number,
  width: number,
  compact = false,
): number {
  ctx.fillStyle = p.ink3;
  ctx.font = `500 ${compact ? 18 : 20}px ${p.fontSans}`;
  ctx.fillText("Баланс инструментов", x, y + 20);
  if (m.products.length === 0) {
    ctx.fillStyle = p.ink2;
    ctx.font = `400 ${compact ? 17 : 19}px ${p.fontSans}`;
    ctx.fillText("Статистика по инструментам появится после первой сессии", x, y + 58);
    return y + 76;
  }

  const labelW = compact ? 136 : 156;
  const pctW = compact ? 62 : 68;
  const trackW = Math.max(80, width - labelW - pctW - 24);
  const rowStep = compact ? 44 : 50;
  let curY = y + (compact ? 54 : 58);

  m.products.forEach((item, idx) => {
    ctx.fillStyle = idx === 0 ? p.ink : p.ink2;
    ctx.font = `500 ${compact ? 20 : 22}px ${p.fontSans}`;
    ctx.fillText(item.name, x, curY, labelW);

    const trackY = curY - (compact ? 9 : 10);
    drawBox(ctx, x + labelW + 12, trackY, trackW, 6, 3, p.bg3);
    const fillW = Math.max(8, Math.round((Math.min(100, Math.max(0, item.sharePct)) / 100) * trackW));
    drawBox(ctx, x + labelW + 12, trackY, fillW, 6, 3, idx === 0 ? p.brand : p.ink3);

    ctx.fillStyle = idx === 0 ? p.brandText : p.ink2;
    ctx.font = `600 ${compact ? 18 : 20}px ${p.fontMono}`;
    const pctText = `${item.sharePct}%`;
    ctx.fillText(pctText, x + width - ctx.measureText(pctText).width, curY);
    curY += rowStep;
  });

  return curY;
}

function drawHourlyBars(
  ctx: CanvasRenderingContext2D,
  m: AiRhythmViewModel,
  p: ShareCardPalette,
  x: number,
  y: number,
  width: number,
  chartH: number,
): void {
  const compact = chartH < 160;
  ctx.fillStyle = p.ink3;
  ctx.font = `500 ${compact ? 18 : 20}px ${p.fontSans}`;
  const peakText = m.peakHour !== null ? ` · пик ${String(m.peakHour).padStart(2, "0")}:00` : "";
  ctx.fillText(`Ритм по часам${peakText}`, x, y + 20);

  const maxHits = Math.max(1, ...m.hourlyActivity);
  const barStep = width / 24;
  const barTop = y + 36;
  m.hourlyActivity.forEach((hits, hour) => {
    const barH = Math.max(4, Math.round((hits / maxHits) * chartH));
    const isPeak = hour === m.peakHour && hits > 0;
    drawBox(ctx, x + hour * barStep + 2, barTop + chartH - barH, Math.max(6, barStep - 6), barH, 3, isPeak ? p.brand : p.bg3);
  });

  ctx.fillStyle = p.ink3;
  ctx.font = `500 ${compact ? 15 : 16}px ${p.fontMono}`;
  const axisY = barTop + chartH + 28;
  [["00", 0], ["06", 6], ["12", 12], ["18", 18], ["23", 23.4]].forEach(([lbl, hr]) => {
    ctx.fillText(String(lbl), x + Math.min(width - 24, Number(hr) * barStep), axisY);
  });
}

function drawAiRhythmCardPortrait(
  ctx: CanvasRenderingContext2D,
  m: AiRhythmViewModel,
  p: ShareCardPalette,
  guardian: boolean,
  cloak: GuardianCloak,
): void {
  const pad = 64;
  const innerW = SHARE_CARD_WIDTH - pad * 2;
  ctx.fillStyle = p.bg0;
  ctx.fillRect(0, 0, SHARE_CARD_WIDTH, SHARE_CARD_HEIGHT);
  drawBox(ctx, 28, 28, SHARE_CARD_WIDTH - 56, SHARE_CARD_HEIGHT - 56, 28, p.bg1, guardian ? p.mascotGold : p.line, 1.5);
  drawShareCardMascot(ctx, p, SHARE_CARD_WIDTH - pad - 108, 66, 108, "night", guardian, cloak);

  const kicker = `ЗАСТАВА · ${(m.sessionBadge ?? (m.windowDays === 30 ? "МЕСЯЦ В ИИ" : "НЕДЕЛЯ В ИИ")).toUpperCase()}`;
  ctx.fillStyle = guardian ? p.warnText : p.brandText;
  ctx.font = `600 20px ${p.fontMono}`;
  ctx.fillText(kicker, pad, 98);
  if (guardian) drawGuardianBadge(ctx, p, pad + Math.ceil(ctx.measureText(kicker).width) + 18, 75);

  ctx.fillStyle = p.ink;
  ctx.font = `700 50px ${p.fontSans}`;
  ctx.fillText(m.archetype.title, pad, 162);
  ctx.fillStyle = p.ink2;
  ctx.font = `400 24px ${p.fontSans}`;
  drawWrapped(ctx, m.archetype.tagline, pad, 206, innerW - 136, 33, 2);

  drawHairline(ctx, pad, 284, pad + innerW, 284, p.line);
  drawMetricsRow(ctx, m, p, pad, 316, innerW, false);
  drawHairline(ctx, pad, 502, pad + innerW, 502, p.line);

  const nextY = drawProductBars(ctx, m, p, pad, 540, innerW, false);
  const chartDividerY = Math.max(768, nextY + 18);
  drawHairline(ctx, pad, chartDividerY, pad + innerW, chartDividerY, p.line);
  drawHourlyBars(ctx, m, p, pad, chartDividerY + 36, innerW, 180);
  drawFooter(ctx, p, m.calmProtectionLine, pad, SHARE_CARD_HEIGHT - 118, innerW, 21);
}

function drawAiRhythmCardLandscape(
  ctx: CanvasRenderingContext2D,
  m: AiRhythmViewModel,
  p: ShareCardPalette,
  guardian: boolean,
  cloak: GuardianCloak,
): void {
  const pad = 64;
  const innerW = SHARE_CARD_16_9_WIDTH - pad * 2;
  const splitX = 840;
  ctx.fillStyle = p.bg0;
  ctx.fillRect(0, 0, SHARE_CARD_16_9_WIDTH, SHARE_CARD_16_9_HEIGHT);
  drawBox(ctx, 28, 28, SHARE_CARD_16_9_WIDTH - 56, SHARE_CARD_16_9_HEIGHT - 56, 28, p.bg1, guardian ? p.mascotGold : p.line, 1.5);

  const leftW = splitX - pad - 36;
  drawShareCardMascot(ctx, p, splitX - 36 - 96, 68, 96, "night", guardian, cloak);
  const kicker = `ЗАСТАВА · ${(m.sessionBadge ?? (m.windowDays === 30 ? "МЕСЯЦ В ИИ" : "НЕДЕЛЯ В ИИ")).toUpperCase()}`;
  ctx.fillStyle = guardian ? p.warnText : p.brandText;
  ctx.font = `600 19px ${p.fontMono}`;
  ctx.fillText(kicker, pad, 96);
  if (guardian) drawGuardianBadge(ctx, p, pad + Math.ceil(ctx.measureText(kicker).width) + 16, 74);

  ctx.fillStyle = p.ink;
  ctx.font = `700 48px ${p.fontSans}`;
  ctx.fillText(m.archetype.title, pad, 168, leftW - 108);
  ctx.fillStyle = p.ink2;
  ctx.font = `400 23px ${p.fontSans}`;
  drawWrapped(ctx, m.archetype.tagline, pad, 218, leftW, 32, 3);

  drawHairline(ctx, pad, 392, pad + leftW, 392, p.line);
  drawMetricsRow(ctx, m, p, pad, 444, leftW, true);
  drawHairline(ctx, splitX, 68, splitX, SHARE_CARD_16_9_HEIGHT - 126, p.line);

  const rightX = splitX + 36;
  const rightW = SHARE_CARD_16_9_WIDTH - pad - rightX;
  const barsEndY = drawProductBars(ctx, m, p, rightX, 76, rightW, true);
  const chartY = Math.max(368, barsEndY + 24);
  drawHairline(ctx, rightX, chartY, rightX + rightW, chartY, p.line);
  drawHourlyBars(ctx, m, p, rightX, chartY + 34, rightW, 180);
  drawFooter(ctx, p, m.calmProtectionLine, pad, SHARE_CARD_16_9_HEIGHT - 108, innerW, 20);
}

/** Отрисовать карточку 4:5 (1080×1350) или 16:9 (1600×900) на переданный HTML5 Canvas. */
export function renderShareCardToCanvas(
  canvas: HTMLCanvasElement,
  payload: ShareCardPayload,
  palette: ShareCardPalette = resolveShareCardPalette(payload.theme ?? "dark"),
): void {
  const format: ShareCardFormat = payload.format ?? "4:5";
  const dims = getShareCardDimensions(format);
  canvas.width = dims.width;
  canvas.height = dims.height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Не удалось инициализировать 2D-контекст Canvas");
  const isGuardian = Boolean(payload.guardian);
  const cloak: GuardianCloak = payload.cloak ?? (isGuardian ? readStoredGuardianCloak() : "gold");
  if (payload.variant === "ai-rhythm") {
    if (format === "16:9") drawAiRhythmCardLandscape(ctx, payload.model, palette, isGuardian, cloak);
    else drawAiRhythmCardPortrait(ctx, payload.model, palette, isGuardian, cloak);
  } else {
    drawVpnBetrayalsCard(ctx, payload.model, palette, isGuardian, cloak, format);
  }
}

export async function renderShareCardBlob(payload: ShareCardPayload): Promise<Blob> {
  if (typeof document === "undefined") throw new Error("Экспорт изображения доступен только в окне приложения");
  if (document.fonts?.ready) await Promise.race([document.fonts.ready, new Promise((r) => setTimeout(r, 400))]);
  const canvas = document.createElement("canvas");
  renderShareCardToCanvas(canvas, payload);
  return await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error("Не удалось сформировать PNG-файл"))), "image/png");
  });
}

export async function exportShareCardPng(payload: ShareCardPayload, filename: string): Promise<ShareCardExportResult> {
  const blob = await renderShareCardBlob(payload);
  return await saveOrDownloadShareCardPng(blob, filename);
}

export function formatShareSummaryText(payload: ShareCardPayload): string {
  if (payload.variant === "ai-rhythm") {
    const m = payload.model;
    const peak = m.metrics[0].value;
    const session = m.metrics[1].value;
    const sessionPart = session !== "—" ? `, самая длинная сессия ${session}` : "";
    const tools = m.products.map((item) => item.name).slice(0, 3).join(" + ") || m.stackLine;
    const topTool = m.products[0]?.name ?? "нейросетями";
    if (m.archetype.id === "night_shift") return `«${m.archetype.title}» — пик работы в ${peak}${sessionPart} (${tools}). Во сколько у вас пик работы с ИИ — днём или после полуночи?`;
    if (m.archetype.id === "early_bird") return `«${m.archetype.title}» — пик работы в ${peak}${sessionPart} (${tools}). Кто тоже продуктивнее всего с утра?`;
    if (m.archetype.id === "model_juggler") return `«${m.archetype.title}» — в связке ${tools}, пик в ${peak}. Как распределяете задачи между моделями?`;
    if (m.archetype.id === "loyal_partner") return `«${m.archetype.title}» — основа ${topTool}, пик в ${peak}${sessionPart}. Вы на одном инструменте или постоянно меняете?`;
    return `«${m.archetype.title}» — пик в ${peak}${sessionPart} (${tools}). В какое время суток работается спокойнее всего?`;
  }
  const b = payload.model;
  return `${b.title}: ${b.summaryLine} Бывало такое, что связь подводила в середине сессии?`;
}

export async function copyShareSummaryText(payload: ShareCardPayload): Promise<boolean> {
  const text = formatShareSummaryText(payload);
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch { /* Fallback для macOS WKWebView ниже */ }
  if (typeof document === "undefined") return false;
  try {
    const area = Object.assign(document.createElement("textarea"), { value: text });
    area.setAttribute("readonly", "true");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}
