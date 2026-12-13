import type { AiRhythmViewModel, VpnBetrayalsViewModel } from "./aiDnaModel";
import { readStoredGuardianCloak, type GuardianCloak } from "../mascot/mascotModel";
import { saveShareCardPng } from "../../utils/api/aiDna";
import {
  drawBox,
  drawFooter,
  drawGuardianBadge,
  drawHairline,
  drawShareCardMascot,
  drawVpnBetrayalsCard,
  drawWrapped,
  getShareCardDims,
} from "./drawShareCardMascot";
export { saveShareCardPng };

export const SHARE_CARD_WIDTH = 1080;
export const SHARE_CARD_HEIGHT = 1350;
export const SHARE_CARD_16_9_WIDTH = 1200;
export const SHARE_CARD_16_9_HEIGHT = 675;

export type ShareCardFormat = "4:5" | "16:9";

export function getShareCardDimensions(format: ShareCardFormat = "4:5"): { width: number; height: number } {
  return getShareCardDims(format);
}

export type ShareCardPayload =
  | { variant: "ai-rhythm"; model: AiRhythmViewModel; guardian?: boolean; cloak?: GuardianCloak; format?: ShareCardFormat }
  | { variant: "vpn-betrayals"; model: VpnBetrayalsViewModel; guardian?: boolean; cloak?: GuardianCloak; format?: ShareCardFormat };

export interface ShareCardPalette {
  bg0: string; bg1: string; bg2: string; bg3: string; line: string;
  ink: string; ink2: string; ink3: string;
  brand: string; brandText: string; brandSoft: string;
  danger: string; dangerText: string; dangerSoft: string;
  warnText: string; warnSoft: string; onWarn: string;
  infoText: string; mascotFur: string; mascotMuzzle: string; mascotEye: string;
  mascotCloakShade: string; mascotGold: string; mascotGoldShade: string;
  mascotObsidian: string; mascotObsidianShade: string; mascotObsidianGlow: string;
  fontSans: string; fontMono: string;
}

const tok = (s: CSSStyleDeclaration | null, name: string, fallback: string) =>
  s?.getPropertyValue(name)?.trim() || fallback;

export function resolveShareCardPalette(): ShareCardPalette {
  const s = typeof document !== "undefined" && typeof getComputedStyle === "function" && document.documentElement
    ? getComputedStyle(document.documentElement)
    : null;
  return {
    bg0: tok(s, "--bg-0", "hsl(220 23% 5%)"),
    bg1: tok(s, "--bg-1", "hsl(222 23% 9%)"),
    bg2: tok(s, "--bg-2", "hsl(222 21% 12%)"),
    bg3: tok(s, "--bg-3", "hsl(223 22% 19%)"),
    line: tok(s, "--line", "hsl(221 21% 17%)"),
    ink: tok(s, "--ink", "hsl(218 29% 95%)"),
    ink2: tok(s, "--ink-2", "hsl(217 17% 75%)"),
    ink3: tok(s, "--ink-3", "hsl(219 14% 62%)"),
    brand: tok(s, "--brand", "hsl(160 84% 39%)"),
    brandText: tok(s, "--brand-text", "hsl(158 64% 52%)"),
    brandSoft: tok(s, "--brand-soft", "hsl(161 52% 12%)"),
    danger: tok(s, "--danger", "hsl(350 89% 60%)"),
    dangerText: tok(s, "--danger-text", "hsl(351 95% 71%)"),
    dangerSoft: tok(s, "--danger-soft", "hsl(344 43% 13%)"),
    warnText: tok(s, "--warn-text", "hsl(43 96% 56%)"),
    warnSoft: tok(s, "--warn-soft", "hsl(39 63% 11%)"),
    onWarn: tok(s, "--on-warn", "hsl(36 81% 6%)"),
    infoText: tok(s, "--info-text", "hsl(199 95% 74%)"),
    mascotFur: tok(s, "--mascot-fur", "hsl(35 71% 61%)"),
    mascotMuzzle: tok(s, "--mascot-muzzle", "hsl(37 64% 89%)"),
    mascotEye: tok(s, "--mascot-eye", "hsl(220 23% 5%)"),
    mascotCloakShade: tok(s, "--mascot-cloak-shade", "hsl(161 94% 30%)"),
    mascotGold: tok(s, "--mascot-gold", "hsl(42 71% 58%)"),
    mascotGoldShade: tok(s, "--mascot-gold-shade", "hsl(39 75% 38%)"),
    mascotObsidian: tok(s, "--mascot-obsidian", "hsl(223 22% 21%)"),
    mascotObsidianShade: tok(s, "--mascot-obsidian-shade", "hsl(225 29% 11%)"),
    mascotObsidianGlow: tok(s, "--mascot-obsidian-glow", "hsl(215 20% 65%)"),
    fontSans: tok(s, "--font-sans", '"Golos Text", system-ui, sans-serif'),
    fontMono: tok(s, "--font-mono", '"JetBrains Mono", ui-monospace, monospace'),
  };
}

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
    if (idx > 0) drawHairline(ctx, cx, y + 6, cx, y + (compact ? 116 : 148), p.line);
    const padL = idx === 0 ? 0 : 22;
    ctx.fillStyle = p.ink3;
    ctx.font = `500 ${compact ? 16 : 20}px ${p.fontSans}`;
    ctx.fillText(metric.label, cx + padL, y + 26);

    ctx.fillStyle = idx === 0 ? p.brandText : p.ink;
    ctx.font = `600 ${compact ? 32 : 44}px ${p.fontMono}`;
    ctx.fillText(metric.value, cx + padL, y + (compact ? 72 : 90), colW - padL - 12);

    ctx.fillStyle = p.ink2;
    ctx.font = `400 ${compact ? 15 : 19}px ${p.fontSans}`;
    drawWrapped(ctx, metric.hint, cx + padL, y + (compact ? 104 : 128), colW - padL - 12, 24, 2);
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
  ctx.font = `500 ${compact ? 16 : 20}px ${p.fontSans}`;
  ctx.fillText("Баланс инструментов", x, y + 20);
  if (m.products.length === 0) {
    ctx.fillStyle = p.ink2;
    ctx.font = `400 ${compact ? 15 : 19}px ${p.fontSans}`;
    ctx.fillText("Статистика по инструментам появится после первой сессии", x, y + 58);
    return y + 76;
  }

  const labelW = compact ? 118 : 156;
  const pctW = compact ? 54 : 68;
  const trackW = Math.max(80, width - labelW - pctW - 24);
  const rowStep = compact ? 38 : 50;
  let curY = y + (compact ? 48 : 58);

  m.products.forEach((item, idx) => {
    ctx.fillStyle = idx === 0 ? p.ink : p.ink2;
    ctx.font = `500 ${compact ? 17 : 22}px ${p.fontSans}`;
    ctx.fillText(item.name, x, curY, labelW);

    const trackY = curY - (compact ? 8 : 10);
    drawBox(ctx, x + labelW + 12, trackY, trackW, 6, 3, p.bg3);
    const fillW = Math.max(8, Math.round((Math.min(100, Math.max(0, item.sharePct)) / 100) * trackW));
    drawBox(ctx, x + labelW + 12, trackY, fillW, 6, 3, idx === 0 ? p.brand : p.ink3);

    ctx.fillStyle = idx === 0 ? p.brandText : p.ink2;
    ctx.font = `600 ${compact ? 16 : 20}px ${p.fontMono}`;
    const pctText = `${item.sharePct}%`;
    const pctMeasured = ctx.measureText(pctText).width;
    ctx.fillText(pctText, x + width - pctMeasured, curY);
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
  const compact = chartH < 90;
  ctx.fillStyle = p.ink3;
  ctx.font = `500 ${compact ? 16 : 20}px ${p.fontSans}`;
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
  ctx.font = `500 ${compact ? 13 : 16}px ${p.fontMono}`;
  const axisY = barTop + chartH + (compact ? 22 : 28);
  [["00", 0], ["06", 6], ["12", 12], ["18", 18], ["23", 23.4]].forEach(([lbl, hr]) => {
    const pos = x + Math.min(width - 24, Number(hr) * barStep);
    ctx.fillText(String(lbl), pos, axisY);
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
  const pad = 48;
  const innerW = SHARE_CARD_16_9_WIDTH - pad * 2;
  const splitX = 636;
  ctx.fillStyle = p.bg0;
  ctx.fillRect(0, 0, SHARE_CARD_16_9_WIDTH, SHARE_CARD_16_9_HEIGHT);
  drawBox(ctx, 20, 20, SHARE_CARD_16_9_WIDTH - 40, SHARE_CARD_16_9_HEIGHT - 40, 24, p.bg1, guardian ? p.mascotGold : p.line, 1.5);

  const leftW = splitX - pad - 28;
  drawShareCardMascot(ctx, p, splitX - 28 - 84, 52, 84, "night", guardian, cloak);
  const kicker = `ЗАСТАВА · ${(m.sessionBadge ?? (m.windowDays === 30 ? "МЕСЯЦ В ИИ" : "НЕДЕЛЯ В ИИ")).toUpperCase()}`;
  ctx.fillStyle = guardian ? p.warnText : p.brandText;
  ctx.font = `600 17px ${p.fontMono}`;
  ctx.fillText(kicker, pad, 76);
  if (guardian) drawGuardianBadge(ctx, p, pad + Math.ceil(ctx.measureText(kicker).width) + 14, 54);

  ctx.fillStyle = p.ink;
  ctx.font = `700 40px ${p.fontSans}`;
  ctx.fillText(m.archetype.title, pad, 134, leftW - 96);
  ctx.fillStyle = p.ink2;
  ctx.font = `400 20px ${p.fontSans}`;
  drawWrapped(ctx, m.archetype.tagline, pad, 174, leftW, 28, 3);

  drawHairline(ctx, pad, 296, pad + leftW, 296, p.line);
  drawMetricsRow(ctx, m, p, pad, 336, leftW, true);

  drawHairline(ctx, splitX, 52, splitX, SHARE_CARD_16_9_HEIGHT - 102, p.line);

  const rightX = splitX + 28;
  const rightW = SHARE_CARD_16_9_WIDTH - pad - rightX;
  const barsEndY = drawProductBars(ctx, m, p, rightX, 60, rightW, true);
  const chartY = Math.max(264, barsEndY + 12);
  drawHairline(ctx, rightX, chartY, rightX + rightW, chartY, p.line);
  drawHourlyBars(ctx, m, p, rightX, chartY + 26, rightW, 130);

  drawFooter(ctx, p, m.calmProtectionLine, pad, SHARE_CARD_16_9_HEIGHT - 84, innerW, 18);
}

/** Отрисовать карточку 4:5 (1080×1350) или 16:9 (1200×675) на переданный HTML5 Canvas. */
export function renderShareCardToCanvas(
  canvas: HTMLCanvasElement,
  payload: ShareCardPayload,
  palette: ShareCardPalette = resolveShareCardPalette(),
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

export function downloadShareCardPng(blob: Blob, filename: string): void {
  if (typeof document === "undefined" || typeof URL === "undefined") return;
  const url = URL.createObjectURL(blob);
  const link = Object.assign(document.createElement("a"), { href: url, download: filename });
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export type ShareCardExportMethod = "native" | "share" | "download";

export interface ShareCardExportResult {
  method: ShareCardExportMethod;
  savedPath: string | null;
  filename: string;
}

export async function blobToPngBase64(blob: Blob): Promise<string> {
  const buf = await blob.arrayBuffer();
  const bytes = new Uint8Array(buf);
  const chunks: string[] = [];
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    chunks.push(String.fromCharCode(...bytes.subarray(i, i + CHUNK)));
  }
  return btoa(chunks.join(""));
}

export async function saveOrDownloadShareCardPng(blob: Blob, filename: string): Promise<ShareCardExportResult> {
  const pngBase64 = await blobToPngBase64(blob);
  const savedPath = await saveShareCardPng(filename, pngBase64);
  if (savedPath) return { method: "native", savedPath, filename };

  if (typeof navigator !== "undefined" && typeof navigator.share === "function" && typeof File !== "undefined") {
    const file = new File([blob], filename, { type: "image/png" });
    const canShareFiles = typeof navigator.canShare === "function" ? navigator.canShare({ files: [file] }) : true;
    if (canShareFiles) {
      try {
        await navigator.share({ files: [file], title: filename });
        return { method: "share", savedPath: null, filename };
      } catch (err) {
        if (err instanceof Error && err.name === "AbortError") return { method: "share", savedPath: null, filename };
      }
    }
  }

  downloadShareCardPng(blob, filename);
  return { method: "download", savedPath: null, filename };
}

export async function exportShareCardPng(payload: ShareCardPayload, filename: string): Promise<ShareCardExportResult> {
  const blob = await renderShareCardBlob(payload);
  return await saveOrDownloadShareCardPng(blob, filename);
}

export async function copyShareCardImage(blob: Blob): Promise<boolean> {
  try {
    if (typeof navigator === "undefined" || !navigator.clipboard?.write || typeof ClipboardItem === "undefined") return false;
    await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
    return true;
  } catch {
    return false;
  }
}

export function formatShareSummaryText(payload: ShareCardPayload): string {
  if (payload.variant === "ai-rhythm") {
    const m = payload.model;
    const peak = m.metrics[0].value;
    const session = m.metrics[1].value;
    const sessionPart = session !== "—" ? `, самая длинная сессия ${session}` : "";
    const tools = m.products.map((item) => item.name).slice(0, 3).join(" + ") || m.stackLine;
    const topTool = m.products[0]?.name ?? "нейросетями";

    switch (m.archetype.id) {
      case "night_shift":
        return `«${m.archetype.title}» — пик работы в ${peak}${sessionPart} (${tools}). Во сколько у вас пик работы с ИИ — днём или после полуночи?`;
      case "early_bird":
        return `«${m.archetype.title}» — пик работы в ${peak}${sessionPart} (${tools}). Кто тоже продуктивнее всего с утра?`;
      case "model_juggler":
        return `«${m.archetype.title}» — в связке ${tools}, пик в ${peak}. Как распределяете задачи между моделями?`;
      case "loyal_partner":
        return `«${m.archetype.title}» — основа ${topTool}, пик в ${peak}${sessionPart}. Вы на одном инструменте или постоянно меняете?`;
      default:
        return `«${m.archetype.title}» — пик в ${peak}${sessionPart} (${tools}). В какое время суток работается спокойнее всего?`;
    }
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
