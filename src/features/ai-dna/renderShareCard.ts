import type { AiRhythmViewModel, VpnBetrayalsViewModel } from "./aiDnaModel";
import { saveShareCardPng } from "../../utils/api/aiDna";

export const SHARE_CARD_WIDTH = 1080;
export const SHARE_CARD_HEIGHT = 1350;

export type ShareCardPayload =
  | { variant: "ai-rhythm"; model: AiRhythmViewModel }
  | { variant: "vpn-betrayals"; model: VpnBetrayalsViewModel };

export interface ShareCardPalette {
  bg0: string; bg1: string; bg2: string; bg3: string; line: string;
  ink: string; ink2: string; ink3: string;
  brand: string; brandText: string; brandSoft: string;
  danger: string; dangerText: string; dangerSoft: string;
  infoText: string; mascotFur: string; mascotMuzzle: string; mascotEye: string;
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
    infoText: tok(s, "--info-text", "hsl(199 95% 74%)"),
    mascotFur: tok(s, "--mascot-fur", "hsl(35 71% 61%)"),
    mascotMuzzle: tok(s, "--mascot-muzzle", "hsl(37 64% 89%)"),
    mascotEye: tok(s, "--mascot-eye", "hsl(220 23% 5%)"),
    fontSans: tok(s, "--font-sans", '"Golos Text", system-ui, sans-serif'),
    fontMono: tok(s, "--font-mono", '"JetBrains Mono", ui-monospace, monospace'),
  };
}

function box(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number, fill: string, stroke?: string): void {
  ctx.beginPath();
  ctx.roundRect(x, y, w, h, r);
  ctx.fillStyle = fill;
  ctx.fill();
  if (stroke) {
    ctx.lineWidth = 2;
    ctx.strokeStyle = stroke;
    ctx.stroke();
  }
}

function drawWrapped(ctx: CanvasRenderingContext2D, text: string, x: number, y: number, maxW: number, lh: number, maxLines = 4): void {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let cur = "";
  for (const w of words) {
    const next = cur ? `${cur} ${w}` : w;
    if (ctx.measureText(next).width <= maxW) cur = next;
    else { if (cur) lines.push(cur); cur = w; }
  }
  if (cur) lines.push(cur);
  lines.slice(0, maxLines).forEach((line, i) => ctx.fillText(line, x, y + i * lh));
}

function drawMascot(ctx: CanvasRenderingContext2D, p: ShareCardPalette, x: number, y: number, size: number, mode: "night" | "alert"): void {
  ctx.save();
  ctx.translate(x, y);
  ctx.scale(size / 96, size / 96);
  ctx.beginPath();
  ctx.moveTo(48, 8); ctx.lineTo(82, 20); ctx.lineTo(82, 47);
  ctx.bezierCurveTo(82, 67.5, 67.5, 82.8, 48, 88);
  ctx.bezierCurveTo(28.5, 82.8, 14, 67.5, 14, 47);
  ctx.lineTo(14, 20); ctx.closePath();
  ctx.fillStyle = mode === "alert" ? p.dangerSoft : p.brandSoft;
  ctx.fill();
  ctx.lineWidth = 2.5;
  ctx.strokeStyle = mode === "alert" ? p.danger : p.brandText;
  ctx.stroke();

  ctx.beginPath();
  ctx.moveTo(32, 36); ctx.lineTo(28, 19); ctx.lineTo(41, 28); ctx.closePath();
  ctx.moveTo(64, 36); ctx.lineTo(68, 19); ctx.lineTo(55, 28); ctx.closePath();
  ctx.fillStyle = p.mascotFur;
  ctx.fill();
  ctx.beginPath(); ctx.arc(48, 42, 17, 0, Math.PI * 2); ctx.fill();
  ctx.beginPath(); ctx.ellipse(48, 46, 12, 9, 0, 0, Math.PI * 2); ctx.fillStyle = p.mascotMuzzle; ctx.fill();
  ctx.fillStyle = p.mascotEye;
  ctx.beginPath(); ctx.arc(41, 40, 2.5, 0, Math.PI * 2); ctx.arc(55, 40, 2.5, 0, Math.PI * 2); ctx.fill();
  ctx.beginPath(); ctx.moveTo(45, 45); ctx.lineTo(51, 45); ctx.lineTo(48, 49); ctx.closePath(); ctx.fill();

  if (mode === "night") {
    ctx.beginPath(); ctx.arc(76, 20, 10, 0, Math.PI * 2); ctx.fillStyle = p.bg1; ctx.fill();
    ctx.beginPath(); ctx.arc(75, 20, 5.5, 0.4, Math.PI * 1.7); ctx.strokeStyle = p.infoText; ctx.lineWidth = 2.2; ctx.stroke();
  }
  ctx.restore();
}

function drawAiRhythmCard(ctx: CanvasRenderingContext2D, m: AiRhythmViewModel, p: ShareCardPalette): void {
  const pad = 64;
  ctx.fillStyle = p.bg0;
  ctx.fillRect(0, 0, SHARE_CARD_WIDTH, SHARE_CARD_HEIGHT);
  box(ctx, 32, 32, SHARE_CARD_WIDTH - 64, SHARE_CARD_HEIGHT - 64, 32, p.bg1, p.line);
  drawMascot(ctx, p, SHARE_CARD_WIDTH - pad - 116, 68, 116, "night");

  ctx.fillStyle = p.brandText; ctx.font = `600 22px ${p.fontMono}`;
  ctx.fillText(`ЗАСТАВА · ${(m.sessionBadge ?? m.windowLabel).toUpperCase()}`, pad, 104);
  ctx.fillStyle = p.ink; ctx.font = `600 48px ${p.fontSans}`;
  ctx.fillText(m.title, pad, 168);
  ctx.fillStyle = p.ink2; ctx.font = `400 26px ${p.fontSans}`;
  drawWrapped(ctx, m.subtitle, pad, 214, SHARE_CARD_WIDTH - pad * 2 - 140, 34, 2);

  box(ctx, pad, 286, SHARE_CARD_WIDTH - pad * 2, 168, 24, p.bg2);
  ctx.fillStyle = p.infoText; ctx.font = `600 20px ${p.fontMono}`; ctx.fillText(m.windowDays === 30 ? "АРХЕТИП МЕСЯЦА" : "АРХЕТИП НЕДЕЛИ", pad + 32, 330);
  ctx.fillStyle = p.ink; ctx.font = `600 38px ${p.fontSans}`; ctx.fillText(m.archetype.title, pad + 32, 380);
  ctx.fillStyle = p.ink2; ctx.font = `400 22px ${p.fontSans}`;
  drawWrapped(ctx, m.archetype.tagline, pad + 32, 418, SHARE_CARD_WIDTH - pad * 2 - 64, 28, 2);

  const cellW = (SHARE_CARD_WIDTH - pad * 2 - 24) / 2;
  m.metrics.forEach((metric, idx) => {
    const x = pad + (idx % 2) * (cellW + 24);
    const y = 486 + Math.floor(idx / 2) * 248;
    box(ctx, x, y, cellW, 224, 24, p.bg2);
    ctx.fillStyle = p.ink3; ctx.font = `500 22px ${p.fontSans}`; ctx.fillText(metric.label, x + 28, y + 48);
    ctx.fillStyle = idx >= 2 ? p.brandText : p.ink; ctx.font = `600 46px ${p.fontMono}`;
    ctx.fillText(metric.value, x + 28, y + 120, cellW - 56);
    ctx.fillStyle = p.ink2; ctx.font = `400 21px ${p.fontSans}`;
    drawWrapped(ctx, metric.hint, x + 28, y + 164, cellW - 56, 28, 2);
  });

  const chartY = 980;
  box(ctx, pad, chartY, SHARE_CARD_WIDTH - pad * 2, 160, 24, p.bg2);
  ctx.fillStyle = p.ink3; ctx.font = `500 20px ${p.fontSans}`;
  ctx.fillText("В какие часы ты чаще всего в ИИ (00:00 — 23:00)", pad + 28, chartY + 38);
  const maxHits = Math.max(1, ...m.hourlyActivity);
  const barStep = (SHARE_CARD_WIDTH - pad * 2 - 56) / 24;
  m.hourlyActivity.forEach((hits, hour) => {
    const barH = Math.max(8, Math.round((hits / maxHits) * 72));
    box(ctx, pad + 28 + hour * barStep + 2, chartY + 130 - barH, Math.max(10, barStep - 8), barH, 4, hour === m.peakHour ? p.brand : p.bg3);
  });

  box(ctx, pad, 1172, SHARE_CARD_WIDTH - pad * 2, 108, 20, p.brandSoft);
  ctx.fillStyle = p.brandText; ctx.font = `500 23px ${p.fontSans}`;
  drawWrapped(ctx, m.calmProtectionLine, pad + 28, 1216, SHARE_CARD_WIDTH - pad * 2 - 56, 30, 2);
}

function drawVpnBetrayalsCard(ctx: CanvasRenderingContext2D, b: VpnBetrayalsViewModel, p: ShareCardPalette): void {
  const pad = 64;
  ctx.fillStyle = p.bg0;
  ctx.fillRect(0, 0, SHARE_CARD_WIDTH, SHARE_CARD_HEIGHT);
  box(ctx, 32, 32, SHARE_CARD_WIDTH - 64, SHARE_CARD_HEIGHT - 64, 32, p.bg1, p.dangerSoft);
  drawMascot(ctx, p, SHARE_CARD_WIDTH - pad - 124, 68, 124, "alert");

  ctx.fillStyle = p.dangerText; ctx.font = `600 22px ${p.fontMono}`; ctx.fillText(b.hideVpn ? "ЗАСТАВА · СПАСЁННЫЕ СЕССИИ" : "ЗАСТАВА · ПРЕДАТЕЛЬСТВА VPN", pad, 106);
  ctx.fillStyle = p.ink; ctx.font = `600 48px ${p.fontSans}`; ctx.fillText(b.title, pad, 172);
  ctx.fillStyle = p.ink2; ctx.font = `400 26px ${p.fontSans}`;
  drawWrapped(ctx, b.subtitle, pad, 220, SHARE_CARD_WIDTH - pad * 2 - 140, 34, 2);

  box(ctx, pad, 298, SHARE_CARD_WIDTH - pad * 2, 236, 26, p.dangerSoft);
  ctx.fillStyle = p.dangerText; ctx.font = `600 96px ${p.fontMono}`; ctx.fillText(String(b.totalInterceptedLeaks), pad + 36, 404);
  ctx.fillStyle = p.ink; ctx.font = `500 28px ${p.fontSans}`;
  drawWrapped(ctx, b.summaryLine, pad + 36, 456, SHARE_CARD_WIDTH - pad * 2 - 72, 36, 2);

  b.triggers.slice(0, 2).forEach((trigger, i) => {
    const y = 576 + i * 172;
    box(ctx, pad, y, SHARE_CARD_WIDTH - pad * 2, 146, 22, p.bg2);
    ctx.fillStyle = p.brandText; ctx.font = `600 20px ${p.fontMono}`; ctx.fillText(b.hideVpn ? "УДЕРЖАНО В ФОНЕ" : "СРАБОТАЛ ПЕРЕХВАТ", pad + 32, y + 44);
    ctx.fillStyle = p.ink; ctx.font = `500 26px ${p.fontSans}`;
    drawWrapped(ctx, trigger, pad + 32, y + 86, SHARE_CARD_WIDTH - pad * 2 - 64, 34, 2);
  });

  box(ctx, pad, 956, SHARE_CARD_WIDTH - pad * 2, 128, 22, p.brandSoft);
  ctx.fillStyle = p.brandText; ctx.font = `600 28px ${p.fontSans}`;
  drawWrapped(ctx, b.trustBadge, pad + 32, 1012, SHARE_CARD_WIDTH - pad * 2 - 64, 36, 2);

  box(ctx, pad, 1148, SHARE_CARD_WIDTH - pad * 2, 120, 20, p.bg2);
  ctx.fillStyle = p.ink2; ctx.font = `500 24px ${p.fontSans}`; ctx.fillText(b.calmFooter, pad + 32, 1218);
}

/** Отрисовать карточку 4:5 (1080×1350) на переданный HTML5 Canvas. */
export function renderShareCardToCanvas(
  canvas: HTMLCanvasElement,
  payload: ShareCardPayload,
  palette: ShareCardPalette = resolveShareCardPalette(),
): void {
  canvas.width = SHARE_CARD_WIDTH;
  canvas.height = SHARE_CARD_HEIGHT;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Не удалось инициализировать 2D-контекст Canvas");
  if (payload.variant === "ai-rhythm") drawAiRhythmCard(ctx, payload.model, palette);
  else drawVpnBetrayalsCard(ctx, payload.model, palette);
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

export async function saveOrDownloadShareCardPng(
  blob: Blob,
  filename: string,
): Promise<ShareCardExportResult> {
  const pngBase64 = await blobToPngBase64(blob);
  const savedPath = await saveShareCardPng(filename, pngBase64);
  if (savedPath) {
    return { method: "native", savedPath, filename };
  }

  if (typeof navigator !== "undefined" && typeof navigator.share === "function" && typeof File !== "undefined") {
    const file = new File([blob], filename, { type: "image/png" });
    const canShareFiles = typeof navigator.canShare === "function" ? navigator.canShare({ files: [file] }) : true;
    if (canShareFiles) {
      try {
        await navigator.share({ files: [file], title: filename });
        return { method: "share", savedPath: null, filename };
      } catch (err) {
        if (err instanceof Error && err.name === "AbortError") {
          return { method: "share", savedPath: null, filename };
        }
      }
    }
  }

  downloadShareCardPng(blob, filename);
  return { method: "download", savedPath: null, filename };
}

export async function exportShareCardPng(
  payload: ShareCardPayload,
  filename: string,
): Promise<ShareCardExportResult> {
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
    const stats = m.metrics.map((item) => `• ${item.label}: ${item.value} (${item.hint})`).join("\n");
    return `${m.title} — ${m.archetype.title}\n${m.archetype.tagline}\n${stats}\n${m.calmProtectionLine}`;
  }
  const b = payload.model;
  return `${b.title}\n${b.summaryLine}\n${b.triggers.map((t) => `• ${t}`).join("\n")}\n${b.trustBadge}`;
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
