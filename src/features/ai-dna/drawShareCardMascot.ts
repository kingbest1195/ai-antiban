import type { VpnBetrayalsViewModel } from "./aiDnaModel";
import type { GuardianCloak } from "../mascot/mascotModel";
import type { ShareCardFormat, ShareCardPalette } from "./renderShareCard";

export function getShareCardDims(format: ShareCardFormat = "4:5"): { width: number; height: number } {
  return format === "16:9" ? { width: 1200, height: 675 } : { width: 1080, height: 1350 };
}

export function drawFooter(
  ctx: CanvasRenderingContext2D,
  p: ShareCardPalette,
  leftText: string,
  x: number,
  y: number,
  width: number,
  fontSize = 20,
): void {
  drawHairline(ctx, x, y, x + width, y, p.line);
  ctx.fillStyle = p.ink3;
  ctx.font = `400 ${fontSize}px ${p.fontSans}`;
  ctx.fillText(leftText, x, y + 40);
  ctx.fillStyle = p.ink2;
  ctx.font = `500 ${fontSize}px ${p.fontMono}`;
  const site = "zastava.site";
  ctx.fillText(site, x + width - ctx.measureText(site).width, y + 40);
}

export function drawVpnBetrayalsCard(
  ctx: CanvasRenderingContext2D,
  b: VpnBetrayalsViewModel,
  p: ShareCardPalette,
  guardian: boolean,
  cloak: GuardianCloak,
  format: ShareCardFormat,
): void {
  const { width, height } = getShareCardDims(format);
  const pad = format === "16:9" ? 48 : 64;
  const innerW = width - pad * 2;
  ctx.fillStyle = p.bg0;
  ctx.fillRect(0, 0, width, height);
  drawBox(ctx, 24, 24, width - 48, height - 48, 24, p.bg1, p.dangerSoft, 1.5);
  drawShareCardMascot(ctx, p, width - pad - 104, 58, 104, "alert", guardian, cloak);

  const kicker = b.hideVpn ? "ЗАСТАВА · СПАСЁННЫЕ СЕССИИ" : "ЗАСТАВА · ПРЕДАТЕЛЬСТВА VPN";
  ctx.fillStyle = p.dangerText;
  ctx.font = `600 20px ${p.fontMono}`;
  ctx.fillText(kicker, pad, 92);
  if (guardian) drawGuardianBadge(ctx, p, pad + Math.ceil(ctx.measureText(kicker).width) + 18, 69);

  ctx.fillStyle = p.ink;
  ctx.font = `700 ${format === "16:9" ? 40 : 48}px ${p.fontSans}`;
  ctx.fillText(b.title, pad, 152);
  ctx.fillStyle = p.ink2;
  ctx.font = `400 ${format === "16:9" ? 21 : 25}px ${p.fontSans}`;
  drawWrapped(ctx, b.subtitle, pad, 196, innerW - 130, 32, 2);

  drawHairline(ctx, pad, 268, pad + innerW, 268, p.line);
  ctx.fillStyle = p.dangerText;
  ctx.font = `600 ${format === "16:9" ? 64 : 88}px ${p.fontMono}`;
  ctx.fillText(String(b.totalInterceptedLeaks), pad, format === "16:9" ? 352 : 382);
  ctx.fillStyle = p.ink;
  ctx.font = `500 ${format === "16:9" ? 22 : 26}px ${p.fontSans}`;
  drawWrapped(ctx, b.summaryLine, pad + (format === "16:9" ? 110 : 0), format === "16:9" ? 326 : 436, innerW - (format === "16:9" ? 110 : 0), 34, 2);

  if (format === "4:5") {
    b.triggers.slice(0, 2).forEach((trigger, i) => {
      const y = 560 + i * 164;
      drawHairline(ctx, pad, y, pad + innerW, y, p.line);
      ctx.fillStyle = p.brandText;
      ctx.font = `600 18px ${p.fontMono}`;
      ctx.fillText(b.hideVpn ? "УДЕРЖАНО В ФОНЕ" : "СРАБОТАЛ ПЕРЕХВАТ", pad, y + 40);
      ctx.fillStyle = p.ink;
      ctx.font = `500 25px ${p.fontSans}`;
      drawWrapped(ctx, trigger, pad, y + 82, innerW, 34, 2);
    });
    drawHairline(ctx, pad, 920, pad + innerW, 920, p.line);
    ctx.fillStyle = p.brandText;
    ctx.font = `600 26px ${p.fontSans}`;
    ctx.fillText(b.trustBadge, pad, 982);
  } else {
    drawHairline(ctx, pad, 420, pad + innerW, 420, p.line);
    ctx.fillStyle = p.brandText;
    ctx.font = `600 22px ${p.fontSans}`;
    ctx.fillText(b.trustBadge, pad, 474);
  }

  drawFooter(ctx, p, b.calmFooter, pad, height - (format === "16:9" ? 84 : 118), innerW, format === "16:9" ? 18 : 21);
}

export function drawWrapped(
  ctx: CanvasRenderingContext2D,
  text: string,
  x: number,
  y: number,
  maxW: number,
  lh: number,
  maxLines = 4,
): void {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let cur = "";
  for (const w of words) {
    const next = cur ? `${cur} ${w}` : w;
    if (ctx.measureText(next).width <= maxW) cur = next;
    else {
      if (cur) lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  lines.slice(0, maxLines).forEach((line, i) => ctx.fillText(line, x, y + i * lh));
}

export function drawBox(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
  fill: string,
  stroke?: string,
  lineWidth = 1,
): void {
  ctx.beginPath();
  ctx.roundRect(x, y, w, h, r);
  ctx.fillStyle = fill;
  ctx.fill();
  if (stroke) {
    ctx.lineWidth = lineWidth;
    ctx.strokeStyle = stroke;
    ctx.stroke();
  }
}

export function drawHairline(
  ctx: CanvasRenderingContext2D,
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  color: string,
): void {
  ctx.beginPath();
  ctx.moveTo(x1, y1);
  ctx.lineTo(x2, y2);
  ctx.lineWidth = 1;
  ctx.strokeStyle = color;
  ctx.stroke();
}

export function drawGuardianBadge(
  ctx: CanvasRenderingContext2D,
  p: ShareCardPalette,
  x: number,
  y: number,
): void {
  const label = "Страж Заставы";
  ctx.save();
  ctx.font = `600 17px ${p.fontSans}`;
  const w = Math.ceil(ctx.measureText(label).width) + 28;
  drawBox(ctx, x, y, w, 30, 15, p.warnSoft, p.mascotGold, 1.5);
  ctx.fillStyle = p.warnText;
  ctx.fillText(label, x + 14, y + 20);
  ctx.restore();
}

export function drawShareCardMascot(
  ctx: CanvasRenderingContext2D,
  p: ShareCardPalette,
  x: number,
  y: number,
  size: number,
  mode: "night" | "alert",
  guardian = false,
  cloak: GuardianCloak = "gold",
): void {
  ctx.save();
  ctx.translate(x, y);
  ctx.scale(size / 96, size / 96);
  ctx.beginPath();
  ctx.moveTo(48, 8); ctx.lineTo(82, 20); ctx.lineTo(82, 47);
  ctx.bezierCurveTo(82, 67.5, 67.5, 82.8, 48, 88);
  ctx.bezierCurveTo(28.5, 82.8, 14, 67.5, 14, 47);
  ctx.lineTo(14, 20); ctx.closePath();
  ctx.fillStyle =
    mode === "alert" ? p.dangerSoft
      : guardian ? (cloak === "obsidian" ? p.mascotObsidianShade : cloak === "emerald" ? p.brandSoft : p.warnSoft)
        : p.brandSoft;
  ctx.fill();
  ctx.lineWidth = guardian ? 3 : 2.5;
  ctx.strokeStyle =
    mode === "alert" ? p.danger
      : guardian ? (cloak === "obsidian" ? p.mascotObsidianGlow : cloak === "emerald" ? p.brandText : p.warnText)
        : p.brandText;
  ctx.stroke();

  const capeFill =
    mode === "alert" ? p.danger
      : guardian ? (cloak === "obsidian" ? p.mascotObsidian : cloak === "emerald" ? p.brand : p.mascotGold)
        : p.brand;
  const shadeFill =
    mode === "alert" ? p.dangerSoft
      : guardian ? (cloak === "obsidian" ? p.mascotObsidianShade : cloak === "emerald" ? p.mascotCloakShade : p.mascotGoldShade)
        : p.mascotCloakShade;

  ctx.beginPath();
  ctx.moveTo(27, 76); ctx.lineTo(34, 52); ctx.lineTo(62, 52); ctx.lineTo(69, 76);
  ctx.quadraticCurveTo(58.5, 82, 48, 83.5); ctx.quadraticCurveTo(37.5, 82, 27, 76);
  ctx.closePath();
  ctx.fillStyle = capeFill;
  ctx.fill();

  ctx.save();
  ctx.globalAlpha = 0.45;
  ctx.beginPath();
  ctx.moveTo(48, 52); ctx.lineTo(62, 52); ctx.lineTo(69, 76);
  ctx.quadraticCurveTo(58.5, 82, 48, 83.5); ctx.closePath();
  ctx.fillStyle = shadeFill;
  ctx.fill();
  ctx.restore();

  ctx.beginPath(); ctx.moveTo(40, 55); ctx.lineTo(48, 74); ctx.lineTo(56, 55); ctx.closePath();
  ctx.fillStyle = p.mascotMuzzle; ctx.fill();

  if (guardian) {
    ctx.beginPath();
    ctx.moveTo(48, 56); ctx.lineTo(53, 58.5); ctx.lineTo(53, 62.5);
    ctx.quadraticCurveTo(52, 67, 48, 68.5); ctx.quadraticCurveTo(44, 67, 43, 62.5);
    ctx.lineTo(43, 58.5); ctx.closePath();
    ctx.fillStyle = p.mascotGold; ctx.fill();
    ctx.lineWidth = 1.1; ctx.strokeStyle = p.warnText; ctx.stroke();
  }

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
    ctx.beginPath(); ctx.arc(75, 20, 5.5, 0.4, Math.PI * 1.7);
    ctx.strokeStyle = guardian ? p.warnText : p.infoText; ctx.lineWidth = 2.2; ctx.stroke();
  }
  ctx.restore();
}
