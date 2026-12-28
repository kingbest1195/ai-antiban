import { saveShareCardPng } from "../../utils/api/aiDna";

export { saveShareCardPng };

export const SHARE_CARD_WIDTH = 1080;
export const SHARE_CARD_HEIGHT = 1350;
export const SHARE_CARD_16_9_WIDTH = 1600;
export const SHARE_CARD_16_9_HEIGHT = 900;

export type ShareCardFormat = "4:5" | "16:9";
export type ShareCardTheme = "dark" | "light";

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

function resolveLightPalette(fontSans: string, fontMono: string): ShareCardPalette {
  return {
    bg0: "hsl(216 25% 96%)",
    bg1: "hsl(0 0% 100%)",
    bg2: "hsl(216 20% 94%)",
    bg3: "hsl(215 18% 88%)",
    line: "hsl(215 18% 84%)",
    ink: "hsl(222 30% 10%)",
    ink2: "hsl(220 14% 34%)",
    ink3: "hsl(218 12% 48%)",
    brand: "hsl(160 84% 34%)",
    brandText: "hsl(161 90% 24%)",
    brandSoft: "hsl(152 60% 91%)",
    danger: "hsl(348 83% 47%)",
    dangerText: "hsl(346 80% 38%)",
    dangerSoft: "hsl(350 75% 94%)",
    warnText: "hsl(32 90% 32%)",
    warnSoft: "hsl(45 92% 91%)",
    onWarn: "hsl(36 81% 10%)",
    infoText: "hsl(204 82% 34%)",
    mascotFur: "hsl(35 71% 56%)",
    mascotMuzzle: "hsl(37 64% 89%)",
    mascotEye: "hsl(220 23% 10%)",
    mascotCloakShade: "hsl(161 94% 26%)",
    mascotGold: "hsl(42 78% 48%)",
    mascotGoldShade: "hsl(39 75% 34%)",
    mascotObsidian: "hsl(223 22% 24%)",
    mascotObsidianShade: "hsl(225 29% 14%)",
    mascotObsidianGlow: "hsl(215 20% 55%)",
    fontSans,
    fontMono,
  };
}

/** Палитра карточек: строго CSS-токены и hsl()-фолбэки без сырых hex/rgb. */
export function resolveShareCardPalette(theme: ShareCardTheme = "dark"): ShareCardPalette {
  const s =
    typeof document !== "undefined" &&
    typeof getComputedStyle === "function" &&
    document.documentElement
      ? getComputedStyle(document.documentElement)
      : null;
  const fontSans = tok(s, "--font-sans", '"Golos Text", system-ui, sans-serif');
  const fontMono = tok(s, "--font-mono", '"JetBrains Mono", ui-monospace, monospace');
  if (theme === "light") return resolveLightPalette(fontSans, fontMono);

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
    fontSans,
    fontMono,
  };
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
  if (savedPath) return { method: "native", savedPath, filename };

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

export async function copyShareCardImage(blob: Blob): Promise<boolean> {
  try {
    if (
      typeof navigator === "undefined" ||
      !navigator.clipboard?.write ||
      typeof ClipboardItem === "undefined"
    ) {
      return false;
    }
    await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
    return true;
  } catch {
    return false;
  }
}
