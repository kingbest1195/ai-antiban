import defaultManifest from "../assets/ai-icons/official/manifest.json";
import { cx } from "./cx";
import "./AiMark.css";

export type AiMarkId = "claude" | "chatgpt" | "gemini" | "antigravity" | "codex" | "cursor";
export type AiMarkSize = "sm" | "md" | "lg";

export interface AiManifestEntry {
  enabled: boolean;
  file: string;
  fallback: string;
  permission: string;
}

export type AiManifest = Record<AiMarkId, AiManifestEntry>;

export type ResolvedAiMark =
  | { mode: "official"; src: string; file: string }
  | { mode: "fallback"; svgRaw: string; file: string };

export interface AiMarkProps {
  provider: AiMarkId;
  size?: AiMarkSize;
  mono?: boolean;
  paused?: boolean;
  className?: string;
  title?: string;
}

const rawFallbackGlobs = import.meta.glob<string>("../assets/ai-icons/*.svg", {
  query: "?raw",
  import: "default",
  eager: true,
});

const rawOfficialGlobs = import.meta.glob<string>("../assets/ai-icons/official/*.svg", {
  query: "?url",
  import: "default",
  eager: true,
});

function basename(path: string): string {
  const parts = path.split("/");
  return parts[parts.length - 1] ?? path;
}

function indexByBasename(globs: Record<string, string>): Record<string, string> {
  const map: Record<string, string> = {};
  for (const [key, value] of Object.entries(globs)) {
    if (value) {
      map[basename(key)] = value;
    }
  }
  return map;
}

const FALLBACK_SVGS = indexByBasename(rawFallbackGlobs);
const OFFICIAL_URLS = indexByBasename(rawOfficialGlobs);
const DEFAULT_MANIFEST: AiManifest = defaultManifest as AiManifest;

function lookupAsset(assets: Record<string, string>, file: string): string | undefined {
  const direct = assets[file];
  if (typeof direct === "string" && direct.trim().length > 0) {
    return direct;
  }
  const target = basename(file);
  for (const [key, value] of Object.entries(assets)) {
    if (basename(key) === target && typeof value === "string" && value.trim().length > 0) {
      return value;
    }
  }
  return undefined;
}

/**
 * Выбирает между официальным логотипом (только при enabled: true и наличии файла)
 * и авторским фолбэк-знаком из бандла.
 */
export function resolveAiMark(
  provider: AiMarkId,
  manifest: Partial<AiManifest> = DEFAULT_MANIFEST,
  officialAssets: Record<string, string> = OFFICIAL_URLS,
): ResolvedAiMark {
  const entry = manifest[provider];
  const officialFile = entry?.file || `${provider}.svg`;
  if (entry?.enabled === true) {
    const officialSrc = lookupAsset(officialAssets, officialFile);
    if (officialSrc) {
      return { mode: "official", src: officialSrc, file: officialFile };
    }
  }

  const fallbackFile = entry?.fallback || `${provider}.svg`;
  const svgRaw = lookupAsset(FALLBACK_SVGS, fallbackFile) ?? lookupAsset(FALLBACK_SVGS, `${provider}.svg`) ?? "";
  return { mode: "fallback", svgRaw, file: fallbackFile };
}

/**
 * Плитка-знак ИИ-сервиса (DS v5.1).
 * Официальные файлы выводятся в нейтральной плитке без перекраски, обводки и приглушения.
 */
export function AiMark({
  provider,
  size = "lg",
  mono = false,
  paused = false,
  className,
  title,
}: AiMarkProps) {
  const resolved = resolveAiMark(provider);

  if (resolved.mode === "official") {
    return (
      <span
        className={cx("z5-ai-official", `z5-ai--${size}`, paused && "is-paused", className)}
        data-provider={provider}
        data-mode="official"
        title={title}
      >
        <img
          className="z5-ai-official-img"
          src={resolved.src}
          alt=""
          aria-hidden="true"
          draggable={false}
        />
      </span>
    );
  }

  return (
    <span
      className={cx(
        "z5-ai-tile",
        `z5-ai-tile--${provider}`,
        `z5-ai--${size}`,
        mono && "z5-ai-tile--mono",
        paused && "is-paused",
        className,
      )}
      data-provider={provider}
      data-mode="fallback"
      title={title}
    >
      <span
        className="z5-ai-glyph"
        aria-hidden="true"
        // SVG строго из статического import.meta.glob бандла.
        dangerouslySetInnerHTML={{ __html: resolved.svgRaw }}
      />
    </span>
  );
}
