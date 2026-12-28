import type { CSSProperties } from "react";
import { Globe } from "lucide-react";
import { normalizeCountryCode } from "../shared/lib/country";
import { cx } from "./cx";
import "./Flag.css";

const FLAG_MODULES = import.meta.glob<string>("../assets/flags/*.svg", {
  query: "?url",
  import: "default",
  eager: true,
});

const FLAG_URLS: Readonly<Record<string, string>> = Object.fromEntries(
  Object.entries(FLAG_MODULES).flatMap(([path, url]) => {
    const match = path.match(/[\\/]([a-z]{2})\.svg$/i);
    if (!match || !url) return [];
    return [[match[1].toLowerCase(), url]];
  }),
);

/** Количество встроенных SVG-флагов, доступных компоненту Flag. */
export const FLAG_ASSET_COUNT = Object.keys(FLAG_URLS).length;

export type FlagSize = "sm" | "md" | "lg" | number;

const SIZE_PX = {
  sm: 16,
  md: 20,
  lg: 24,
} as const;

/** Возвращает URL встроенного SVG-флага для ISO-кода страны или null, если флага нет. */
export function resolveFlagUrl(code: string | null | undefined): string | null {
  const normalized = normalizeCountryCode(code);
  if (!/^[A-Z]{2}$/.test(normalized)) return null;
  return FLAG_URLS[normalized.toLowerCase()] ?? null;
}

export interface FlagProps {
  /** Двухбуквенный ISO-код страны (поддерживает регистр и алиас UK). */
  code?: string | null;
  /** Размер: sm (16), md (20), lg (24) или число в px. По умолчанию md. */
  size?: FlagSize;
  /** Дополнительный CSS-класс обёртки. */
  className?: string;
  /** Подсказка при наведении на обёртку. */
  title?: string;
}

/**
 * Рендерит SVG-флаг страны через img-тег (без inline SVG, чтобы не конфликтовали id)
 * либо нейтральный глобус, если код пуст или флага нет в комплекте.
 */
export function Flag({ code, size = "md", className, title }: FlagProps) {
  const normalized = normalizeCountryCode(code);
  const url = resolveFlagUrl(code);
  const isCustomSize = typeof size === "number";
  const px = isCustomSize ? size : SIZE_PX[size];
  const presetClass = isCustomSize ? undefined : `za-flag--${size}`;
  const customStyle: CSSProperties | undefined = isCustomSize
    ? {
        width: px,
        height: px,
        borderRadius: Math.max(4, Math.round(px * 0.34)),
      }
    : undefined;

  if (!url) {
    const globePx = Math.max(12, Math.round(px * 0.85));
    return (
      <span
        className={cx("za-flag", presetClass, "za-flag--fallback", className)}
        data-country={normalized || undefined}
        style={customStyle}
        title={title}
      >
        <Globe
          width={globePx}
          height={globePx}
          strokeWidth={1.75}
          aria-hidden="true"
          focusable="false"
        />
      </span>
    );
  }

  return (
    <span
      className={cx("za-flag", presetClass, "za-flag--img", className)}
      data-country={normalized}
      style={customStyle}
      title={title}
    >
      <img
        className="za-flag-img"
        src={url}
        alt=""
        aria-hidden="true"
        draggable={false}
        width={px}
        height={px}
      />
    </span>
  );
}
