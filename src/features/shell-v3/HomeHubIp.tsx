import { useCallback, useEffect, useRef, useState } from "react";
import { Icon, Menu, cx } from "../../ui";
import type { MenuEntry } from "../../ui";
import { overview as copy } from "../../shared/copy/ru";
import { normalizeCountryCode } from "../../shared/lib/country";
import { isIpShortened, shortenIp } from "../../shared/lib/ip";

export interface HomeHubIpLineProps {
  /** Адрес в виде, пригодном для показа (с учётом режима скрытия IP). */
  ip: string | null;
  /** Страна словом с кодом, например «Великобритания (GB)». */
  country: string | null;
  countryCode?: string | null;
  strictBadge: boolean;
  menu: MenuEntry[];
  /** Копирует ПОЛНЫЙ адрес (существующий overview.onCopyIp). */
  onCopy: () => void;
}

const FEEDBACK_MS = 2200;
const FEEDBACK_LONG_MS = 5000;
const HOVER_REVEAL_MS = 350;

/**
 * Строка «IP · страна · Строгий · ⋯» на Home Hub.
 * IPv4 всегда целиком; страна уступает место первой (в узком окне остаётся код); длинный IPv6
 * сокращается по середине, а полный адрес показывается во всплывающей подсказке по клику или удержанию курсора.
 */
export function HomeHubIpLine({ ip, country, countryCode, strictBadge, menu, onCopy }: HomeHubIpLineProps) {
  const [copied, setCopied] = useState(false);
  const [hoverFull, setHoverFull] = useState(false);
  const copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const hoverTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      if (copyTimer.current) clearTimeout(copyTimer.current);
      if (hoverTimer.current) clearTimeout(hoverTimer.current);
    },
    [],
  );

  const shortened = ip ? isIpShortened(ip) : false;
  const dismiss = useCallback(() => {
    if (copyTimer.current) clearTimeout(copyTimer.current);
    if (hoverTimer.current) clearTimeout(hoverTimer.current);
    copyTimer.current = null;
    hoverTimer.current = null;
    setCopied(false);
    setHoverFull(false);
  }, []);

  const handleClick = () => {
    onCopy();
    setCopied(true);
    if (copyTimer.current) clearTimeout(copyTimer.current);
    copyTimer.current = setTimeout(() => {
      copyTimer.current = null;
      setCopied(false);
    }, shortened ? FEEDBACK_LONG_MS : FEEDBACK_MS);
  };

  const handlePointerEnter = () => {
    if (!shortened) return;
    if (hoverTimer.current) clearTimeout(hoverTimer.current);
    hoverTimer.current = setTimeout(() => {
      hoverTimer.current = null;
      setHoverFull(true);
    }, HOVER_REVEAL_MS);
  };

  const handlePointerLeave = () => {
    if (hoverTimer.current) {
      clearTimeout(hoverTimer.current);
      hoverTimer.current = null;
    }
    setHoverFull(false);
  };

  const code = normalizeCountryCode(countryCode);
  const showCode = Boolean(code) && country !== code;
  const popOpen = copied || (shortened && hoverFull);

  return (
    <div
      className={cx(
        "zs-v3-meta zs-v3-meta--ip",
        strictBadge && "zs-v3-meta--strict",
        shortened && "zs-v3-meta--long",
      )}
    >
      {ip && (
        <span className="zs-v3-meta__ipwrap" onMouseLeave={handlePointerLeave}>
          <button
            type="button"
            className="zs-mono zs-v3-meta__ip"
            title={ip}
            aria-label={`${copy.ipMenu.copy}: ${ip}`}
            onClick={handleClick}
            onMouseEnter={handlePointerEnter}
            onFocus={() => {
              if (shortened) setHoverFull(true);
            }}
            onBlur={() => setHoverFull(false)}
            onKeyDown={(e) => {
              if (e.key === "Escape") dismiss();
            }}
          >
            {shortenIp(ip)}
          </button>
          <span className="zs-v3-ip-pop" role="status" aria-live="polite" data-open={popOpen ? "true" : "false"}>
            {popOpen && (
              <>
                {shortened && <span className="zs-mono zs-v3-ip-pop__full">{ip}</span>}
                {copied && <span className="zs-v3-ip-pop__note">{copy.ipMenu.copied}</span>}
              </>
            )}
          </span>
        </span>
      )}
      {ip && country && (
        <span className="zs-v3-meta__dot" aria-hidden="true">
          ·
        </span>
      )}
      {country && (
        <span className="zs-v3-meta__country" title={country}>
          <span className="zs-v3-meta__country-full">{country}</span>
          {showCode && <span className="zs-v3-meta__country-code">{code}</span>}
        </span>
      )}
      {strictBadge && (
        <span className="zs-v3-meta__strict" title={copy.ipMenu.strictBadgeTitle}>
          <Icon name="lock" size={11} />
          {copy.ipMenu.strictBadge}
        </span>
      )}
      <Menu items={menu} label={copy.ipMenu.label} align="end" className="zs-v3-meta__menu" />
    </div>
  );
}
