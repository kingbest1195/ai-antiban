import { Flag, Icon, cx } from "../../ui";
import type { CheckItem } from "./checksModel";

export interface ChecksV51HeroProps {
  items: CheckItem[];
  busy: boolean;
  passed: number;
  total: number;
  failed: number;
  remaining?: number;
  unknownCount?: number;
  countryCode?: string | null;
  countryLabel?: string | null;
  onRecheck?: () => void;
}

function tileTone(item: CheckItem | undefined): { cls: string; icon: "check" | "alert" | "refresh" | "help" } {
  if (!item) return { cls: "", icon: "help" };
  if (item.pending) return { cls: "is-rn", icon: "refresh" };
  if (item.ok) return { cls: "is-ok", icon: "check" };
  if (item.cls === "warn" || item.cls === "crit") return { cls: item.cls === "crit" ? "is-bd" : "is-wn", icon: "alert" };
  return { cls: "", icon: "help" };
}

/** Тёмный верх раздела «Проверки» DS v5.1 с сеткой 7×2 плиток проверок и флагом страны. */
export function ChecksV51Hero({
  items,
  busy,
  passed,
  total,
  failed,
  remaining,
  unknownCount = 0,
  countryCode,
  countryLabel,
  onRecheck,
}: ChecksV51HeroProps) {
  const tiles = Array.from({ length: 14 }, (_, idx) => items[idx]);
  const issueCount = remaining ?? Math.max(0, total - passed);
  const title = busy
    ? `Проверяем,\n${passed} из ${total}`
    : `${passed} из ${total}\nв порядке`;
  const sub = busy
    ? "Страж осматривается"
    : issueCount > 0
      ? unknownCount > 0 && failed > 0
        ? `Осталось замечаний: ${issueCount} (${failed} · не проверено: ${unknownCount})`
        : issueCount === 1
          ? "Осталось 1 замечание"
          : `Осталось замечаний: ${issueCount}`
      : "Неприменимые проверки не считаем";
  const normalizedCountry = countryCode?.trim().toUpperCase();
  const showFlag = Boolean(normalizedCountry && normalizedCountry !== "--");

  return (
    <section className="za5-hero za5-ton is-nite za5-checks-hero" aria-label="Проверки">
      <div className="za5-cks" aria-hidden="true">
        {tiles.map((item, idx) => {
          const t = tileTone(item);
          return (
            <span key={item?.id ?? `slot-${idx}`} className={cx("za5-ck", t.cls)}>
              <Icon name={t.icon} />
            </span>
          );
        })}
      </div>
      <div className="za5-hero-in">
        <h1 className="za5-d2">{title}</h1>
        <p className="za5-sub za5-checks-hero__sub">
          {showFlag && (
            <span className="za5-checks-hero__flag">
              <Flag code={normalizedCountry} size="sm" title={countryLabel ?? normalizedCountry} />
            </span>
          )}
          <span>{sub}</span>
        </p>
      </div>
      {onRecheck && (
        <div className="za5-acts">
          <button
            type="button"
            className="za5-b"
            disabled={busy}
            onClick={onRecheck}
          >
            <Icon name="refresh" />
            <span>{busy ? "Проверяем…" : "Проверить ещё раз"}</span>
          </button>
        </div>
      )}
    </section>
  );
}
