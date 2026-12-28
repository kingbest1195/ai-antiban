import { Flag } from "../../ui/Flag";
import { formatCountryWithCode } from "../../shared/lib/country";

export interface CleanRoomV51HeroProps {
  readyToLaunch: boolean;
  profilesCount: number;
  exitCountry?: string;
}

/**
 * Светлый (белый) верх раздела «Чистая комната» DS v5.1 (`.za5-hero.za5-ton.is-pap`).
 * По HANDOFF.md §1.1: белый верх + анимированная зелёная дверь + Flag без эмодзи.
 */
export function CleanRoomV51Hero({
  readyToLaunch,
  profilesCount,
  exitCountry,
}: CleanRoomV51HeroProps) {
  const title = profilesCount === 0
    ? "Чистая\nкомната"
    : readyToLaunch
      ? "Можно\nоткрывать"
      : "Нужна\nпроверка";
  const sub = "Отдельный браузер: свой IP, свои cookies, свой часовой пояс";
  const countryCode = exitCountry?.trim() || "";

  return (
    <section className="za5-hero za5-ton is-pap za5-sec-hero za5-sec-hero--room">
      <svg className="za5-deco za5-door" viewBox="0 0 170 170" aria-hidden="true">
        <path d="M22 170V34a22 22 0 0 1 22-22h82a22 22 0 0 1 22 22v136z" fill="var(--flood-room-2)" />
        <path d="M22 170V34a22 22 0 0 1 22-22h18v158z" fill="var(--flood-room)" />
        <g className="za5-door-leaf">
          <path d="M62 12h64a22 22 0 0 1 22 22v136H62z" fill="var(--brand)" />
          <circle cx="78" cy="98" r="6" fill="var(--on-brand)" />
        </g>
      </svg>

      <div className="za5-sec-hero-in">
        <div className="za5-sec-head-body" style={{ maxWidth: 380 }}>
          <h1 className="za5-sec-title">{title}</h1>
          <p className="za5-sec-sub is-pap">{sub}</p>
          {countryCode && countryCode !== "--" && (
            <span className="za5-sec-flag">
              <Flag code={countryCode} size="sm" />
              <span>{formatCountryWithCode(countryCode)}</span>
            </span>
          )}
        </div>
      </div>
    </section>
  );
}
