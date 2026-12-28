import { Bug, Compass, RefreshCw } from "lucide-react";
import { Flag, cx } from "../../ui";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { V4_MASCOT_COPY, V4_SECTION_TITLES, V4_SHELL_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { hasCountryMention } from "../../shared/lib/country";
import type { ProviderId } from "../../types";
import type { ExplainTargetProps } from "../mascot";
import type { FloodTone, ShellV4RouteGroup, ShellV4SectionId, ShellV4Status } from "./types";

const PROVIDER_DISPLAY_NAMES: Record<ProviderId, string> = {
  anthropic: "Claude",
  openai: "ChatGPT",
  gemini: "Gemini",
  antigravity: "Antigravity",
};

const OPENAI_SPOKE_ANGLES = [0, 60, 120, 180, 240, 300] as const;

/** Компактная монохромная мини-иконка провайдера (12×12, currentColor, без сырых hex). */
export function ProviderMiniIcon({ provider }: { provider: ProviderId }) {
  switch (provider) {
    case "anthropic":
      return (
        <svg className="za-top__prov-ic" viewBox="0 0 24 24" width="12" height="12" fill="none" aria-hidden="true" data-provider="anthropic">
          <path d="M12 3v18M5.6 5.6l12.8 12.8M3 12h18M18.4 5.6 5.6 18.4" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" />
        </svg>
      );
    case "openai":
      return (
        <svg className="za-top__prov-ic" viewBox="0 0 24 24" width="12" height="12" fill="none" aria-hidden="true" data-provider="openai">
          {OPENAI_SPOKE_ANGLES.map((angle) => (
            <path
              key={angle}
              d="M10.4 9.2V5.5a3.6 3.6 0 0 1 6.5 1.8"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
              transform={angle === 0 ? undefined : `rotate(${angle} 12 12)`}
            />
          ))}
        </svg>
      );
    case "gemini":
      return (
        <svg className="za-top__prov-ic" viewBox="0 0 24 24" width="12" height="12" fill="none" aria-hidden="true" data-provider="gemini">
          <path d="M12 2.5C12.9 8.2 15.8 11.1 21.5 12C15.8 12.9 12.9 15.8 12 21.5C11.1 15.8 8.2 12.9 2.5 12C8.2 11.1 11.1 8.2 12 2.5Z" fill="currentColor" />
        </svg>
      );
    case "antigravity":
      return (
        <svg className="za-top__prov-ic" viewBox="0 0 24 24" width="12" height="12" fill="none" aria-hidden="true" data-provider="antigravity">
          <path d="M12 3 4.5 19h3.6l1.7-3.8h4.4l1.7 3.8h3.6L12 3Zm-1.1 9.2L12 9.4l1.1 2.8h-2.2Z" fill="currentColor" />
        </svg>
      );
  }
}

function formatRouteGroupTitle(group: ShellV4RouteGroup): string {
  const providersText = group.providers.map((p) => PROVIDER_DISPLAY_NAMES[p]).join(", ");
  const geo = group.countryLabel || group.countryCode || "";
  let routePart: string;
  if (group.isDirect) {
    routePart = geo ? `Через ваш VPN — ${geo}` : "Через ваш VPN";
  } else if (group.routeLabel) {
    if (group.countryCode && hasCountryMention(group.routeLabel, group.countryCode)) {
      const hasCode = new RegExp(`(^|[^A-Z0-9])${group.countryCode}([^A-Z0-9]|$)`, "i").test(group.routeLabel);
      routePart = hasCode ? group.routeLabel : `${group.routeLabel} (${group.countryCode})`;
    } else {
      routePart = geo ? `${group.routeLabel} — ${geo}` : group.routeLabel;
    }
  } else {
    routePart = geo || "Выделенный маршрут";
  }
  const lat = group.latencyMs !== undefined ? ` · ${group.latencyMs} мс` : "";
  return `${providersText}: ${routePart}${lat}`;
}

function stageToneClass(tone: FloodTone): string {
  switch (tone) {
    case "ok":
      return "is-ok";
    case "warn":
      return "is-wrn";
    case "danger":
      return "is-bad";
    case "room":
      return "is-pap";
    default:
      return "";
  }
}

export interface TopbarProps {
  section: ShellV4SectionId;
  status: ShellV4Status;
  isCompact?: boolean;
  scrolled?: boolean;
  stageTone?: FloodTone;
  onRefresh?: () => void;
  refreshing?: boolean;
  onOpenBugReport?: () => void;
  onStartTour?: () => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

function resolveTopBadge(status: ShellV4Status, isCompact: boolean) {
  if (!status.protectionOn) {
    return { text: V4_MASCOT_COPY.topBadge.off, cls: "zs-badge--danger", dot: "za-dot--danger", showFlag: false, countryCode: undefined };
  }
  if (status.vpnDropped) {
    return { text: V4_MASCOT_COPY.topBadge.dropped, cls: "zs-badge--danger", dot: "za-dot--danger", showFlag: false, countryCode: undefined };
  }
  if (status.aiPaused) {
    return { text: V4_MASCOT_COPY.topBadge.paused, cls: "zs-badge--danger", dot: "za-dot--danger", showFlag: false, countryCode: undefined };
  }
  const loc = isCompact
    ? (status.compactLocationLabel ?? status.locationLabel)
    : status.locationLabel;
  const latency = status.latencyMs !== undefined ? ` · ${status.latencyMs} мс` : "";
  const text = loc ? `${loc}${latency}` : V4_MASCOT_COPY.topBadge.active;
  const resolvedCountry = status.compactLocationLabel && /^[A-Z]{2}$/i.test(status.compactLocationLabel.trim())
    ? status.compactLocationLabel.trim().toUpperCase()
    : status.countryCode;
  return { text, cls: "zs-badge--ok", dot: "za-dot--ok za-dot--live", showFlag: Boolean(resolvedCountry), countryCode: resolvedCountry };
}

/** Плавающая верхняя полоса DS v5.1 (`.za5-bar`): фон `var(--f)` после 30px прокрутки, `Flag` вместо эмодзи. */
export function Topbar({
  section,
  status,
  isCompact = false,
  scrolled = false,
  stageTone = "quiet",
  onRefresh,
  refreshing = false,
  onOpenBugReport,
  onStartTour,
  getExplainProps,
}: TopbarProps) {
  const explainAttrs = (key: ExplainKey): Partial<ExplainTargetProps> =>
    getExplainProps ? getExplainProps(key) : { "data-explain": key };
  const badge = resolveTopBadge(status, isCompact);
  const multiRoutes =
    status.protectionOn &&
    !status.vpnDropped &&
    !status.aiPaused &&
    status.routeGroups &&
    status.routeGroups.length > 1
      ? status.routeGroups
      : null;

  const isOverview = section === "overview";

  return (
    <header
      className={cx(
        "za-top za5-bar za5-ton",
        stageToneClass(stageTone),
        scrolled && "is-scrolled",
      )}
    >
      <b className="za-top__title">{V4_SECTION_TITLES[section]}</b>
      <span className="za-top__spacer za5-sp" />

      {!isOverview && (
        multiRoutes ? (
          <div
            className={cx("za-top__routes", multiRoutes.length > 2 && "za-top__routes--dense")}
            role="status"
            aria-label={multiRoutes.map(formatRouteGroupTitle).join("; ")}
          >
            {multiRoutes.map((group, idx) => {
              const tooltip = formatRouteGroupTitle(group);
              const codeText = group.countryCode || (group.isDirect ? "VPN" : group.routeLabel || "Ключ");
              return (
                <span
                  key={group.id}
                  className="zs-badge zs-badge--ok za-top__route-pill"
                  title={tooltip}
                  aria-label={tooltip}
                >
                  {idx === 0 && <span className="za-dot za-dot--ok za-dot--live" aria-hidden="true" />}
                  {group.countryCode && <Flag code={group.countryCode} size="sm" />}
                  <span className="za-top__prov-icons" aria-hidden="true">
                    {group.providers.map((p) => (
                      <ProviderMiniIcon key={p} provider={p} />
                    ))}
                  </span>
                  <span className="za-top__route-code">{codeText}</span>
                  {group.latencyMs !== undefined && (
                    <span className="za-top__route-latency">{` · ${group.latencyMs} мс`}</span>
                  )}
                </span>
              );
            })}
          </div>
        ) : (
          <span className={cx("zs-badge", badge.cls)} title={badge.text}>
            {badge.showFlag ? (
              <Flag code={badge.countryCode} size="sm" />
            ) : (
              <span className={cx("za-dot", badge.dot)} aria-hidden="true" />
            )}
            <span className="za-top__badge-text">{badge.text}</span>
          </span>
        )
      )}

      <button
        className="za5-bb za-top__tour"
        type="button"
        aria-label={V4_SHELL_COPY.tourAria}
        title={V4_SHELL_COPY.tourAria}
        onClick={onStartTour}
        {...explainAttrs("tour")}
      >
        <Compass className="zs-ic" size={16} strokeWidth={1.85} aria-hidden="true" />
        {!isCompact && <span>{V4_SHELL_COPY.tourBtn}</span>}
      </button>

      <button
        className="za5-bb za-top__bug"
        type="button"
        aria-label={V4_SHELL_COPY.bugReportBtn}
        title={V4_SHELL_COPY.bugReportBtn}
        onClick={onOpenBugReport}
        {...explainAttrs("bugReport")}
      >
        <Bug className="zs-ic" size={16} strokeWidth={1.85} aria-hidden="true" />
        {!isCompact && <span>{V4_SHELL_COPY.bugReportBtn}</span>}
      </button>

      {onRefresh && (
        <button
          className={cx("za5-bb is-ic za-top__refresh", refreshing && "za5-spin")}
          type="button"
          aria-label={refreshing ? V4_SHELL_COPY.refreshBusyBtn : V4_SHELL_COPY.refreshBtn}
          title={refreshing ? V4_SHELL_COPY.refreshBusyBtn : V4_SHELL_COPY.refreshBtn}
          onClick={onRefresh}
          disabled={refreshing}
          {...explainAttrs("refresh")}
        >
          <RefreshCw className="zs-ic" size={16} strokeWidth={1.85} aria-hidden="true" />
        </button>
      )}
    </header>
  );
}
