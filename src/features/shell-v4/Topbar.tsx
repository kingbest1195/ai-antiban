import { RefreshCw, Search } from "lucide-react";
import { V4_MASCOT_COPY, V4_SECTION_TITLES, V4_SHELL_COPY } from "../../shared/copy/ru/v4ShellCopy";
import type { ShellV4SectionId, ShellV4Status } from "./types";

export interface TopbarProps {
  section: ShellV4SectionId;
  status: ShellV4Status;
  isCompact?: boolean;
  onOpenPalette: () => void;
  onRefresh?: () => void;
  refreshing?: boolean;
}

function resolveTopBadge(status: ShellV4Status, isCompact: boolean) {
  if (!status.protectionOn) {
    return { text: V4_MASCOT_COPY.topBadge.off, cls: "zs-badge--danger", dot: "za-dot--danger" };
  }
  if (status.vpnDropped) {
    return { text: V4_MASCOT_COPY.topBadge.dropped, cls: "zs-badge--danger", dot: "za-dot--danger" };
  }
  if (status.aiPaused) {
    return { text: V4_MASCOT_COPY.topBadge.paused, cls: "zs-badge--danger", dot: "za-dot--danger" };
  }
  const loc = isCompact
    ? (status.compactLocationLabel ?? status.locationLabel)
    : status.locationLabel;
  const latency = status.latencyMs !== undefined ? ` · ${status.latencyMs} мс` : "";
  const text = loc ? `${loc}${latency}` : V4_MASCOT_COPY.topBadge.active;
  return { text, cls: "zs-badge--ok", dot: "za-dot--ok za-dot--live" };
}

/** Верхняя полоса окна DS v4: заголовок раздела, кнопка поиска `Найти действие [⌘K]`, статус и «Обновить». */
export function Topbar({
  section,
  status,
  isCompact = false,
  onOpenPalette,
  onRefresh,
  refreshing = false,
}: TopbarProps) {
  const badge = resolveTopBadge(status, isCompact);

  return (
    <header className="za-top">
      <h1 className="za-top__title">{V4_SECTION_TITLES[section]}</h1>
      <span className="za-top__spacer" />
      <button
        className="zs-btn zs-btn--quiet zs-btn--sm"
        type="button"
        onClick={onOpenPalette}
        aria-label={V4_SHELL_COPY.searchAria}
      >
        <Search className="zs-ic" strokeWidth={1.75} aria-hidden="true" />
        {!isCompact && <span>{V4_SHELL_COPY.searchPlaceholder}</span>}
        <span className="za-kbd">{V4_SHELL_COPY.searchKbd}</span>
      </button>
      <span className={`zs-badge ${badge.cls}`}>
        <span className={`za-dot ${badge.dot}`} aria-hidden="true" />
        {badge.text}
      </span>
      {onRefresh && (
        <button
          className="zs-btn zs-btn--quiet zs-btn--sm"
          type="button"
          onClick={onRefresh}
          disabled={refreshing}
        >
          <RefreshCw className="zs-ic" strokeWidth={1.75} aria-hidden="true" />
          <span>{refreshing ? V4_SHELL_COPY.refreshBusyBtn : V4_SHELL_COPY.refreshBtn}</span>
        </button>
      )}
    </header>
  );
}
