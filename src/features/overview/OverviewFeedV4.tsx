import { useEffect, useRef, useState } from "react";
import type { CSSProperties, RefObject } from "react";
import type { GatewayStatsSnapshot, RecentGatewayEvent } from "../../types";
import { Button, cx } from "../../ui";
import { writeClipboard } from "../../shared/lib/clipboard";
import { useAnimatedNumber } from "../../shared/hooks/useAnimatedNumber";
import { useDocumentVisible } from "../../shared/hooks/useDocumentVisible";
import { formatClock, formatNumber, maskIpsInText } from "../../shared/lib/format";
import {
  classifyGatewayEvent,
  formatGatewayEventsLog,
  matchesGatewayEventFilter,
  visibleGatewayEvents,
} from "../../shared/lib/gatewayEvents";
import type { GatewayEventFilter } from "../../shared/lib/gatewayEvents";

export interface OverviewFeedV4Props {
  gatewayStats: GatewayStatsSnapshot | null;
  hideIpMode?: boolean;
  feedRows?: number;
  cardRef?: RefObject<HTMLElement | null>;
  onCopySuccess?: (title: string) => void;
}

function eventKey(ev: RecentGatewayEvent): string {
  return `${ev.timestamp}-${ev.host}-${ev.action}-${ev.provider}`;
}

/**
 * Живая лента шлюза DS v4:
 * - 3 счётчика-фильтра (`защищено` / `сбоев отражено` / `напрямую`)
 * - Чередование `.za-ev--new` / `.za-ev--b` (`za-evin`) и `.za-counter--bump` / `.za-counter--bump2`
 * - Данные из `GatewayStatsSnapshot` (`utils/api/events.ts` + `gatewayEvents.ts`)
 */
export function OverviewFeedV4({
  gatewayStats,
  hideIpMode = false,
  feedRows = 6,
  cardRef,
  onCopySuccess,
}: OverviewFeedV4Props) {
  const [filter, setFilter] = useState<GatewayEventFilter>("all");
  const [copied, setCopied] = useState(false);
  const isVisible = useDocumentVisible();

  const seqRef = useRef(0);
  const prevTopRef = useRef<string | null>(null);
  const prevCountsRef = useRef<{ ok: number; fail: number; direct: number } | null>(null);
  const [bumpKey, setBumpKey] = useState<"ok" | "fail" | "direct" | null>(null);
  const [animSeq, setAnimSeq] = useState(0);

  const allEvents = visibleGatewayEvents(gatewayStats?.recent_events);
  const filteredEvents = allEvents.filter((ev) => matchesGatewayEventFilter(ev, filter));
  const visibleFeed = filteredEvents.slice(0, feedRows);

  const okCount = gatewayStats?.protected_ai_requests ?? 0;
  const failCount = gatewayStats?.intercepted_leaks ?? 0;
  const directCount = gatewayStats?.direct_bypassed_requests ?? 0;
  const animOkCount = useAnimatedNumber(okCount, 320);
  const animFailCount = useAnimatedNumber(failCount, 320);
  const animDirectCount = useAnimatedNumber(directCount, 320);

  useEffect(() => {
    const top = allEvents[0] ? eventKey(allEvents[0]) : null;
    const prevCounts = prevCountsRef.current;
    let nextBump: "ok" | "fail" | "direct" | null = null;
    if (prevCounts) {
      if (okCount > prevCounts.ok) nextBump = "ok";
      else if (failCount > prevCounts.fail) nextBump = "fail";
      else if (directCount > prevCounts.direct) nextBump = "direct";
    }
    const topChanged = Boolean(top && prevTopRef.current && top !== prevTopRef.current);
    prevTopRef.current = top;
    prevCountsRef.current = { ok: okCount, fail: failCount, direct: directCount };

    if (nextBump || topChanged) {
      seqRef.current += 1;
      setAnimSeq(seqRef.current);
      if (nextBump) setBumpKey(nextBump);
    }
  }, [allEvents, okCount, failCount, directCount]);

  const handleCopyLog = async () => {
    const text = formatGatewayEventsLog(filteredEvents, gatewayStats, filter);
    const ok = await writeClipboard(text);
    if (ok) {
      setCopied(true);
      onCopySuccess?.("Лог скопирован");
      if (typeof window !== "undefined") {
        window.setTimeout(() => setCopied(false), 2200);
      }
    }
  };

  const toggleFilter = (key: "protected" | "failures" | "direct") => {
    setFilter((prev) => (prev === key ? "all" : key));
  };

  const bumpClass = (key: "ok" | "fail" | "direct") => {
    if (bumpKey !== key) return "";
    return animSeq % 2 ? "za-counter--bump2" : "za-counter--bump";
  };

  const counters: Array<{
    id: "ok" | "fail" | "direct";
    filterKey: "protected" | "failures" | "direct";
    label: string;
    value: string;
    danger?: boolean;
  }> = [
    {
      id: "ok",
      filterKey: "protected",
      label: "защищено",
      value: gatewayStats ? formatNumber(animOkCount) : "—",
    },
    {
      id: "fail",
      filterKey: "failures",
      label: "сбоев отражено",
      value: gatewayStats ? formatNumber(animFailCount) : "—",
      danger: failCount > 0,
    },
    {
      id: "direct",
      filterKey: "direct",
      label: "напрямую",
      value: gatewayStats ? formatNumber(animDirectCount) : "—",
    },
  ];

  const newEvClass = animSeq > 0 ? (animSeq % 2 ? "za-ev--b" : "za-ev--new") : "";
  const seenKeys = new Map<string, number>();

  return (
    <section
      ref={cardRef}
      className={cx("zs-card", !isVisible && "za-paused")}
      data-paused={isVisible ? "false" : "true"}
      aria-label="Лента шлюза"
      data-tour="overview-feed"
    >
      <div className="zs-card__head">
        <h3 className="zs-card__title">Лента шлюза</h3>
        <span className="za-live">
          <span className="za-dot za-dot--ok za-dot--live" aria-hidden="true" />
          вживую
        </span>
      </div>

      <div className="za-counters">
        {counters.map((c) => (
          <button
            key={c.id}
            className={cx("za-counter", bumpClass(c.id))}
            type="button"
            aria-pressed={filter === c.filterKey}
            onClick={() => toggleFilter(c.filterKey)}
          >
            <b style={{ color: c.danger ? "var(--danger-text)" : "var(--ink)" }}>{c.value}</b>
            <span>{c.label}</span>
          </button>
        ))}
      </div>

      <ul
        className="za-feed"
        aria-live="polite"
        style={{ "--za-feed-rows": feedRows } as CSSProperties}
      >
        {visibleFeed.length === 0 ? (
          <li className="za-feed__empty">
            <p className="za-lead" style={{ padding: "12px 0" }}>
              Событий по этому фильтру пока нет.
            </p>
          </li>
        ) : (
          visibleFeed.map((ev, idx) => {
            const { category, statusLabel } = classifyGatewayEvent(ev);
            const displayHost = maskIpsInText(ev.host, hideIpMode);
            const baseKey = eventKey(ev);
            const occ = seenKeys.get(baseKey) ?? 0;
            seenKeys.set(baseKey, occ + 1);
            const stableKey = occ === 0 ? baseKey : `${baseKey}#${occ}`;
            const dotClass =
              category === "protected"
                ? "za-ev__dot--ok"
                : category === "manualAllow"
                  ? "za-ev__dot--warn"
                  : category === "failure"
                    ? "za-ev__dot--danger"
                    : "";
            return (
              <li
                key={stableKey}
                className={cx("za-ev", idx === 0 && newEvClass)}
              >
                <span className={cx("za-ev__dot", dotClass)} aria-hidden="true" />
                <span className="za-ev__host" title={displayHost}>
                  {displayHost}
                </span>
                <span className="za-ev__meta" title={`${statusLabel} · ${formatClock(ev.timestamp)}`}>
                  {statusLabel} · {formatClock(ev.timestamp)}
                </span>
              </li>
            );
          })
        )}
      </ul>

      <div className="za-feed__foot">
        <Button
          size="sm"
          variant="quiet"
          icon={copied ? "check" : "copy"}
          onClick={() => void handleCopyLog()}
        >
          {copied ? "Лог скопирован" : "Скопировать лог"}
        </Button>
      </div>
    </section>
  );
}
