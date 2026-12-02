import { useState } from "react";
import type { GatewayStatsSnapshot } from "../../types";
import { Badge, Button, Card, Mono, Row, Rows, Stat, Stats } from "../../ui";
import { cx } from "../../ui/cx";
import { overview as copy } from "../../shared/copy/ru";
import { writeClipboard } from "../../shared/lib/clipboard";
import { formatClock, formatNumber, maskIpsInText } from "../../shared/lib/format";
import {
  classifyGatewayEvent,
  formatGatewayEventsLog,
  matchesGatewayEventFilter,
  visibleGatewayEvents,
} from "../../shared/lib/gatewayEvents";
import type { GatewayEventFilter } from "../../shared/lib/gatewayEvents";
import "./stats.css";

export interface StatsPageProps {
  gatewayStats: GatewayStatsSnapshot | null;
  hideIpMode?: boolean;
}

const FILTER_OPTIONS: Array<{ value: GatewayEventFilter; label: string }> = [
  { value: "all", label: copy.events.filters.all },
  { value: "failures", label: copy.events.filters.failures },
  { value: "protected", label: copy.events.filters.protected },
  { value: "direct", label: copy.events.filters.direct },
];

/** Экран «Статистика шлюза»: 3 счётчика и скроллируемая лента событий (до 200 записей) с фильтрами. */
export function StatsPage({ gatewayStats, hideIpMode = false }: StatsPageProps) {
  const [filter, setFilter] = useState<GatewayEventFilter>("all");
  const [copyStatus, setCopyStatus] = useState<"idle" | "copied" | "failed">("idle");

  const allEvents = visibleGatewayEvents(gatewayStats?.recent_events);
  const filteredEvents = allEvents.filter((ev) => matchesGatewayEventFilter(ev, filter));

  const handleCopyLog = async () => {
    const text = formatGatewayEventsLog(filteredEvents, gatewayStats, filter);
    const ok = await writeClipboard(text);
    setCopyStatus(ok ? "copied" : "failed");
    if (typeof window !== "undefined") {
      window.setTimeout(() => setCopyStatus("idle"), 2500);
    }
  };

  const copyLabel =
    copyStatus === "copied"
      ? copy.events.copiedLog
      : copyStatus === "failed"
        ? copy.events.copyLogError
        : copy.events.copyLog;

  return (
    <div className="zs-stack">
      <Stats>
        <Stat
          layer={1}
          value={gatewayStats ? formatNumber(gatewayStats.protected_ai_requests) : "—"}
          label={copy.events.statsCards.protected}
        />
        <Stat
          layer={1}
          tone={(gatewayStats?.intercepted_leaks ?? 0) > 0 ? "danger" : "neutral"}
          value={gatewayStats ? formatNumber(gatewayStats.intercepted_leaks) : "—"}
          label={copy.events.statsCards.failures}
        />
        <Stat
          layer={1}
          value={gatewayStats ? formatNumber(gatewayStats.direct_bypassed_requests) : "—"}
          label={copy.events.statsCards.direct}
        />
      </Stats>

      <Card
        title={copy.events.title}
        aside={
          <Button
            size="sm"
            variant="quiet"
            icon={copyStatus === "copied" ? "check" : "copy"}
            onClick={() => void handleCopyLog()}
          >
            {copyLabel}
          </Button>
        }
      >
        <div className="zs-stats-chips" role="radiogroup" aria-label={copy.events.title}>
          {FILTER_OPTIONS.map((opt) => {
            const active = filter === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                role="radio"
                aria-checked={active}
                className={cx("zs-stats-chip", active && "zs-stats-chip--active")}
                onClick={() => setFilter(opt.value)}
              >
                {opt.label}
              </button>
            );
          })}
        </div>

        <div className="zs-stats-feed">
          {allEvents.length === 0 ? (
            <p className="zs-stats-empty">{copy.events.waiting}</p>
          ) : filteredEvents.length === 0 ? (
            <p className="zs-stats-empty">{copy.events.emptyFiltered}</p>
          ) : (
            <Rows>
              {filteredEvents.map((ev, idx) => {
                const { category, statusLabel } = classifyGatewayEvent(ev);
                const displayHost = maskIpsInText(ev.host, hideIpMode);
                return (
                  <Row
                    key={`${ev.timestamp}-${ev.host}-${idx}`}
                    title={<Mono>{displayHost}</Mono>}
                    sub={formatClock(ev.timestamp)}
                    trail={
                      category === "direct" ? (
                        <Badge>{statusLabel}</Badge>
                      ) : category === "manualAllow" ? (
                        <Badge tone="warn" icon="alert">
                          {statusLabel}
                        </Badge>
                      ) : category === "protected" ? (
                        <Badge tone="ok" icon="check">
                          {statusLabel}
                        </Badge>
                      ) : (
                        <Badge tone="danger" icon="alert">
                          {statusLabel}
                        </Badge>
                      )
                    }
                  />
                );
              })}
            </Rows>
          )}
        </div>
      </Card>
    </div>
  );
}
