import type { GatewayStatsSnapshot } from "../types";
import { Badge, Button, Modal, Mono, Row, Rows } from "../ui";
import { overview as copy } from "../shared/copy/ru";
import { formatClock } from "../shared/lib/format";
import { classifyGatewayEvent, visibleGatewayEvents } from "../shared/lib/gatewayEvents";

interface EventsModalProps {
  open: boolean;
  onClose: () => void;
  stats: GatewayStatsSnapshot | null;
}

/** Лента событий шлюза: хосты, время и что с ними сделала Застава. */
export function EventsModal({ open, onClose, stats }: EventsModalProps) {
  const events = visibleGatewayEvents(stats?.recent_events);
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={copy.events.title}
      footer={<Button onClick={onClose}>{copy.events.close}</Button>}
    >
      <p className="zs-modal-text">
        {copy.events.tunnels(stats?.active_ai_tunnels ?? 0)}
        {stats?.last_protected_host && (
          <>
            {" · "}
            {copy.events.last}: <Mono>{stats.last_protected_host}</Mono>
          </>
        )}
      </p>
      {events.length === 0 ? (
        <p className="zs-modal-text">{copy.events.waiting}</p>
      ) : (
        <Rows>
          {events.map((ev, idx) => {
            const { category, statusLabel } = classifyGatewayEvent(ev);
            return (
              <Row
                key={`${ev.timestamp}-${ev.host}-${idx}`}
                title={<Mono>{ev.host}</Mono>}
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
    </Modal>
  );
}
