import { Badge, Button, Row, Rows } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { BunkerSnapshotMeta, BunkerSourceSummary } from "../../types";
import { formatBytesCompact, formatSnapshotTime } from "./bunkerFormat";

export interface BunkerHistoryProps {
  snapshots: BunkerSnapshotMeta[];
  webExportSource?: BunkerSourceSummary;
  onRestoreSnapshot: (snapshot: BunkerSnapshotMeta) => void;
}

/** История локальных снапшотов и веб-экспортов с кнопкой 1-Click Safe Restore. */
export function BunkerHistory({
  snapshots,
  webExportSource,
  onRestoreSnapshot,
}: BunkerHistoryProps) {
  return (
    <div className="zs-bunker__block">
      <p className="zs-t-caption zs-bunker__section-label">{copy.historyTitle}</p>
      {snapshots.length === 0 ? (
        <p className="zs-t-caption zs-bunker__subtitle">{copy.historyEmpty}</p>
      ) : (
        <Rows>
          {snapshots.slice(0, 5).map((snap) => (
            <Row
              key={snap.id}
              icon="lock"
              title={formatSnapshotTime(snap.created_at)}
              sub={`${snap.files_count} ф. · ${formatBytesCompact(snap.total_bytes)}`}
              trail={
                <div className="zs-bunker__history-trail">
                  <Badge tone="neutral">
                    {copy.triggerLabels[snap.trigger] ?? snap.trigger}
                  </Badge>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => onRestoreSnapshot(snap)}
                  >
                    {copy.restore.openBtn}
                  </Button>
                </div>
              }
            />
          ))}
        </Rows>
      )}
      {webExportSource?.available && (
        <Rows className="zs-bunker__block">
          <Row
            icon="globe"
            title={copy.webExportsHistoryLabel}
            sub={copy.webExportsHistorySub(
              webExportSource.items_count,
              formatBytesCompact(webExportSource.total_bytes),
            )}
            trail={<Badge tone="ok">{copy.sourceAvailable}</Badge>}
          />
        </Rows>
      )}
    </div>
  );
}
