import { useState } from "react";
import { Banner, Button, Card, ExpandRow, Rows, Section, Skeleton, Stat, Stats } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { ClaudeBackup, ShowToast } from "../../shared/hooks";
import { formatNumber } from "../../shared/lib/format";
import type { BunkerSnapshotMeta, BunkerStatus } from "../../types";
import { BunkerControls } from "./BunkerControls";
import { formatBytesCompact, formatSnapshotTime } from "./bunkerFormat";
import { BunkerHistory } from "./BunkerHistory";
import { BunkerRestoreModal } from "./BunkerRestoreModal";
import { BunkerTeleportBox } from "./BunkerTeleportBox";
import { useBunkerCardState } from "./useBunkerCardState";
import { WebExportHelper } from "./WebExportHelper";
import { WebExportNudgeBanner } from "./WebExportNudgeBanner";
import "./bunker.css";

export interface BunkerCardProps {
  backup?: ClaudeBackup;
  onToast?: ShowToast;
  /** Внешний триггер перезагрузки (например, после экстренного бэкапа из SOS). */
  refreshTrigger?: number;
  /** Начальное состояние (для SSR/тестов). */
  initialStatus?: BunkerStatus;
}

/** Локальный «Бункер данных»: расписание, ротация, 1-click копия, Safe Restore, телепорт и веб-экспорт. */
export function BunkerCard({ backup, onToast, refreshTrigger, initialStatus }: BunkerCardProps) {
  const [showWebHelper, setShowWebHelper] = useState(false);
  const [restoreSnapshot, setRestoreSnapshot] = useState<BunkerSnapshotMeta | null>(null);
  const state = useBunkerCardState(initialStatus, refreshTrigger, onToast);
  const { status, snapshots, loading, loadError } = state;
  const webExportSource = status?.sources.find((s) => s.kind === "web_export");

  return (
    <Section title={copy.section}>
      <Card
        title={copy.title}
        aside={
          <Button
            variant="quiet"
            size="sm"
            iconOnly
            icon="refresh"
            aria-label={copy.loading}
            disabled={loading}
            onClick={() => void state.loadAll()}
          />
        }
      >
        <p className="zs-t-body zs-bunker__subtitle">{copy.subtitle}</p>

        {loading && !status ? (
          <div role="status" aria-label={copy.loading}>
            <Skeleton variant="text" lines={2} />
            <Skeleton variant="block" height={72} className="zs-bunker__block" />
          </div>
        ) : loadError && !status ? (
          <Banner tone="danger" icon="alert" title={copy.loadError}>
            {loadError}
          </Banner>
        ) : status ? (
          <>
            <Stats className="zs-bunker__stats">
              <Stat value={formatNumber(status.snapshots_count)} label={copy.status.snapshots} />
              <Stat
                value={formatBytesCompact(status.total_snapshots_bytes)}
                label={copy.status.totalSizeQuota(status.settings.max_total_mb ?? 500)}
              />
              <Stat
                value={
                  status.settings.last_backup_at
                    ? formatSnapshotTime(status.settings.last_backup_at)
                    : copy.status.neverShort
                }
                label={copy.status.lastBackup}
              />
            </Stats>

            <WebExportNudgeBanner
              nudge={state.nudge}
              detectedExports={state.detectedExports}
              teleportTarget={state.teleportTarget}
              onImported={() => void state.loadAll()}
              onToast={onToast}
            />

            <BunkerControls
              status={status}
              snapshotsCount={snapshots.length}
              backup={backup}
              backingUp={state.backingUp}
              clearing={state.clearing}
              copiedPrompt={state.copiedPrompt}
              onUpdateSettings={(patch) => void state.handleUpdateSettings(patch)}
              onClearSnapshots={() => void state.handleClearSnapshots()}
              onBackupNow={() => void state.handleBackupNow()}
              onOpenFolder={() => void state.handleOpenFolder()}
              onCopyPrompt={() => void state.handleCopyPrompt()}
            />

            <BunkerTeleportBox
              target={state.teleportTarget}
              teleporting={state.teleporting}
              copiedPrompt={state.copiedPrompt}
              onChangeTarget={(t) => {
                state.setTeleportTarget(t);
                state.setCopiedPrompt(false);
              }}
              onTeleport={() => void state.handleTeleport()}
            />

            {status.has_any_local_data && (
              <Rows className="zs-bunker__block">
                <ExpandRow
                  icon="globe"
                  title={copy.actions.toggleWebHelperShow}
                  sub={copy.actions.webExportSub}
                  open={showWebHelper}
                  onToggle={() => setShowWebHelper((v) => !v)}
                >
                  <WebExportHelper ctaVariant="secondary" onConverted={() => void state.loadAll()} onToast={onToast} />
                </ExpandRow>
              </Rows>
            )}

            <BunkerHistory
              snapshots={snapshots}
              webExportSource={webExportSource}
              onRestoreSnapshot={(snap) => setRestoreSnapshot(snap)}
            />

            {!status.has_any_local_data && (
              <div className="zs-bunker__block">
                <WebExportHelper ctaVariant="secondary" onConverted={() => void state.loadAll()} onToast={onToast} />
              </div>
            )}
          </>
        ) : null}

        <BunkerRestoreModal
          open={restoreSnapshot !== null}
          snapshot={restoreSnapshot}
          onClose={() => setRestoreSnapshot(null)}
          onRestored={() => void state.loadAll()}
          onToast={onToast}
        />
      </Card>
    </Section>
  );
}
