import { useEffect, useState } from "react";
import { humanizeErrorText } from "../../shared/errors";
import {
  Badge,
  Banner,
  Button,
  Card,
  ExpandRow,
  Progress,
  Row,
  Rows,
  Skeleton,
  Stat,
  Stats,
} from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ClaudeBackup, ShowToast } from "../../shared/hooks";
import { formatNumber } from "../../shared/lib/format";
import type { BunkerSnapshotMeta, BunkerStatus } from "../../types";
import { exportBunkerZip } from "../../utils/api/bunker";
import { getV4Settings, setV4Settings } from "../../utils/api/trayPopover";
import { CacheSection } from "../backup/CacheSection";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Explain } from "../shell-v4";
import { formatBytesCompact, formatSnapshotTime } from "./bunkerFormat";
import { BunkerRestoreModal } from "./BunkerRestoreModal";
import { BunkerV4SettingsGrid } from "./BunkerV4SettingsGrid";
import { useBunkerCardState } from "./useBunkerCardState";
import { WebExportHelper } from "./WebExportHelper";
import { WebExportNudgeBanner } from "./WebExportNudgeBanner";
import "../../styles/za-v51-sections.css";
import "./bunker.css";

export interface BunkerV4ScreenProps {
  backup?: ClaudeBackup;
  onToast?: ShowToast;
  refreshTrigger?: number;
  initialStatus?: BunkerStatus;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

const VALID_LIMITS = [250, 500, 1024, 2048] as const;
const STACK_CARDS = [0, 1, 2, 3, 4] as const;

function normalizeDiskLimit(mb: number | null | undefined): number {
  if (!mb) return 500;
  return VALID_LIMITS.find((v) => v === mb) ?? 500;
}

function pluralCopies(n: number): string {
  const abs = Math.abs(n) % 100;
  const last = abs % 10;
  if (abs >= 11 && abs <= 19) return "копий";
  if (last === 1) return "копия";
  if (last >= 2 && last <= 4) return "копии";
  return "копий";
}

/** Экран «Бункер» DS v5.1: тёмный верх со стопкой копий + лист с автокопией, историей, Safe Restore и экспортом ZIP. */
export function BunkerV4Screen({
  backup,
  onToast,
  refreshTrigger,
  initialStatus,
  getExplainProps,
}: BunkerV4ScreenProps) {
  const state = useBunkerCardState(initialStatus, refreshTrigger, onToast);
  const { status, snapshots, loading, loadError } = state;
  const [diskLimitMb, setDiskLimitMb] = useState<number>(() =>
    normalizeDiskLimit(initialStatus?.settings.max_total_mb),
  );
  const [zipping, setZipping] = useState(false);
  const [showWebHelper, setShowWebHelper] = useState(false);
  const [restoreSnapshot, setRestoreSnapshot] = useState<BunkerSnapshotMeta | null>(null);

  useEffect(() => {
    let active = true;
    getV4Settings()
      .then((v4) => {
        if (active && v4.bunker_disk_limit_mb) {
          setDiskLimitMb(normalizeDiskLimit(v4.bunker_disk_limit_mb));
        }
      })
      .catch(() => {});
    return () => { active = false; };
  }, []);

  const handleDiskLimitChange = async (limitMb: number) => {
    setDiskLimitMb(limitMb);
    await Promise.allSettled([
      setV4Settings({ bunker_disk_limit_mb: limitMb }),
      state.handleUpdateSettings({ max_total_mb: limitMb }),
    ]);
  };

  const handleExportZip = async () => {
    if (zipping) return;
    setZipping(true);
    try {
      const res = await exportBunkerZip(snapshots[0]?.id);
      onToast?.("Архив Бункера сохранён", `${res.zipPath} (${res.filesCount} ф.)`, "success");
    } catch (err) {
      onToast?.("Не удалось сохранить ZIP", humanizeErrorText(err), "error");
    } finally {
      setZipping(false);
    }
  };

  const shellExplain = useShellV4Explain();
  const resolvedExplainProps = getExplainProps ?? shellExplain?.getExplainProps;
  const restoreExplain = resolvedExplainProps ? resolvedExplainProps("restore") : { "data-explain": "restore" as const };
  const cleanExplain = resolvedExplainProps ? resolvedExplainProps("clean") : { "data-explain": "clean" as const };
  const webExportSource = status?.sources.find((s) => s.kind === "web_export");
  const diskLimitLabel = diskLimitMb >= 1024 ? `${diskLimitMb / 1024} ГБ` : `${diskLimitMb} МБ`;
  const diskLimitBytes = diskLimitMb * 1024 * 1024;
  const diskUsagePercent =
    status && diskLimitBytes > 0
      ? Math.min(100, Math.round((status.total_snapshots_bytes / diskLimitBytes) * 100))
      : 0;
  const count = status?.snapshots_count ?? 0;
  const heroTitle = status ? `${formatNumber(count)} ${pluralCopies(count)}\nна вашем диске` : "Копии чатов\nна вашем диске";

  return (
    <div className="za5-scr" data-testid="bunker-v4-screen">
      <section className="za5-hero za5-ton is-nite za5-bunker-hero" aria-label="Бункер">
        <div className="za5-stk" aria-hidden="true">
          {STACK_CARDS.map((idx) => (
            <i key={idx} className={`za5-stk__c za5-stk__c--${idx}`} />
          ))}
        </div>
        <div className="za5-hero-in">
          <h1 className="za5-d2">{heroTitle}</h1>
          <p className="za5-sub za5-bunker-hero__sub">
            Чаты и правила останутся у вас, даже если аккаунт закроют
          </p>
        </div>
        <div className="za5-acts">
          <button
            type="button"
            className="za5-b is-p"
            disabled={!status || state.backingUp}
            onClick={() => void state.handleBackupNow()}
          >
            {state.backingUp ? copy.actions.backingUp : copy.actions.backupNow}
          </button>
          <button type="button" className="za5-b" onClick={() => void state.handleOpenFolder()}>
            {copy.actions.openFolder}
          </button>
          <button
            type="button"
            className="za5-b"
            disabled={!status || zipping}
            onClick={() => void handleExportZip()}
          >
            {zipping ? copy.actions.savingZip : copy.actions.saveZip}
          </button>
        </div>
      </section>

      <div className="za5-sheet za-page za5-bunker-sheet">
        {state.backingUp && (
          <Progress value={diskUsagePercent} label={copy.actions.backingUp} />
        )}

        <Card
          data-tour="bunker-summary"
          title="Копии ваших чатов и правил"
          aside={
            <div className="zs-bunker__hero-aside">
              <Badge tone="ok">Бесплатно, локально</Badge>
              <Button
                variant="quiet"
                size="sm"
                iconOnly
                icon="refresh"
                aria-label={copy.loading}
                disabled={loading}
                onClick={() => void state.loadAll()}
              />
            </div>
          }
        >
          <p className="za-lead">
            Claude Code, Codex, Antigravity, Cursor и VS Code — автоматически. При бане экспорт станет недоступен, а копия останется у вас.
          </p>
          {loading && !status ? (
            <div role="status" aria-label={copy.loading} className="zs-bunker__block">
              <Skeleton variant="text" lines={2} />
              <Skeleton variant="block" height={72} className="zs-bunker__block" />
            </div>
          ) : loadError && !status ? (
            <Banner tone="danger" icon="alert" title={copy.loadError} className="zs-bunker__block">
              {loadError}
            </Banner>
          ) : status ? (
            <Stats className="zs-bunker__stats">
              <Stat value={formatNumber(status.snapshots_count)} label="копий" />
              <Stat
                value={formatBytesCompact(status.total_snapshots_bytes)}
                label={`на диске из ${diskLimitLabel}`}
              />
              <Stat
                value={
                  status.settings.last_backup_at
                    ? formatSnapshotTime(status.settings.last_backup_at)
                    : copy.status.neverShort
                }
                label="последняя копия"
              />
            </Stats>
          ) : null}
        </Card>

        {status && (
          <>
            <WebExportNudgeBanner
              nudge={state.nudge}
              detectedExports={state.detectedExports}
              teleportTarget={state.teleportTarget}
              onImported={() => void state.loadAll()}
              onToast={onToast}
            />

            <BunkerV4SettingsGrid
              status={status}
              snapshotsCount={snapshots.length}
              diskLimitMb={diskLimitMb}
              clearing={state.clearing}
              teleportTarget={state.teleportTarget}
              teleporting={state.teleporting}
              copiedPrompt={state.copiedPrompt}
              onUpdateSettings={(patch) => void state.handleUpdateSettings(patch)}
              onDiskLimitChange={(mb) => void handleDiskLimitChange(mb)}
              onClearSnapshots={() => void state.handleClearSnapshots()}
              onChangeTeleportTarget={(t) => {
                state.setTeleportTarget(t);
                state.setCopiedPrompt(false);
              }}
              onTeleport={() => void state.handleTeleport()}
              onCopyPrompt={() => void state.handleCopyPrompt()}
              getExplainProps={resolvedExplainProps}
            />

            <Card
              data-tour="bunker-history"
              title={copy.historyTitle}
              aside={<span className="zs-card__aside">Восстановление вернёт файлы правил и истории на место</span>}
            >
              {snapshots.length === 0 ? (
                <p className="zs-t-caption zs-bunker__subtitle zs-bunker__block">{copy.historyEmpty}</p>
              ) : (
                <Rows className="zs-bunker__block">
                  {snapshots.slice(0, 8).map((snap) => (
                    <Row
                      key={snap.id}
                      icon="lock"
                      title={formatSnapshotTime(snap.created_at)}
                      sub={`${snap.files_count} ф. · ${formatBytesCompact(snap.total_bytes)}`}
                      trail={
                        <div className="zs-bunker__history-trail">
                          <Badge tone="neutral">{copy.triggerLabels[snap.trigger] ?? snap.trigger}</Badge>
                          <Button size="sm" onClick={() => setRestoreSnapshot(snap)} {...restoreExplain}>
                            Восстановить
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

              <Rows className="zs-bunker__web-export-sep">
                <ExpandRow
                  icon="globe"
                  title={copy.actions.toggleWebHelperShow}
                  sub={copy.actions.webExportSub}
                  open={showWebHelper}
                  onToggle={() => setShowWebHelper((v) => !v)}
                >
                  <WebExportHelper
                    ctaVariant="secondary"
                    onConverted={() => void state.loadAll()}
                    onToast={onToast}
                  />
                </ExpandRow>
              </Rows>
            </Card>

            {backup && (
              <div {...cleanExplain}>
                <CacheSection backup={backup} />
              </div>
            )}

            <BunkerRestoreModal
              open={restoreSnapshot !== null}
              snapshot={restoreSnapshot}
              onClose={() => setRestoreSnapshot(null)}
              onRestored={() => void state.loadAll()}
              onToast={onToast}
            />
          </>
        )}
      </div>
    </div>
  );
}
