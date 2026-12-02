import { useState } from "react";
import { Badge, Button, ExpandRow, Row, Rows, Select, Switch } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { ClaudeBackup } from "../../shared/hooks";
import type { BunkerSettingsPatch, BunkerStatus } from "../../types";

export interface BunkerControlsProps {
  status: BunkerStatus;
  snapshotsCount: number;
  backup?: ClaudeBackup;
  backingUp: boolean;
  clearing: boolean;
  copiedPrompt: boolean;
  onUpdateSettings: (patch: BunkerSettingsPatch) => void;
  onClearSnapshots: () => void;
  onBackupNow: () => void;
  onOpenFolder: () => void;
  onCopyPrompt: () => void;
}

/** Управление расписанием, квотами, запуском бэкапа и индикатор поддерживаемых источников. */
export function BunkerControls({
  status,
  snapshotsCount,
  backup,
  backingUp,
  clearing,
  copiedPrompt,
  onUpdateSettings,
  onClearSnapshots,
  onBackupNow,
  onOpenFolder,
  onCopyPrompt,
}: BunkerControlsProps) {
  const [sourcesOpen, setSourcesOpen] = useState(false);

  const handleNumberChange = (key: keyof BunkerSettingsPatch, raw: string) => {
    const num = Number(raw);
    if (!Number.isFinite(num) || num <= 0) return;
    onUpdateSettings({ [key]: num });
  };

  return (
    <>
      <div className="zs-bunker__controls">
        <Switch
          checked={status.settings.auto_backup_enabled}
          onChange={(checked) => onUpdateSettings({ auto_backup_enabled: checked })}
        >
          <span>{copy.controls.autoBackup}</span>
        </Switch>

        <div className="zs-bunker__selects">
          <Select
            label={copy.controls.intervalLabel}
            value={String(status.settings.interval_hours)}
            options={[...copy.controls.intervalOptions]}
            onChange={(e) => handleNumberChange("interval_hours", e.target.value)}
          />
          <Select
            label={copy.controls.retentionLabel}
            value={String(status.settings.retention_count)}
            options={[...copy.controls.retentionOptions]}
            onChange={(e) => handleNumberChange("retention_count", e.target.value)}
          />
          <Select
            label={copy.controls.maxTotalMbLabel}
            value={String(status.settings.max_total_mb ?? 500)}
            options={[...copy.controls.maxTotalMbOptions]}
            onChange={(e) => handleNumberChange("max_total_mb", e.target.value)}
          />
          <Button
            variant="secondary"
            block
            disabled={clearing || snapshotsCount === 0}
            onClick={onClearSnapshots}
          >
            {clearing ? copy.actions.clearingOld : copy.actions.clearOld}
          </Button>
        </div>
      </div>

      <div className="zs-bunker__actions">
        <Button
          variant="primary"
          block
          icon="shield"
          disabled={backingUp}
          onClick={onBackupNow}
        >
          {backingUp ? copy.actions.backingUp : copy.actions.backupNow}
        </Button>
        <div className="zs-bunker__two-col">
          <Button size="sm" icon="folder" onClick={onOpenFolder}>
            {copy.actions.openFolder}
          </Button>
          {backup ? (
            <Button
              size="sm"
              icon="download"
              title={copy.actions.saveZipTitle}
              disabled={backup.claudeExporting}
              onClick={() => void backup.handleExportClaude()}
            >
              {backup.claudeExporting ? copy.actions.savingZip : copy.actions.saveZip}
            </Button>
          ) : (
            <Button
              size="sm"
              icon={copiedPrompt ? "check" : "copy"}
              onClick={onCopyPrompt}
            >
              {copiedPrompt ? copy.actions.copiedPromptBtn : copy.actions.copyPromptBtn}
            </Button>
          )}
        </div>
      </div>

      {status.sources.length > 0 && (
        <Rows className="zs-bunker__block">
          <ExpandRow
            icon="folder"
            title={copy.sourcesSummaryTitle(
              status.sources.filter((s) => s.available).length,
              status.sources.length,
            )}
            sub={copy.sourcesSummarySub}
            open={sourcesOpen}
            onToggle={() => setSourcesOpen((v) => !v)}
          >
            <Rows>
              {status.sources.map((src) => (
                <Row
                  key={src.kind}
                  icon={src.available ? "check" : "folder"}
                  title={src.label}
                  sub={src.path_hint ?? undefined}
                  trail={
                    <Badge tone={src.available ? "ok" : "neutral"}>
                      {src.available ? copy.sourceAvailable : copy.sourceMissing}
                    </Badge>
                  }
                />
              ))}
            </Rows>
          </ExpandRow>
        </Rows>
      )}
    </>
  );
}
