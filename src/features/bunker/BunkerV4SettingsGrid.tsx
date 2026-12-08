import { useState } from "react";
import {
  Badge,
  Button,
  Card,
  ExpandRow,
  Row,
  Rows,
  Segmented,
  Switch,
} from "../../ui";
import type { SegmentedOption } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { BunkerSettingsPatch, BunkerStatus, TeleportTarget } from "../../types";
import type { ExplainTargetProps } from "../mascot";

const INTERVAL_OPTIONS: SegmentedOption<string>[] = [
  { value: "6", label: "6 ч" },
  { value: "12", label: "12 ч" },
  { value: "24", label: "24 ч" },
  { value: "72", label: "3 дня" },
];

const RETENTION_OPTIONS: SegmentedOption<string>[] = [
  { value: "3", label: "3" },
  { value: "5", label: "5" },
  { value: "7", label: "7" },
  { value: "14", label: "14" },
];

const DISK_LIMIT_OPTIONS: SegmentedOption<string>[] = [
  { value: "250", label: "250 МБ" },
  { value: "500", label: "500 МБ" },
  { value: "1024", label: "1 ГБ" },
  { value: "2048", label: "2 ГБ" },
];

const TELEPORT_OPTIONS: SegmentedOption<TeleportTarget>[] = [
  { value: "universal", label: "Любой" },
  { value: "gemini_antigravity", label: "Gemini" },
  { value: "cursor", label: "Cursor" },
  { value: "chatgpt", label: "ChatGPT" },
];

export interface BunkerV4SettingsGridProps {
  status: BunkerStatus;
  snapshotsCount: number;
  diskLimitMb: number;
  clearing: boolean;
  teleportTarget: TeleportTarget;
  teleporting: boolean;
  copiedPrompt: boolean;
  onUpdateSettings: (patch: BunkerSettingsPatch) => void;
  onDiskLimitChange: (limitMb: number) => void;
  onClearSnapshots: () => void;
  onChangeTeleportTarget: (target: TeleportTarget) => void;
  onTeleport: () => void;
  onCopyPrompt: () => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

/** Сетка v4 «Автокопия + Переезд в другой ИИ» с полным Zero-Regression §11.5 #22. */
export function BunkerV4SettingsGrid({
  status,
  snapshotsCount,
  diskLimitMb,
  clearing,
  teleportTarget,
  teleporting,
  copiedPrompt,
  onUpdateSettings,
  onDiskLimitChange,
  onClearSnapshots,
  onChangeTeleportTarget,
  onTeleport,
  onCopyPrompt,
  getExplainProps,
}: BunkerV4SettingsGridProps) {
  const [sourcesOpen, setSourcesOpen] = useState(false);
  const availCount = status.sources.filter((s) => s.available).length;
  const cleanExplain = getExplainProps ? getExplainProps("clean") : { "data-explain": "clean" as const };

  return (
    <div className="za-grid2">
      <Card
        title="Автокопия"
        aside={<span className="zs-card__aside">{`Источники: ${availCount} из ${status.sources.length}`}</span>}
      >
        <div className="zs-bunker__controls">
          <Switch
            checked={status.settings.auto_backup_enabled}
            onChange={(checked) => onUpdateSettings({ auto_backup_enabled: checked })}
          >
            <span>{copy.controls.autoBackup}</span>
          </Switch>

          <div>
            <p className="zs-row__sub" style={{ marginBottom: 6 }}>Как часто</p>
            <Segmented
              aria-label={copy.controls.intervalLabel}
              options={INTERVAL_OPTIONS}
              value={String(status.settings.interval_hours)}
              onChange={(val) => onUpdateSettings({ interval_hours: Number(val) })}
            />
          </div>

          <div>
            <p className="zs-row__sub" style={{ marginBottom: 6 }}>Сколько хранить и сколько места</p>
            <Segmented
              aria-label={copy.controls.retentionLabel}
              options={RETENTION_OPTIONS}
              value={String(status.settings.retention_count)}
              onChange={(val) => onUpdateSettings({ retention_count: Number(val) })}
            />
            <div style={{ marginTop: 6 }}>
              <Segmented
                aria-label={copy.controls.maxTotalMbLabel}
                options={DISK_LIMIT_OPTIONS}
                value={String(diskLimitMb)}
                onChange={(val) => onDiskLimitChange(Number(val))}
              />
            </div>
          </div>

          <Button
            variant="secondary"
            block
            disabled={clearing || snapshotsCount === 0}
            onClick={onClearSnapshots}
            {...cleanExplain}
          >
            {clearing ? copy.actions.clearingOld : copy.actions.clearOld}
          </Button>
        </div>

        {status.sources.length > 0 && (
          <Rows className="zs-bunker__block">
            <ExpandRow
              className="zs-bunker__sources-row"
              icon="folder"
              title={copy.sourcesSummaryTitle(availCount, status.sources.length)}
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
      </Card>

      <Card title="Переезд в другой ИИ">
        <p className="za-lead">Готовый текст с проектами и правилами — вставьте в новый чат.</p>
        <div style={{ marginTop: 10 }}>
          <Segmented
            className="zs-bunker__teleport-seg"
            aria-label={copy.actions.teleport.formatLabel}
            options={TELEPORT_OPTIONS}
            value={teleportTarget}
            onChange={onChangeTeleportTarget}
          />
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 10 }}>
          <Button
            block
            icon={copiedPrompt ? "check" : "copy"}
            disabled={teleporting}
            onClick={onTeleport}
          >
            {teleporting
              ? copy.actions.teleport.exportingBtn
              : copiedPrompt
                ? copy.actions.teleport.doneBtn
                : copy.actions.teleport.exportBtn}
          </Button>
          <Button
            variant="quiet"
            size="sm"
            block
            icon="copy"
            onClick={onCopyPrompt}
          >
            {copy.actions.copyPrompt}
          </Button>
        </div>
      </Card>
    </div>
  );
}
