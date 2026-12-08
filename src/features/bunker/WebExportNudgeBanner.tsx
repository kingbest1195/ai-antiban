import { useEffect, useState } from "react";
import { Badge, Banner, Button, Row, Rows } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import { humanizeErrorText } from "../../shared/errors";
import type { ShowToast } from "../../shared/hooks";
import { writeClipboard } from "../../shared/lib/clipboard";
import { importDetectedWebExport } from "../../utils/api/bunker";
import { fetchAppState } from "../../utils/api/gateway";
import { dismissHint } from "../../utils/api/state";
import { openExternal } from "../../utils/opener";
import type { DetectedWebExport, TeleportTarget, WebExportNudge } from "../../types";
import { formatBytesCompact } from "./bunkerFormat";

export interface WebExportNudgeBannerProps {
  nudge: WebExportNudge | null;
  detectedExports: DetectedWebExport[];
  teleportTarget: TeleportTarget;
  onImported: () => void;
  onToast?: ShowToast;
}

const DEFAULT_CLAUDE_EXPORT_URL = "https://claude.ai/settings/data-privacy-controls";
export const WEB_EXPORT_NUDGE_HINT_ID = "bunker_web_export_nudge";

/** Проактивное напоминание о веб-экспорте и 1-клик импорт свежих архивов из «Загрузок». */
export function WebExportNudgeBanner({
  nudge,
  detectedExports,
  teleportTarget,
  onImported,
  onToast,
}: WebExportNudgeBannerProps) {
  const [dismissed, setDismissed] = useState(false);
  const [importingPath, setImportingPath] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    if (typeof fetchAppState !== "function") return;
    Promise.resolve(fetchAppState())
      .then((st) => {
        if (!cancelled && st?.dismissed_hints?.includes(WEB_EXPORT_NUDGE_HINT_ID)) {
          setDismissed(true);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const handleDismiss = () => {
    setDismissed(true);
    if (typeof dismissHint === "function") {
      Promise.resolve(dismissHint(WEB_EXPORT_NUDGE_HINT_ID)).catch(() => {});
    }
  };

  const handleOpenExportUrl = () => {
    const targetUrl = nudge?.recommended_url || DEFAULT_CLAUDE_EXPORT_URL;
    void openExternal(targetUrl);
  };

  const handleImport = async (item: DetectedWebExport) => {
    if (importingPath) return;
    setImportingPath(item.path);
    try {
      const res = await importDetectedWebExport(item.path, teleportTarget);
      if (res.teleport.primaryPasteText) {
        await writeClipboard(res.teleport.primaryPasteText);
      }
      onToast?.(
        copy.downloadsDetect.importOkTitle,
        copy.downloadsDetect.importOkText(
          res.convert.conversations_count,
          res.teleport.filesWritten.length,
        ),
        "success",
      );
      onImported();
    } catch (err) {
      const msg = humanizeErrorText(err);
      onToast?.(copy.downloadsDetect.importErrTitle, msg, "error");
    } finally {
      setImportingPath(null);
    }
  };

  const showNudge = Boolean(nudge?.should_nudge && !dismissed);
  if (!showNudge && detectedExports.length === 0) return null;

  const openBtnLabel =
    nudge?.recommended_provider === "chatgpt"
      ? copy.webNudge.openChatgptBtn
      : copy.webNudge.openClaudeBtn;

  return (
    <div className="zs-bunker__block zs-bunker__nudge-stack">
      {showNudge && nudge && (
        <Banner
          tone="warn"
          icon="alert"
          title={copy.webNudge.title}
          action={
            <div className="zs-bunker__row-actions">
              <Button size="sm" variant="secondary" icon="globe" onClick={handleOpenExportUrl}>
                {openBtnLabel}
              </Button>
              <Button
                size="sm"
                variant="quiet"
                icon="x"
                aria-label={copy.webNudge.dismissLabel}
                onClick={handleDismiss}
              >
                {copy.webNudge.dismissLabel}
              </Button>
            </div>
          }
        >
          {copy.webNudge.body(nudge.days_since_export)}
        </Banner>
      )}

      {detectedExports.length > 0 && (
        <div className="zs-bunker__detect-box">
          <p className="zs-bunker__prompt-title">
            {copy.downloadsDetect.title(detectedExports.length)}
          </p>
          <p className="zs-bunker__prompt-sub">{copy.downloadsDetect.subtitle}</p>
          <Rows>
            {detectedExports.map((item) => {
              const busy = importingPath === item.path;
              return (
                <Row
                  key={item.path}
                  icon="download"
                  title={item.file_name}
                  sub={`${formatBytesCompact(item.size_bytes)} · ${copy.downloadsDetect.ageLabel(item.age_hours)}`}
                  trail={
                    <div className="zs-bunker__history-trail">
                      <Badge tone="info">{item.kind.toUpperCase()}</Badge>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={importingPath !== null}
                        onClick={() => void handleImport(item)}
                      >
                        {busy ? copy.downloadsDetect.importingBtn : copy.downloadsDetect.importBtn}
                      </Button>
                    </div>
                  }
                />
              );
            })}
          </Rows>
        </div>
      )}
    </div>
  );
}
