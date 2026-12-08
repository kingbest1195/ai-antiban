import { useEffect, useState } from "react";
import { Badge, Banner, Button, Modal, Mono, Skeleton } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import { humanizeErrorText } from "../../shared/errors";
import type { ShowToast } from "../../shared/hooks";
import { executeBunkerRestore, previewBunkerRestore } from "../../utils/api/bunker";
import type {
  BunkerRestoreCategory,
  BunkerRestorePreview,
  BunkerRestoreResult,
  BunkerSnapshotMeta,
} from "../../types";
import { formatBytesCompact, formatSnapshotTime } from "./bunkerFormat";

export interface BunkerRestoreModalProps {
  open: boolean;
  snapshot: BunkerSnapshotMeta | null;
  onClose: () => void;
  onRestored: () => void;
  onToast?: ShowToast;
}

/** Модалка 1-Click Safe Restore с предпросмотром файлов, выбором категорий и обязательным pre-restore снапшотом. */
export function BunkerRestoreModal({
  open,
  snapshot,
  onClose,
  onRestored,
  onToast,
}: BunkerRestoreModalProps) {
  const t = copy.restore;
  const [loading, setLoading] = useState(false);
  const [preview, setPreview] = useState<BunkerRestorePreview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<BunkerRestoreCategory[]>([]);
  const [applying, setApplying] = useState(false);
  const [result, setResult] = useState<BunkerRestoreResult | null>(null);

  useEffect(() => {
    if (!open || !snapshot) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    setResult(null);
    setPreview(null);
    setSelected([]);

    void previewBunkerRestore(snapshot.id)
      .then((next) => {
        if (cancelled) return;
        setPreview(next);
        setSelected(next.categories.map((c) => c.category));
      })
      .catch((err) => {
        if (cancelled) return;
        setError(humanizeErrorText(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [open, snapshot?.id]);

  const toggleCategory = (cat: BunkerRestoreCategory) => {
    setSelected((prev) =>
      prev.includes(cat) ? prev.filter((item) => item !== cat) : [...prev, cat],
    );
  };

  const handleApply = async () => {
    if (!snapshot || applying) return;
    if (selected.length === 0) {
      setError(t.selectAtLeastOne);
      return;
    }
    setApplying(true);
    setError(null);
    try {
      const res = await executeBunkerRestore(snapshot.id, selected);
      setResult(res);
      onToast?.(
        t.resultTitle,
        t.resultSummary(res.restored_files, res.merged_json_files, res.skipped_files),
        "success",
      );
      onRestored();
    } catch (err) {
      const msg = humanizeErrorText(err);
      setError(msg);
      onToast?.(t.errTitle, msg, "error");
    } finally {
      setApplying(false);
    }
  };

  const footer = result ? (
    <Button variant="primary" onClick={onClose}>
      {t.closeBtn}
    </Button>
  ) : (
    <>
      <Button variant="secondary" onClick={onClose} disabled={applying}>
        {t.cancelBtn}
      </Button>
      <Button
        variant="primary"
        icon="shield"
        disabled={loading || applying || !preview || selected.length === 0}
        onClick={() => void handleApply()}
      >
        {applying ? t.applyingBtn : t.applyBtn}
      </Button>
    </>
  );

  return (
    <Modal open={open} onClose={onClose} title={t.modalTitle} footer={footer}>
      {snapshot && (
        <p className="zs-t-caption zs-bunker__subtitle">
          {`${formatSnapshotTime(snapshot.created_at)} · ${snapshot.id}`}
        </p>
      )}

      <Banner tone="info" icon="lock" title={t.safetyTitle} className="zs-bunker__block">
        {t.safetyBody}
      </Banner>

      {loading && (
        <div role="status" aria-label={t.loading} className="zs-bunker__block">
          <Skeleton variant="text" lines={2} />
          <Skeleton variant="block" height={96} className="zs-bunker__block" />
        </div>
      )}

      {error && (
        <Banner tone="danger" icon="alert" title={t.loadErrTitle} className="zs-bunker__block">
          {error}
        </Banner>
      )}

      {result && (
        <Banner tone="ok" icon="check" title={t.resultTitle} className="zs-bunker__block">
          <p className="zs-t-body">
            {t.resultSummary(result.restored_files, result.merged_json_files, result.skipped_files)}
          </p>
          <p className="zs-t-caption zs-bunker__safety-id">
            {t.safetySnapshotLabel} <Mono>{result.safety_snapshot_id}</Mono>
          </p>
        </Banner>
      )}

      {preview && !result && (
        <div className="zs-bunker__block">
          {preview.skipped_protected_files > 0 && (
            <p className="zs-t-caption zs-bunker__subtitle">
              {t.skippedProtected(preview.skipped_protected_files)}
            </p>
          )}
          <p className="zs-t-caption zs-bunker__section-label">{t.categoriesTitle}</p>
          {preview.categories.length === 0 ? (
            <p className="zs-t-caption zs-bunker__subtitle">{t.emptyCategories}</p>
          ) : (
            <div className="zs-bunker__restore-cats">
              {preview.categories.map((cat) => {
                const checked = selected.includes(cat.category);
                return (
                  <div key={cat.category} className="zs-bunker__restore-cat">
                    <label className="zs-bunker__restore-check">
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={applying}
                        onChange={() => toggleCategory(cat.category)}
                      />
                      <span className="zs-bunker__restore-cat-head">
                        <span className="zs-bunker__prompt-title">{cat.label}</span>
                        <span className="zs-bunker__prompt-sub">
                          {t.categoryMeta(
                            cat.files_count,
                            cat.existing_count,
                            formatBytesCompact(cat.total_bytes),
                          )}
                        </span>
                      </span>
                    </label>
                    <ul className="zs-bunker__restore-files">
                      {cat.files.map((file) => (
                        <li key={file.snapshot_rel_path} className="zs-bunker__restore-file">
                          <div className="zs-bunker__restore-file-top">
                            <Mono className="zs-bunker__restore-path">
                              {file.snapshot_rel_path}
                            </Mono>
                            <div className="zs-bunker__restore-badges">
                              <Badge tone={file.exists_locally ? "warn" : "ok"}>
                                {file.exists_locally ? t.fileExistsBadge : t.fileNewBadge}
                              </Badge>
                              {file.merges_secrets && (
                                <Badge tone="info">{t.fileSecretsBadge}</Badge>
                              )}
                            </div>
                          </div>
                          <p className="zs-bunker__restore-diff">
                            {`${file.target_path} · ${file.diff_summary}`}
                          </p>
                        </li>
                      ))}
                    </ul>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}
