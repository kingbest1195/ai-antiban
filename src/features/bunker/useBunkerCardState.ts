import { useCallback, useEffect, useState } from "react";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { ShowToast } from "../../shared/hooks";
import { writeClipboard } from "../../shared/lib/clipboard";
import {
  checkWebExportNudge,
  clearBunkerSnapshots,
  detectDownloadsWebExports,
  generateBunkerRestorePrompt,
  getBunkerStatus,
  listBunkerSnapshots,
  openBunkerFolder,
  runBunkerBackupNow,
  runContextTeleport,
  updateBunkerSettings,
} from "../../utils/api/bunker";
import type {
  BunkerSettingsPatch,
  BunkerSnapshotMeta,
  BunkerStatus,
  DetectedWebExport,
  TeleportTarget,
  WebExportNudge,
} from "../../types";

export function useBunkerCardState(
  initialStatus: BunkerStatus | undefined,
  refreshTrigger: number | undefined,
  onToast: ShowToast | undefined,
) {
  const [status, setStatus] = useState<BunkerStatus | null>(initialStatus ?? null);
  const [snapshots, setSnapshots] = useState<BunkerSnapshotMeta[]>([]);
  const [nudge, setNudge] = useState<WebExportNudge | null>(null);
  const [detectedExports, setDetectedExports] = useState<DetectedWebExport[]>([]);
  const [loading, setLoading] = useState(!initialStatus);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [backingUp, setBackingUp] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [copiedPrompt, setCopiedPrompt] = useState(false);
  const [teleportTarget, setTeleportTarget] = useState<TeleportTarget>("universal");
  const [teleporting, setTeleporting] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [nextStatus, nextSnapshots, nextNudge, nextDetected] = await Promise.all([
        getBunkerStatus(),
        listBunkerSnapshots(),
        checkWebExportNudge().catch(() => null),
        detectDownloadsWebExports().catch(() => []),
      ]);
      setStatus(nextStatus);
      setSnapshots(nextSnapshots);
      setNudge(nextNudge);
      setDetectedExports(nextDetected);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshTrigger]);

  const handleUpdateSettings = async (patch: BunkerSettingsPatch) => {
    try {
      const updated = await updateBunkerSettings(patch);
      setStatus((prev) => (prev ? { ...prev, settings: updated } : prev));
    } catch (err) {
      onToast?.(copy.toasts.settingsErrTitle, err instanceof Error ? err.message : String(err), "error");
    }
  };

  const handleClearSnapshots = async () => {
    if (clearing) return;
    setClearing(true);
    try {
      const nextStatus = await clearBunkerSnapshots();
      setStatus(nextStatus);
      setSnapshots(await listBunkerSnapshots());
      onToast?.(copy.toasts.clearedTitle, copy.toasts.clearedText, "success");
    } catch (err) {
      onToast?.(copy.toasts.clearErrTitle, err instanceof Error ? err.message : String(err), "error");
    } finally {
      setClearing(false);
    }
  };

  const handleBackupNow = async () => {
    if (backingUp) return;
    setBackingUp(true);
    try {
      const res = await runBunkerBackupNow();
      onToast?.(copy.toasts.backupOkTitle, copy.toasts.backupOkText(res.snapshot.files_count), "success");
      await loadAll();
    } catch (err) {
      onToast?.(copy.toasts.backupErrTitle, err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBackingUp(false);
    }
  };

  const handleOpenFolder = async () => {
    try {
      await openBunkerFolder();
    } catch (err) {
      onToast?.(copy.toasts.folderErrTitle, err instanceof Error ? err.message : String(err), "error");
    }
  };

  const handleCopyPrompt = async () => {
    try {
      const ok = await writeClipboard(await generateBunkerRestorePrompt());
      if (ok) {
        setCopiedPrompt(true);
        onToast?.(copy.toasts.promptCopiedTitle, copy.toasts.promptCopiedText, "success");
      }
    } catch (err) {
      onToast?.(copy.toasts.promptErrTitle, err instanceof Error ? err.message : String(err), "error");
    }
  };

  const handleTeleport = async () => {
    if (teleporting) return;
    setTeleporting(true);
    try {
      const res = await runContextTeleport(teleportTarget);
      await writeClipboard(res.primaryPasteText);
      setCopiedPrompt(true);
      onToast?.(
        copy.actions.teleport.toastTitle,
        copy.actions.teleport.toastText(res.filesWritten.length, res.secretsRedactedCount),
        "success",
      );
    } catch (err) {
      onToast?.(copy.actions.teleport.errTitle, err instanceof Error ? err.message : String(err), "error");
    } finally {
      setTeleporting(false);
    }
  };

  return {
    status,
    snapshots,
    nudge,
    detectedExports,
    loading,
    loadError,
    backingUp,
    clearing,
    copiedPrompt,
    teleportTarget,
    teleporting,
    setTeleportTarget,
    setCopiedPrompt,
    loadAll,
    handleUpdateSettings,
    handleClearSnapshots,
    handleBackupNow,
    handleOpenFolder,
    handleCopyPrompt,
    handleTeleport,
  };
}
