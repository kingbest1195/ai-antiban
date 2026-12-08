import { useEffect, useState } from "react";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import { getV4Settings, setV4Settings } from "../../utils/api/trayPopover";
import type { V4SettingsSnapshot } from "../../utils/api/trayPopover";

export type WindowCornerIndex = "0" | "1" | "2" | "3";

export const WINDOW_CORNER_POSITIONS = [
  "top_right",
  "top_left",
  "bottom_right",
  "bottom_left",
] as const;

export type V4PopupCornerPosition = (typeof WINDOW_CORNER_POSITIONS)[number];

export function popupPositionToCornerIndex(pos?: string | null): WindowCornerIndex {
  const idx = WINDOW_CORNER_POSITIONS.indexOf(pos as V4PopupCornerPosition);
  return (idx >= 0 ? String(idx) : "0") as WindowCornerIndex;
}

export function cornerIndexToPopupPosition(corner: WindowCornerIndex): V4PopupCornerPosition {
  return WINDOW_CORNER_POSITIONS[Number(corner)] ?? "top_right";
}

export interface UseSettingsV4StateParams {
  onToast?: ShowToast;
  onSyncKeepTz?: () => Promise<void> | void;
  onSyncSplitVpn?: () => Promise<void> | void;
}

/** Управляет полями настроек v4 (`windowCorner`, `keepTzOnExit`, `editorTz`, `splitVpn`) через `getV4Settings`/`setV4Settings`. */
export function useSettingsV4State({ onToast }: UseSettingsV4StateParams = {}) {
  const [v4, setV4] = useState<V4SettingsSnapshot>({
    home_tz: null,
    bunker_disk_limit_mb: 500,
    editor_tz: true,
    split_vpn: false,
    keep_system_tz_on_exit: false,
    popup_position: "top_right",
  });
  const [busyField, setBusyField] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    getV4Settings()
      .then((snap) => {
        if (active) setV4(snap);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const patchV4 = async (
    field: string,
    patch: Parameters<typeof setV4Settings>[0],
    toastTitle?: string,
  ) => {
    if (busyField) return;
    setBusyField(field);
    try {
      const updated = await setV4Settings(patch);
      setV4(updated);
      if (toastTitle) onToast?.(toastTitle, undefined, "info");
    } catch (err) {
      onToast?.("Не удалось сохранить настройку", humanizeErrorText(err), "warning");
    } finally {
      setBusyField(null);
    }
  };

  return {
    v4,
    busyField,
    windowCorner: popupPositionToCornerIndex(v4.popup_position),
    setWindowCorner: (corner: WindowCornerIndex) =>
      void patchV4("popup_position", { popup_position: cornerIndexToPopupPosition(corner) }),
    toggleKeepTzOnExit: () =>
      void patchV4("keep_system_tz_on_exit", {
        keep_system_tz_on_exit: !v4.keep_system_tz_on_exit,
      }),
    toggleEditorTz: () =>
      void patchV4("editor_tz", { editor_tz: !v4.editor_tz }),
    toggleSplitVpn: () =>
      void patchV4("split_vpn", { split_vpn: !v4.split_vpn }),
  };
}
