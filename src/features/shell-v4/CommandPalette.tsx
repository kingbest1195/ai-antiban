import { useEffect, useMemo, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Palette } from "../../ui";
import { V4_PALETTE_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { isTauri } from "../../utils/api/client";
import {
  CLIENT_SIGNALS_UPDATED_EVENT,
  getClientSignals,
} from "../../utils/api/clientSignals";
import {
  buildCommandPaletteItems,
  type BuildCommandPaletteItemsOptions,
} from "./commandPaletteItems";
import type { ShellV4QuickAction, ShellV4SectionId } from "./types";

export { buildCommandPaletteItems };
export type { BuildCommandPaletteItemsOptions };

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onToggle?: () => void;
  onNavigate: (section: ShellV4SectionId) => void;
  quickActions?: readonly ShellV4QuickAction[];
  onRecheck?: () => void;
  onOpenBugReport?: () => void;
  onOpenSupport?: () => void;
  onCheckUpdates?: () => void;
  onStartTour?: () => void;
  onOpenGuide?: (guideId?: string) => void;
  onOpenSos?: (branch?: "persona" | "sms" | "payment" | "banned") => void;
  onOpenCleanRoom?: (tab?: "launchpad" | "payment", step?: number) => void;
  onFocusConnectKey?: () => void;
  onOpenWeekInAi?: () => void;
}

/** Командная палитра DS v5.1 (`.za5-dlg`) с 12 разделами, Zero-Leak карточкой и условным iPhone. */
export function CommandPalette({
  open,
  onClose,
  onToggle,
  onNavigate,
  quickActions,
  onRecheck,
  onOpenBugReport,
  onOpenSupport,
  onCheckUpdates,
  onStartTour,
  onOpenGuide,
  onOpenSos,
  onOpenCleanRoom,
  onFocusConnectKey,
  onOpenWeekInAi,
}: CommandPaletteProps) {
  const [iosPairEnabled, setIosPairEnabled] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const loadSignals = () => {
      void getClientSignals()
        .then((res) => {
          if (!cancelled) setIosPairEnabled(Boolean(res?.signals?.ios_app?.enabled));
        })
        .catch(() => {
          if (!cancelled) setIosPairEnabled(false);
        });
    };
    loadSignals();
    if (!isTauri()) {
      return () => {
        cancelled = true;
      };
    }
    let unlisten: (() => void) | undefined;
    void listen(CLIENT_SIGNALS_UPDATED_EVENT, () => loadSignals())
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [open]);

  const items = useMemo(
    () =>
      buildCommandPaletteItems({
        onNavigate,
        quickActions,
        onRecheck,
        onOpenBugReport,
        onOpenSupport,
        onCheckUpdates,
        onStartTour,
        onOpenGuide,
        onOpenSos,
        onOpenCleanRoom,
        onFocusConnectKey,
        onOpenWeekInAi,
        iosPairEnabled,
      }),
    [
      onNavigate,
      quickActions,
      onRecheck,
      onOpenBugReport,
      onOpenSupport,
      onCheckUpdates,
      onStartTour,
      onOpenGuide,
      onOpenSos,
      onOpenCleanRoom,
      onFocusConnectKey,
      onOpenWeekInAi,
      iosPairEnabled,
    ],
  );

  return (
    <Palette
      open={open}
      onClose={onClose}
      onToggle={onToggle}
      items={items}
      className="za5-dlg"
      placeholder={V4_PALETTE_COPY.placeholder}
      emptyText={V4_PALETTE_COPY.emptyText}
      aria-label={V4_PALETTE_COPY.ariaLabel}
    />
  );
}
