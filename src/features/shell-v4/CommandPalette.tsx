import { useMemo } from "react";
import { Palette } from "../../ui";
import type { IconName, PaletteItem } from "../../ui";
import { V4_PALETTE_COPY, V4_SECTION_TITLES, V4_NAV_TIPS } from "../../shared/copy/ru/v4ShellCopy";
import { resetAllTours } from "../tour/tourStorage";
import { requestConnectKeyFocus } from "../supporter/useV33DeepLinks";
import { INTENT_QUICK_ACTIONS, PALETTE_INTENT_META_MAP } from "./searchIntents";
import type { IntentActionTarget } from "./searchIntents";
import { ALL_12_SECTIONS } from "./sidebarModel";
import type { ShellV4QuickAction, ShellV4SectionId } from "./types";

const SECTION_ICON: Record<ShellV4SectionId, IconName> = {
  overview: "shield",
  apps: "globe",
  claude: "zap",
  antigravity: "globe",
  connect: "key",
  cleanroom: "lock",
  accounts: "shield",
  bunker: "folder",
  checks: "pulse",
  settings: "more",
  guides: "help",
  sos: "alert",
};

export interface BuildCommandPaletteItemsOptions {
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
}

function enrichPaletteItem(item: PaletteItem): PaletteItem {
  const meta = PALETTE_INTENT_META_MAP.get(item.id);
  if (!meta) return item;
  const mergedKeywords = [item.keywords, meta.keywords].filter(Boolean).join(" ");
  const mergedPhrases = item.phrases
    ? [...item.phrases, ...meta.phrases]
    : meta.phrases;
  return {
    ...item,
    keywords: mergedKeywords,
    phrases: mergedPhrases,
    matchHint: item.matchHint ?? meta.hint,
    intentBoost: item.intentBoost ?? meta.boost,
  };
}

function resolveIntentTargetAction(
  target: IntentActionTarget,
  opts: Pick<
    BuildCommandPaletteItemsOptions,
    "onNavigate" | "onOpenGuide" | "onOpenSos" | "onOpenCleanRoom" | "onFocusConnectKey"
  >,
): () => void {
  switch (target.kind) {
    case "section":
      return () => opts.onNavigate(target.section);
    case "connect-key":
      return () => {
        if (opts.onFocusConnectKey) opts.onFocusConnectKey();
        else opts.onNavigate("connect");
        setTimeout(() => requestConnectKeyFocus(), 40);
      };
    case "guide":
      return () => {
        if (opts.onOpenGuide) opts.onOpenGuide(target.guideId);
        else opts.onNavigate("guides");
      };
    case "sos":
      return () => {
        if (opts.onOpenSos) opts.onOpenSos(target.branch);
        else opts.onNavigate("sos");
      };
    case "cleanroom":
      return () => {
        if (opts.onOpenCleanRoom) {
          if (target.step !== undefined) opts.onOpenCleanRoom(target.tab, target.step);
          else opts.onOpenCleanRoom(target.tab);
        } else {
          opts.onNavigate("cleanroom");
        }
      };
  }
}

/** Собирает список команд палитры: все 12 разделов + быстрые действия + намерения. */
export function buildCommandPaletteItems({
  onNavigate,
  quickActions = [],
  onRecheck,
  onOpenBugReport,
  onOpenSupport,
  onCheckUpdates,
  onStartTour,
  onOpenGuide,
  onOpenSos,
  onOpenCleanRoom,
  onFocusConnectKey,
}: BuildCommandPaletteItemsOptions): PaletteItem[] {
  const sectionItems: PaletteItem[] = ALL_12_SECTIONS.map((id) =>
    enrichPaletteItem({
      id: `nav:${id}`,
      label: V4_SECTION_TITLES[id],
      where: "Раздел",
      keywords: V4_NAV_TIPS[id],
      icon: SECTION_ICON[id],
      onSelect: () => onNavigate(id),
    }),
  );

  const defaultQuickRaw: PaletteItem[] = [
    {
      id: "quick:recheck",
      label: V4_PALETTE_COPY.quickActions.recheck.title,
      where: V4_PALETTE_COPY.quickActions.recheck.where,
      icon: "pulse",
      onSelect: () => {
        onNavigate("checks");
        onRecheck?.();
      },
    },
    {
      id: "quick:add-site",
      label: V4_PALETTE_COPY.quickActions.addSite.title,
      where: V4_PALETTE_COPY.quickActions.addSite.where,
      icon: "globe",
      onSelect: () => onNavigate("apps"),
    },
    {
      id: "quick:claude-silence",
      label: V4_PALETTE_COPY.quickActions.claudeSilence.title,
      where: V4_PALETTE_COPY.quickActions.claudeSilence.where,
      icon: "zap",
      onSelect: () => onNavigate("claude"),
    },
    {
      id: "quick:proxy-tariffs",
      label: V4_PALETTE_COPY.quickActions.proxyTariffs.title,
      where: V4_PALETTE_COPY.quickActions.proxyTariffs.where,
      icon: "globe",
      onSelect: () => onNavigate("connect"),
    },
    {
      id: "quick:paste-key",
      label: V4_PALETTE_COPY.quickActions.pasteKey.title,
      where: V4_PALETTE_COPY.quickActions.pasteKey.where,
      icon: "key",
      onSelect: () => {
        if (onFocusConnectKey) onFocusConnectKey();
        else onNavigate("connect");
      },
    },
    {
      id: "quick:open-sandbox",
      label: V4_PALETTE_COPY.quickActions.openSandbox.title,
      where: V4_PALETTE_COPY.quickActions.openSandbox.where,
      icon: "lock",
      onSelect: () => {
        if (onOpenCleanRoom) onOpenCleanRoom("launchpad", 1);
        else onNavigate("cleanroom");
      },
    },
    {
      id: "quick:backup-chats",
      label: V4_PALETTE_COPY.quickActions.backupChats.title,
      where: V4_PALETTE_COPY.quickActions.backupChats.where,
      icon: "folder",
      onSelect: () => onNavigate("bunker"),
    },
    {
      id: "quick:sos-ban",
      label: V4_PALETTE_COPY.quickActions.sosBan.title,
      where: V4_PALETTE_COPY.quickActions.sosBan.where,
      icon: "alert",
      onSelect: () => {
        if (onOpenSos) onOpenSos("banned");
        else onNavigate("sos");
      },
    },
    {
      id: "quick:check-updates",
      label: V4_PALETTE_COPY.quickActions.checkUpdates.title,
      where: V4_PALETTE_COPY.quickActions.checkUpdates.where,
      keywords: "обновление обновления версия апдейт релиз update",
      icon: "download",
      onSelect: () => {
        if (onCheckUpdates) {
          onCheckUpdates();
        } else {
          onNavigate("settings");
        }
      },
    },
    {
      id: "quick:tour",
      label: V4_PALETTE_COPY.quickActions.tour.title,
      where: V4_PALETTE_COPY.quickActions.tour.where,
      keywords: "тур обучение знакомство подсказки интерфейс гид обзор как пользоваться помощь",
      icon: "help",
      onSelect: () => {
        if (onStartTour) {
          onStartTour();
        } else {
          onNavigate("overview");
          resetAllTours();
        }
      },
    },
    {
      id: "quick:bug-report",
      label: V4_PALETTE_COPY.quickActions.bugReport.title,
      where: V4_PALETTE_COPY.quickActions.bugReport.where,
      keywords: "баг ошибка проблема сломалось диагностика отчёт поддержка bug report",
      icon: "bug",
      onSelect: () => {
        onOpenBugReport?.();
      },
    },
    ...(onOpenSupport
      ? [
          {
            id: "quick:support",
            label: V4_PALETTE_COPY.quickActions.support.title,
            where: V4_PALETTE_COPY.quickActions.support.where,
            icon: "info" as IconName,
            onSelect: onOpenSupport,
          },
        ]
      : []),
  ];
  const defaultQuick: PaletteItem[] = defaultQuickRaw.map(enrichPaletteItem);

  const intentQuick: PaletteItem[] = INTENT_QUICK_ACTIONS.map((spec) => ({
    id: spec.id,
    label: spec.label,
    where: spec.where,
    icon: spec.icon,
    keywords: spec.keywords,
    phrases: spec.phrases,
    matchHint: spec.hint,
    intentBoost: spec.boost,
    onSelect: resolveIntentTargetAction(spec.target, {
      onNavigate,
      onOpenGuide,
      onOpenSos,
      onOpenCleanRoom,
      onFocusConnectKey,
    }),
  }));

  const customQuick: PaletteItem[] = quickActions.map((a) =>
    enrichPaletteItem({
      id: a.id,
      label: a.label,
      where: a.where,
      keywords: a.keywords,
      phrases: a.phrases,
      matchHint: a.matchHint,
      intentBoost: a.intentBoost,
      icon: "zap",
      onSelect: a.onSelect,
    }),
  );

  return [...defaultQuick, ...intentQuick, ...customQuick, ...sectionItems];
}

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
}

/** Обёртка над `Palette` из `src/ui/` с навигацией по всем 12 разделам и быстрыми действиями. */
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
}: CommandPaletteProps) {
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
    ],
  );

  return (
    <Palette
      open={open}
      onClose={onClose}
      onToggle={onToggle}
      items={items}
      placeholder={V4_PALETTE_COPY.placeholder}
      emptyText={V4_PALETTE_COPY.emptyText}
      aria-label={V4_PALETTE_COPY.ariaLabel}
    />
  );
}
