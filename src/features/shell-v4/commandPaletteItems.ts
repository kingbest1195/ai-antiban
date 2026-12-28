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
  onOpenWeekInAi?: () => void;
  iosPairEnabled?: boolean;
}

function enrich(item: PaletteItem): PaletteItem {
  const meta = PALETTE_INTENT_META_MAP.get(item.id);
  if (!meta) return item;
  return {
    ...item,
    keywords: [item.keywords, meta.keywords].filter(Boolean).join(" "),
    phrases: item.phrases ? [...item.phrases, ...meta.phrases] : meta.phrases,
    matchHint: item.matchHint ?? meta.hint,
    intentBoost: item.intentBoost ?? meta.boost,
  };
}

function resolveIntentTarget(
  target: IntentActionTarget,
  opts: Pick<BuildCommandPaletteItemsOptions, "onNavigate" | "onOpenGuide" | "onOpenSos" | "onOpenCleanRoom" | "onFocusConnectKey">,
): () => void {
  switch (target.kind) {
    case "section": return () => opts.onNavigate(target.section);
    case "connect-key":
      return () => {
        if (opts.onFocusConnectKey) opts.onFocusConnectKey();
        else opts.onNavigate("connect");
        setTimeout(() => requestConnectKeyFocus(), 40);
      };
    case "guide": return () => (opts.onOpenGuide ? opts.onOpenGuide(target.guideId) : opts.onNavigate("guides"));
    case "sos": return () => (opts.onOpenSos ? opts.onOpenSos(target.branch) : opts.onNavigate("sos"));
    case "cleanroom":
      return () => {
        if (!opts.onOpenCleanRoom) return opts.onNavigate("cleanroom");
        if (target.step !== undefined) opts.onOpenCleanRoom(target.tab, target.step);
        else opts.onOpenCleanRoom(target.tab);
      };
  }
}

/** Собирает команды палитры: 12 разделов, быстрые действия, Zero-Leak карточка для Threads и iPhone (по сигналу). */
export function buildCommandPaletteItems(opts: BuildCommandPaletteItemsOptions): PaletteItem[] {
  const {
    onNavigate, quickActions = [], onRecheck, onOpenBugReport, onOpenSupport, onCheckUpdates,
    onStartTour, onOpenGuide, onOpenSos, onOpenCleanRoom, onFocusConnectKey, onOpenWeekInAi, iosPairEnabled = false,
  } = opts;
  const openWeek = onOpenWeekInAi ?? quickActions.find((a) => a.id === "quick:week-ai")?.onSelect;
  const qa = V4_PALETTE_COPY.quickActions;

  const sectionItems: PaletteItem[] = ALL_12_SECTIONS.map((id) =>
    enrich({ id: `nav:${id}`, label: V4_SECTION_TITLES[id], where: "Раздел", keywords: V4_NAV_TIPS[id], icon: SECTION_ICON[id], onSelect: () => onNavigate(id) }),
  );

  const rawDefaultQuick: PaletteItem[] = [
    { id: "quick:recheck", label: qa.recheck.title, where: qa.recheck.where, icon: "pulse", onSelect: () => { onNavigate("checks"); onRecheck?.(); } },
    { id: "quick:add-site", label: qa.addSite.title, where: qa.addSite.where, icon: "globe", onSelect: () => onNavigate("apps") },
    { id: "quick:claude-silence", label: qa.claudeSilence.title, where: qa.claudeSilence.where, icon: "zap", onSelect: () => onNavigate("claude") },
    { id: "quick:proxy-tariffs", label: qa.proxyTariffs.title, where: qa.proxyTariffs.where, icon: "globe", onSelect: () => onNavigate("connect") },
    { id: "quick:paste-key", label: qa.pasteKey.title, where: qa.pasteKey.where, icon: "key", onSelect: () => (onFocusConnectKey ? onFocusConnectKey() : onNavigate("connect")) },
    { id: "quick:open-sandbox", label: qa.openSandbox.title, where: qa.openSandbox.where, icon: "lock", onSelect: () => (onOpenCleanRoom ? onOpenCleanRoom("launchpad", 1) : onNavigate("cleanroom")) },
    { id: "quick:backup-chats", label: qa.backupChats.title, where: qa.backupChats.where, icon: "folder", onSelect: () => onNavigate("bunker") },
    { id: "quick:sos-ban", label: qa.sosBan.title, where: qa.sosBan.where, icon: "alert", onSelect: () => (onOpenSos ? onOpenSos("banned") : onNavigate("sos")) },
    {
      id: "quick:threads-flex-card",
      label: "Карточка для Threads (Zero-Leak)",
      where: "Поделиться",
      keywords: "threads треды карточка flex zero-leak png неделя ии поделиться",
      icon: "pulse",
      onSelect: () => (openWeek ? openWeek() : onNavigate("overview")),
    },
    ...(iosPairEnabled
      ? [{
          id: "quick:pair-iphone",
          label: "Подключить iPhone",
          where: "Подключение",
          keywords: "iphone ios qr телефон перенос ключей pairing",
          icon: "key" as IconName,
          onSelect: () => onNavigate("connect"),
        }]
      : []),
    { id: "quick:check-updates", label: qa.checkUpdates.title, where: qa.checkUpdates.where, keywords: "обновление обновления версия апдейт релиз update", icon: "download", onSelect: () => (onCheckUpdates ? onCheckUpdates() : onNavigate("settings")) },
    { id: "quick:tour", label: qa.tour.title, where: qa.tour.where, keywords: "тур обучение знакомство подсказки интерфейс гид обзор как пользоваться помощь", icon: "help", onSelect: () => { if (onStartTour) onStartTour(); else { onNavigate("overview"); resetAllTours(); } } },
    { id: "quick:bug-report", label: qa.bugReport.title, where: qa.bugReport.where, keywords: "баг ошибка проблема сломалось диагностика отчёт поддержка bug report", icon: "bug", onSelect: () => onOpenBugReport?.() },
    ...(onOpenSupport ? [{ id: "quick:support", label: qa.support.title, where: qa.support.where, icon: "info" as IconName, onSelect: onOpenSupport }] : []),
  ];
  const defaultQuick: PaletteItem[] = rawDefaultQuick.map(enrich);

  const intentQuick: PaletteItem[] = INTENT_QUICK_ACTIONS.map((spec) => ({
    id: spec.id,
    label: spec.label,
    where: spec.where,
    icon: spec.icon,
    keywords: spec.keywords,
    phrases: spec.phrases,
    matchHint: spec.hint,
    intentBoost: spec.boost,
    onSelect: resolveIntentTarget(spec.target, { onNavigate, onOpenGuide, onOpenSos, onOpenCleanRoom, onFocusConnectKey }),
  }));

  const customQuick: PaletteItem[] = quickActions.map((a) =>
    enrich({ id: a.id, label: a.label, where: a.where, keywords: a.keywords, phrases: a.phrases, matchHint: a.matchHint, intentBoost: a.intentBoost, icon: "zap", onSelect: a.onSelect }),
  );

  return [...defaultQuick, ...intentQuick, ...customQuick, ...sectionItems];
}
