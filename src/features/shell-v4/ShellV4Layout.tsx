import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import type { ExplainContextState, ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ShowToast } from "../../shared/hooks";
import { MascotSayBubble, TelegramGuardModal, useGuardBridge, useMascotExplain } from "../mascot";
import type { UseMascotExplainResult } from "../mascot";
import { BugReportV4Modal } from "../popups/BugReportV4Modal";
import { CommandPalette } from "./CommandPalette";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";
import type { ShellV4QuickAction, ShellV4SectionId, ShellV4Status } from "./types";

export const COMPACT_BREAKPOINT_PX = 760;

/** Чистый предикат компактного режима (< 760px) для детерминированных SSR-тестов. */
export function isShellCompact(width: number): boolean {
  return width < COMPACT_BREAKPOINT_PX;
}

/** Безопасный для Node SSR хук определения компактного режима по ширине окна (`matchMedia`). */
export function useCompactMode(overrideCompact?: boolean): boolean {
  const [compact, setCompact] = useState<boolean>(() => {
    if (overrideCompact !== undefined) return overrideCompact;
    if (typeof window === "undefined") return false;
    if (typeof window.matchMedia === "function") {
      return window.matchMedia(`(max-width: ${COMPACT_BREAKPOINT_PX - 1}px)`).matches;
    }
    return isShellCompact(window.innerWidth);
  });

  useEffect(() => {
    if (overrideCompact !== undefined) {
      setCompact(overrideCompact);
      return;
    }
    if (typeof window === "undefined") return;
    if (typeof window.matchMedia === "function") {
      const mql = window.matchMedia(`(max-width: ${COMPACT_BREAKPOINT_PX - 1}px)`);
      const update = () => setCompact(mql.matches);
      update();
      if (typeof mql.addEventListener === "function") {
        mql.addEventListener("change", update);
        return () => mql.removeEventListener("change", update);
      }
      window.addEventListener("resize", update);
      return () => window.removeEventListener("resize", update);
    }
    const update = () => setCompact(isShellCompact(window.innerWidth));
    update();
    window.addEventListener("resize", update);
    return () => window.removeEventListener("resize", update);
  }, [overrideCompact]);

  return compact;
}

const ShellV4ExplainContext = createContext<UseMascotExplainResult | null>(null);
const ShellV4CompactContext = createContext<boolean>(false);
const ShellV4NavigateContext = createContext<((section: ShellV4SectionId) => void) | null>(null);

/** Возвращает функцию навигации между разделами из `ShellV4Layout`. */
export function useShellV4Navigate(): ((section: ShellV4SectionId) => void) | null {
  return useContext(ShellV4NavigateContext);
}

/** Возвращает контекст подсказок маскота (`.za-say`) из `ShellV4Layout`. */
export function useShellV4Explain(): UseMascotExplainResult | null {
  return useContext(ShellV4ExplainContext);
}

/** Возвращает текущий флаг компактного режима (`< 760px`) из `ShellV4Layout`. */
export function useShellV4Compact(): boolean {
  return useContext(ShellV4CompactContext);
}

/** Вспомогательный биндер для `[data-explain]` контролов внутри `ShellV4Layout`. */
export function useExplainProps(key: ExplainKey) {
  const ctx = useShellV4Explain();
  return ctx ? ctx.getExplainProps(key) : { "data-explain": key };
}

export interface ShellV4LayoutProps {
  section: ShellV4SectionId;
  onSelectSection: (section: ShellV4SectionId) => void;
  status: ShellV4Status;
  explainContext?: ExplainContextState;
  compact?: boolean;
  quickActions?: readonly ShellV4QuickAction[];
  onRefresh?: () => void;
  refreshing?: boolean;
  onOpenBugReport?: () => void;
  onOpenSupport?: () => void;
  onOpenGithub?: () => void;
  onCheckUpdates?: () => void;
  onOpenGuide?: (guideId?: string) => void;
  onOpenSos?: (branch?: "persona" | "sms" | "payment" | "banned") => void;
  onOpenCleanRoom?: (tab?: "launchpad" | "payment", step?: number) => void;
  onFocusConnectKey?: () => void;
  onToast?: ShowToast;
  onRefreshState?: () => Promise<unknown> | void;
  openTelegramModalSeq?: number;
  modalOpen?: boolean;
  tourOpen?: boolean;
  tourOverlay?: ReactNode;
  onStartTour?: () => void;
  children?: ReactNode;
  className?: string;
}

/**
 * Основной каркас окна DS v4:
 * - отслеживает компактный режим (`< 760px`, безопасно для SSR);
 * - прокидывает контекст подсказок маскота `.za-say` и рендерит облачко;
 * - объединяет `Sidebar` (12 разделов), `Topbar` и `CommandPalette` (`⌘K`).
 */
export function ShellV4Layout({
  section,
  onSelectSection,
  status,
  explainContext,
  compact,
  quickActions,
  onRefresh,
  refreshing = false,
  onOpenBugReport,
  onOpenSupport,
  onOpenGithub,
  onCheckUpdates,
  onOpenGuide,
  onOpenSos,
  onOpenCleanRoom,
  onFocusConnectKey,
  onToast,
  onRefreshState,
  openTelegramModalSeq = 0,
  modalOpen = false,
  tourOpen = false,
  tourOverlay,
  onStartTour,
  children,
  className,
}: ShellV4LayoutProps) {
  const isCompact = useCompactMode(compact);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [tgModalOpen, setTgModalOpen] = useState(false);
  const [internalBugOpen, setInternalBugOpen] = useState(false);
  const [compactBubbleTop, setCompactBubbleTop] = useState<number>(62);
  const mainRef = useRef<HTMLElement | null>(null);
  const { status: tgStatus } = useGuardBridge();

  const anyModalOpen = Boolean(
    tourOpen || paletteOpen || tgModalOpen || modalOpen || (!onOpenBugReport && internalBugOpen),
  );

  const explain = useMascotExplain({
    protectionOn: status.protectionOn,
    guardian: status.guardian,
    suppressed: anyModalOpen,
    ...explainContext,
  });

  useEffect(() => {
    if (anyModalOpen) {
      explain.clearExplain();
    }
  }, [anyModalOpen, explain.clearExplain]);

  useEffect(() => {
    if (openTelegramModalSeq > 0) {
      setTgModalOpen(true);
    }
  }, [openTelegramModalSeq]);

  useEffect(() => {
    if (!isCompact || typeof ResizeObserver === "undefined") {
      setCompactBubbleTop(62);
      return;
    }
    const header = mainRef.current?.querySelector<HTMLElement>(".za-top");
    if (!header) return;
    const syncTop = () => {
      const h = header.getBoundingClientRect().height;
      setCompactBubbleTop(h > 0 ? Math.max(62, Math.ceil(h) + 8) : 62);
    };
    syncTop();
    const ro = new ResizeObserver(syncTop);
    ro.observe(header);
    return () => ro.disconnect();
  }, [isCompact]);

  const openPalette = useCallback(() => setPaletteOpen(true), []);
  const closePalette = useCallback(() => setPaletteOpen(false), []);
  const togglePalette = useCallback(() => setPaletteOpen((prev) => !prev), []);
  const handleOpenBugReport = useCallback(() => {
    if (onOpenBugReport) onOpenBugReport();
    else setInternalBugOpen(true);
  }, [onOpenBugReport]);

  const winClass = ["za-win", isCompact ? "za-win--compact" : "", className ?? ""]
    .filter(Boolean)
    .join(" ");

  return (
    <ShellV4NavigateContext.Provider value={onSelectSection}>
      <ShellV4CompactContext.Provider value={isCompact}>
        <ShellV4ExplainContext.Provider value={explain}>
        <div className={winClass} data-compact={isCompact ? "true" : "false"}>
        <Sidebar
          section={section}
          onSelectSection={onSelectSection}
          onOpenPalette={openPalette}
          onOpenSupport={onOpenSupport}
          onOpenGithub={onOpenGithub}
          onMascotClick={status.guardian && !tourOpen ? () => { explain.triggerGuardianReply(); } : undefined}
          onOpenTelegramGuard={() => setTgModalOpen(true)}
          telegramConnected={tgStatus.connected}
          telegramDeviceLabel={tgStatus.device_label}
          isCompact={isCompact}
          isTalking={explain.isTalking}
          status={status}
        />

        <main ref={mainRef} className="za-main">
          <Topbar
            section={section}
            status={status}
            isCompact={isCompact}
            onRefresh={onRefresh}
            refreshing={refreshing}
            onOpenBugReport={handleOpenBugReport}
            onStartTour={onStartTour}
            getExplainProps={explain.getExplainProps}
          />
          <div className="za-scroll">{children}</div>
          {tourOverlay}
        </main>

        <MascotSayBubble
          entry={anyModalOpen ? null : explain.entry}
          compact={isCompact}
          topOffset={isCompact ? compactBubbleTop : undefined}
        />

        <TelegramGuardModal
          open={tgModalOpen}
          onClose={() => setTgModalOpen(false)}
          guardian={status.guardian}
          onToast={onToast}
          onStateUpdated={onRefreshState}
        />

        {!onOpenBugReport && (
          <BugReportV4Modal
            open={internalBugOpen}
            onClose={() => setInternalBugOpen(false)}
            onToast={onToast}
          />
        )}

        <CommandPalette
          open={paletteOpen}
          onClose={closePalette}
          onToggle={togglePalette}
          onNavigate={onSelectSection}
          quickActions={quickActions}
          onRecheck={onRefresh}
          onOpenBugReport={handleOpenBugReport}
          onOpenSupport={onOpenSupport}
          onCheckUpdates={onCheckUpdates}
          onOpenGuide={onOpenGuide}
          onOpenSos={onOpenSos}
          onOpenCleanRoom={onOpenCleanRoom}
          onFocusConnectKey={onFocusConnectKey}
          onStartTour={onStartTour}
        />
      </div>
      </ShellV4ExplainContext.Provider>
    </ShellV4CompactContext.Provider>
    </ShellV4NavigateContext.Provider>
  );
}
