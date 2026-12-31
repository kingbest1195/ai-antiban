import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { ReactNode, UIEvent } from "react";
import type { ExplainContextState, ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ShowToast } from "../../shared/hooks";
import { cx } from "../../ui";
import { MascotSayBubble, TelegramGuardModal, readStoredGuardianCloak, useGuardBridge, useMascotExplain } from "../mascot";
import type { UseMascotExplainResult } from "../mascot";
import { deriveShellVerdictCopy } from "../overview/overviewHeroModel";
import { BugReportV4Modal } from "../popups/BugReportV4Modal";
import { CommandPalette } from "./CommandPalette";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";
import type { FloodTone, ShellV4QuickAction, ShellV4SectionId, ShellV4Status } from "./types";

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

function resolveStageTone(section: ShellV4SectionId, status: ShellV4Status): FloodTone {
  if (section === "overview") return status.floodTone ?? deriveShellVerdictCopy(status).tone;
  if (section === "cleanroom") return "room";
  if (section === "sos") return "warn";
  return "quiet";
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
  onTogglePower?: () => void;
  onCheckUpdates?: () => void;
  onOpenGuide?: (guideId?: string) => void;
  onOpenSos?: (branch?: "persona" | "sms" | "payment" | "banned") => void;
  onOpenCleanRoom?: (tab?: "launchpad" | "payment", step?: number) => void;
  onFocusConnectKey?: () => void;
  onToast?: ShowToast;
  onRefreshState?: () => Promise<unknown> | void;
  openTelegramModalSeq?: number;
  modalOpen?: boolean;
  hasAlertAnchor?: boolean;
  tourOpen?: boolean;
  tourOverlay?: ReactNode;
  onStartTour?: () => void;
  children?: ReactNode;
  className?: string;
}

/**
 * Основной каркас окна DS v5.1:
 * - `.za5-win` + `.za5-stage` + прокручиваемый `.za5-scr` (фон `Topbar` после 30px прокрутки);
 * - прокидывает контекст подсказок маскота `.za-say` и компактный режим (`< 760px`);
 * - объединяет `Sidebar` (12 разделов со spring-подложкой), `Topbar` и `CommandPalette` (`⌘K`).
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
  onTogglePower,
  onCheckUpdates,
  onOpenGuide,
  onOpenSos,
  onOpenCleanRoom,
  onFocusConnectKey,
  onToast,
  onRefreshState,
  openTelegramModalSeq = 0,
  modalOpen = false,
  hasAlertAnchor = false,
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
  const [scrolled, setScrolled] = useState(false);
  const mainRef = useRef<HTMLElement | null>(null);
  const scrRef = useRef<HTMLDivElement | null>(null);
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
    setScrolled(false);
    if (scrRef.current) {
      scrRef.current.scrollTop = 0;
    }
  }, [section]);

  const handleScroll = useCallback((event: UIEvent<HTMLDivElement>) => {
    setScrolled(event.currentTarget.scrollTop > 30);
  }, []);

  const openPalette = useCallback(() => setPaletteOpen(true), []);
  const closePalette = useCallback(() => setPaletteOpen(false), []);
  const togglePalette = useCallback(() => setPaletteOpen((prev) => !prev), []);
  const handleOpenBugReport = useCallback(() => {
    if (onOpenBugReport) onOpenBugReport();
    else setInternalBugOpen(true);
  }, [onOpenBugReport]);

  const stageTone = resolveStageTone(section, status);
  const guardianCloak = status.guardian ? readStoredGuardianCloak() : undefined;
  const winClass = cx("za-win za5-win", isCompact && "za-win--compact za5-cmp", className);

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
              onTogglePower={onTogglePower}
              onMascotClick={!tourOpen ? explain.triggerPet : undefined}
              onOpenTelegramGuard={() => setTgModalOpen(true)}
              telegramConnected={tgStatus.connected}
              telegramDeviceLabel={tgStatus.device_label}
              isCompact={isCompact}
              isTalking={explain.isTalking}
              petMood={explain.petMood}
              status={status}
            />

            <main ref={mainRef} className="za-main za5-stage">
              <Topbar
                section={section}
                status={status}
                isCompact={isCompact}
                scrolled={scrolled || hasAlertAnchor}
                stageTone={stageTone}
                onRefresh={onRefresh}
                refreshing={refreshing}
                onOpenBugReport={handleOpenBugReport}
                onStartTour={onStartTour}
                getExplainProps={explain.getExplainProps}
              />
              <div
                ref={scrRef}
                className="za-scroll za5-scr"
                onScroll={handleScroll}
              >
                {children}
              </div>
              {tourOverlay}
              <MascotSayBubble
                entry={anyModalOpen ? null : explain.entry}
                compact={isCompact}
                nearHero={section === "overview" && !scrolled && !isCompact}
                tone={stageTone}
                cloak={guardianCloak}
              />
            </main>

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
