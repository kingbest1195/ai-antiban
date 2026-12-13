import { useCallback, useEffect, useRef, useState } from "react";
import { Heart, Search, Star } from "lucide-react";
import { Icon } from "../../ui";
import {
  V4_MASCOT_COPY,
  V4_NAV_LABELS,
  V4_NAV_TIPS,
  V4_SECTION_TITLES,
  V4_SHELL_COPY,
  V4_TIP_NAMES,
} from "../../shared/copy/ru/v4ShellCopy";
import { useAnimatedNumber } from "../../shared/hooks/useAnimatedNumber";
import { WatchdogMascot } from "../mascot";
import type { MascotReaction } from "../mascot";
import {
  FOOTER_NAV_SECTIONS,
  MAIN_NAV_SECTIONS,
  SectionGlyph,
  createSidebarHoverController,
  getNavIndicatorY,
  resolveNavMeta,
  resolveSidebarMascot,
} from "./sidebarModel";
import type { SidebarHoverController, SidebarHoverKey } from "./sidebarModel";
import type { ShellV4SectionId, ShellV4Status } from "./types";

export interface SidebarProps {
  section: ShellV4SectionId;
  onSelectSection: (id: ShellV4SectionId) => void;
  onOpenPalette: () => void;
  onOpenSupport?: () => void;
  onOpenGithub?: () => void;
  onMascotClick?: () => void;
  onOpenTelegramGuard?: () => void;
  telegramConnected?: boolean;
  telegramDeviceLabel?: string;
  isCompact?: boolean;
  isTalking?: boolean;
  status: ShellV4Status;
}

/** Сайдбар DS v4: 12 разделов, дерево `Программы → Claude / Antigravity`, `Настройки` над разделителем, футер и компакт-рельс. */
export function Sidebar({
  section,
  onSelectSection,
  onOpenPalette,
  onOpenSupport,
  onOpenGithub,
  onMascotClick,
  onOpenTelegramGuard,
  telegramConnected = false,
  telegramDeviceLabel,
  isCompact = false,
  isTalking = false,
  status,
}: SidebarProps) {
  const [hovered, setHovered] = useState<SidebarHoverKey | null>(null);
  const [hoverSeq, setHoverSeq] = useState(0);
  const hoverCtrlRef = useRef<SidebarHoverController | null>(null);
  if (!hoverCtrlRef.current) {
    hoverCtrlRef.current = createSidebarHoverController((key) => {
      setHovered(key);
      if (key !== null) setHoverSeq((seq) => seq + 1);
    });
  }
  useEffect(() => {
    if (!hoverCtrlRef.current) {
      hoverCtrlRef.current = createSidebarHoverController((key) => {
        setHovered(key);
        if (key !== null) setHoverSeq((seq) => seq + 1);
      });
    }
    const ctrl = hoverCtrlRef.current;
    return () => {
      ctrl.destroy();
      hoverCtrlRef.current = null;
    };
  }, []);

  const enterHover = useCallback((key: SidebarHoverKey) => hoverCtrlRef.current?.enter(key), []);
  const leaveSidebar = useCallback(() => hoverCtrlRef.current?.scheduleLeave(), []);

  const mascot = resolveSidebarMascot(status, hovered, isTalking);
  const busy = status.protectionOn && Boolean(status.checksRunning);
  const targetBadgeDone = busy ? (status.checksDone ?? 0) : (status.checksPassed ?? 13);
  const targetBadgeTotal = busy ? (status.checksTotal ?? 14) : (status.checksTotal ?? 13);
  const animBadgeDone = useAnimatedNumber(targetBadgeDone, 360);
  const animBadgeTotal = useAnimatedNumber(targetBadgeTotal, 240);
  const badgeText = !status.protectionOn ? "—" : `${animBadgeDone}/${animBadgeTotal}`;

  const prevBusyRef = useRef(busy);
  const [happyHop, setHappyHop] = useState(false);

  useEffect(() => {
    const wasBusy = prevBusyRef.current;
    prevBusyRef.current = busy;
    const allGreen =
      status.protectionOn &&
      !status.vpnDropped &&
      (status.attentionCount ?? 0) === 0 &&
      (status.checksPassed ?? 0) > 0 &&
      status.checksPassed === status.checksTotal;
    if (wasBusy && !busy && allGreen) {
      setHappyHop(true);
      const timer = globalThis.setTimeout(() => setHappyHop(false), 900);
      return () => globalThis.clearTimeout(timer);
    }
    return undefined;
  }, [busy, status.protectionOn, status.vpnDropped, status.attentionCount, status.checksPassed, status.checksTotal]);

  const mascotReactions: readonly MascotReaction[] =
    happyHop && !mascot.reactions.includes("happy") ? [...mascot.reactions, "happy"] : mascot.reactions;
  const brandSubText = hovered
    ? `${V4_TIP_NAMES[hovered]} — ${V4_NAV_TIPS[hovered]}`
    : mascot.says;
  const brandSubTipCls = hovered
    ? hoverSeq % 2 === 1
      ? " za-brand__sub--tip"
      : " za-brand__sub--tip2"
    : "";

  const { y: navY, visible: navIndVisible } = getNavIndicatorY(section, isCompact);

  const renderNavButton = (id: ShellV4SectionId, treeBranch?: "mid" | "last") => {
    const meta = resolveNavMeta(id, status, isCompact);
    const isChild = treeBranch !== undefined;
    const isCurrent = section === id;

    return (
      <button
        key={id}
        className={`za-nav__item${isChild ? " za-nav__item--child" : ""}`}
        type="button"
        aria-current={isCurrent ? "page" : undefined}
        aria-label={`${V4_SECTION_TITLES[id]}${meta.count > 0 ? `, ${V4_SHELL_COPY.hints.needsAttention}` : ""}`}
        data-section={id}
        data-tree-branch={treeBranch}
        style={!isCompact && isChild ? { paddingLeft: 20 } : undefined}
        onClick={() => onSelectSection(id)}
        onMouseEnter={() => enterHover(id)}
        onFocus={() => enterHover(id)}
        onBlur={leaveSidebar}
      >
        {!isCompact && treeBranch && (
          <span aria-hidden="true" style={{ color: "var(--line-strong)", fontFamily: "var(--font-mono)", fontSize: 11 }}>
            {treeBranch === "mid" ? "├─" : "└─"}
          </span>
        )}
        <SectionGlyph id={id} />
        <span className="za-nav__text">{V4_NAV_LABELS[id]}</span>
        <span className="za-nav__tip" aria-hidden="true">
          <strong>{V4_NAV_LABELS[id]}</strong>
          <span>{V4_NAV_TIPS[id]}</span>
        </span>
        {meta.hint && <span className="za-nav__hint">{meta.hint}</span>}
        {meta.showCount && <span className="za-count za-count--warn">{meta.count}</span>}
        {meta.effectiveDot && (
          <span
            className={`za-dot za-dot--${meta.effectiveDot}${meta.dotLive ? " za-dot--live" : ""}`}
            aria-hidden="true"
          />
        )}
      </button>
    );
  };

  return (
    <aside className="za-side" aria-label={V4_SHELL_COPY.sidebarAria} onMouseLeave={leaveSidebar}>
      <div className="za-brand">
        <button
          className="za-mascot-btn"
          type="button"
          aria-label={V4_MASCOT_COPY.ariaLabel(mascot.says)}
          onClick={() => {
            onMascotClick?.();
            onSelectSection("checks");
          }}
          style={{ width: isCompact ? 44 : 48, height: isCompact ? 44 : 48 }}
        >
          <WatchdogMascot
            variant="v4"
            decorative
            state={mascot.state}
            size={isCompact ? 44 : 48}
            guardian={status.guardian}
            reactions={mascotReactions}
            badgeText={badgeText}
            badgeTone={mascot.badgeTone}
          />
        </button>
        <div className="za-brand__text">
          <p className="za-brand__name">{V4_SHELL_COPY.brandName}</p>
          <p className={`za-brand__sub${brandSubTipCls}`}>{brandSubText}</p>
        </div>
      </div>

      <button
        className={`za-tg-radio${telegramConnected ? " za-tg-radio--on" : ""}`}
        type="button"
        aria-label={
          telegramConnected
            ? "На связи в Telegram — настроить уведомления"
            : "Ты ушёл, а я на связи, если что — подключить Telegram"
        }
        title={telegramConnected ? "На связи в Telegram" : "Ты ушёл, а я на связи, если что"}
        onClick={onOpenTelegramGuard}
      >
        <Icon name="radio" size={14} />
        <span className="za-tg-radio__label">
          {telegramConnected ? "На связи в Telegram" : "Ты ушёл, а я на связи, если что"}
        </span>
        {telegramConnected && <span className="za-tg-radio__dot" aria-hidden="true" />}
        <span className="za-nav__tip" aria-hidden="true">
          <strong>{telegramConnected ? "На связи в Telegram" : "Рация в Telegram"}</strong>
          <span>
            {telegramConnected
              ? `Устройство «${telegramDeviceLabel ?? "Компьютер"}» подключено`
              : "Ты ушёл, а я на связи, если что"}
          </span>
        </span>
      </button>

      <button
        className="za-search"
        type="button"
        onClick={onOpenPalette}
        onMouseEnter={() => enterHover("search")}
        onFocus={() => enterHover("search")}
        onBlur={leaveSidebar}
        aria-label={V4_SHELL_COPY.searchAria}
      >
        <Search className="zs-ic zi" strokeWidth={1.75} aria-hidden="true" />
        <span>{V4_SHELL_COPY.searchPlaceholder}</span>
        <span className="za-kbd">{V4_SHELL_COPY.searchKbd}</span>
        <span className="za-nav__tip" aria-hidden="true">
          <strong>{V4_SHELL_COPY.searchTipTitle}</strong>
          <span>{V4_SHELL_COPY.searchTipText}</span>
        </span>
      </button>

      <nav className="za-nav" aria-label={V4_SHELL_COPY.mainNavAria}>
        <span
          className="za-nav__ind"
          style={{ transform: `translateY(${navY}px)`, opacity: navIndVisible ? 1 : 0 }}
          aria-hidden="true"
        />
        {MAIN_NAV_SECTIONS.map((id) =>
          renderNavButton(id, id === "claude" ? "mid" : id === "antigravity" ? "last" : undefined),
        )}
      </nav>

      <div className="za-side__spacer" />

      <div className="za-nav za-nav--solo" style={{ marginTop: 0, marginBottom: 2 }}>
        {renderNavButton("settings")}
      </div>

      <div className="za-side__foot">
        {FOOTER_NAV_SECTIONS.map((id) => renderNavButton(id))}
        <div className="za-side__links">
          <button
            className="zs-btn zs-btn--quiet zs-btn--sm"
            type="button"
            aria-label={V4_SHELL_COPY.supportAria}
            onClick={onOpenSupport}
            onMouseEnter={() => enterHover("support")}
            onFocus={() => enterHover("support")}
            onBlur={leaveSidebar}
          >
            <Heart className="zs-ic zi" strokeWidth={1.75} aria-hidden="true" />
            <span>{V4_SHELL_COPY.supportBtn}</span>
          </button>
          <button
            className="zs-btn zs-btn--quiet zs-btn--sm"
            type="button"
            aria-label={V4_SHELL_COPY.githubAria}
            onClick={onOpenGithub}
            onMouseEnter={() => enterHover("github")}
            onFocus={() => enterHover("github")}
            onBlur={leaveSidebar}
          >
            <Star className="zs-ic zi" strokeWidth={1.75} aria-hidden="true" />
            <span>{V4_SHELL_COPY.githubBtn}</span>
          </button>
        </div>
        <div className="za-version" style={{ display: isCompact ? "none" : "flex" }}>
          <span>{V4_SHELL_COPY.compactFooterNote}</span>
          <span className="zs-mono" style={{ fontSize: 12 }}>
            {status.version ?? V4_SHELL_COPY.defaultVersion}
          </span>
        </div>
      </div>
    </aside>
  );
}
