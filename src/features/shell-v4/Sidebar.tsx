import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Heart, Power, Search, Star } from "lucide-react";
import { Flag, Icon, cx } from "../../ui";
import { V4_MASCOT_COPY, V4_NAV_LABELS, V4_NAV_TIPS, V4_SECTION_TITLES, V4_SHELL_COPY, V4_TIP_NAMES } from "../../shared/copy/ru/v4ShellCopy";
import { WatchdogMascot, WatchdogPaws } from "../mascot";
import type { MascotMoodV51 } from "../mascot";
import {
  FOOTER_NAV_SECTIONS, SIDEBAR_NAV_GROUPS, SectionGlyph,
  createSidebarHoverController, resolveNavMeta, resolveSidebarMascot,
} from "./sidebarModel";
import type { SidebarHoverController, SidebarHoverKey } from "./sidebarModel";
import type { FloodTone, ShellV4SectionId, ShellV4Status } from "./types";

const useIsoLayoutEffect = typeof window !== "undefined" ? useLayoutEffect : useEffect;
const toneCls = (t: FloodTone) => (t === "ok" ? "is-ok" : t === "warn" ? "is-wrn" : t === "danger" ? "is-bad" : t === "room" ? "is-pap" : "");
const statusCountry = (s: ShellV4Status) =>
  s.compactLocationLabel && /^[A-Z]{2}$/i.test(s.compactLocationLabel.trim())
    ? s.compactLocationLabel.trim().toUpperCase()
    : s.countryCode;

function resolveCapsuleCopy(s: ShellV4Status): { title: string; sub: string; tone: FloodTone; mood: MascotMoodV51 } {
  const h = s.heroState;
  const loc = s.locationLabel || s.compactLocationLabel || "";
  const lat = s.latencyMs !== undefined ? `, ${s.latencyMs} мс` : "";
  const tone: FloodTone = s.floodTone ?? (!s.protectionOn || s.aiPaused ? "quiet" : s.vpnDropped ? "danger" : s.forceOverrideActive || s.cooldownActive ? "warn" : "ok");
  const mood: MascotMoodV51 = s.mascotMood ?? (h === "drop" || s.vpnDropped || h === "force" || s.forceOverrideActive ? "m-bad" : h === "cool" || s.cooldownActive ? "m-cool" : h === "wait" || s.checksRunning ? "m-scan" : h === "ask" ? "m-ask" : !s.protectionOn || s.aiPaused || h === "off" || h === "stopped" ? "m-off" : "m-on");
  if (h === "stopped" || (s.protectionOn && s.aiPaused)) return { title: "ИИ на паузе", sub: "Остановили вы", tone: "quiet", mood: "m-off" };
  if (h === "drop" || (s.protectionOn && s.vpnDropped)) return { title: "ИИ на паузе", sub: "Связь упала", tone: "danger", mood: "m-bad" };
  if (h === "off" || !s.protectionOn) return { title: "Защита выключена", sub: "ИИ видят ваш IP", tone: "quiet", mood: "m-off" };
  if (h === "wait") return { title: "Включаем…", sub: "Проверяем сервер", tone: "quiet", mood: "m-scan" };
  if (h === "ask") return { title: "Точно выключить?", sub: "Нажмите ещё раз", tone: "warn", mood: "m-ask" };
  if (h === "force" || s.forceOverrideActive) return { title: "Без защиты", sub: "Вы разрешили сами", tone: "warn", mood: "m-bad" };
  if (h === "cool" || s.cooldownActive) return { title: "Подождите", sub: "Не входите и не платите", tone: "warn", mood: "m-cool" };
  return { title: "ИИ под защитой", sub: loc ? `${loc}${lat}` : "Всё в порядке", tone, mood };
}

export interface SidebarProps {
  section: ShellV4SectionId;
  onSelectSection: (id: ShellV4SectionId) => void;
  onOpenPalette: () => void;
  onOpenSupport?: () => void;
  onOpenGithub?: () => void;
  onMascotClick?: () => void;
  onTogglePower?: () => void;
  onOpenTelegramGuard?: () => void;
  telegramConnected?: boolean;
  telegramDeviceLabel?: string;
  isCompact?: boolean;
  isTalking?: boolean;
  petMood?: "m-happy" | null;
  status: ShellV4Status;
}

/** Сайдбар DS v5.1: бренд + страж на капсуле, поиск, 12 разделов со spring-подложкой и футер. */
export function Sidebar({
  section, onSelectSection, onOpenPalette, onOpenSupport, onOpenGithub, onMascotClick, onTogglePower,
  onOpenTelegramGuard, telegramConnected = false, telegramDeviceLabel, isCompact = false, isTalking = false, petMood = null, status,
}: SidebarProps) {
  const [hovered, setHovered] = useState<SidebarHoverKey | null>(null);
  const [hoverSeq, setHoverSeq] = useState(0);
  const hoverCtrlRef = useRef<SidebarHoverController | null>(null);
  const navRef = useRef<HTMLElement | null>(null);
  const [pillTop, setPillTop] = useState(0);
  const [pillVisible, setPillVisible] = useState(false);

  if (!hoverCtrlRef.current) {
    hoverCtrlRef.current = createSidebarHoverController((key) => {
      setHovered(key);
      if (key !== null) setHoverSeq((seq) => seq + 1);
    });
  }
  useEffect(() => {
    const ctrl = hoverCtrlRef.current;
    return () => {
      ctrl?.destroy();
      hoverCtrlRef.current = null;
    };
  }, []);

  useIsoLayoutEffect(() => {
    const activeEl = navRef.current?.querySelector<HTMLElement>(`[data-section="${section}"]`);
    setPillTop(activeEl ? activeEl.offsetTop : 0);
    setPillVisible(Boolean(activeEl));
  }, [section, isCompact]);

  const enterHover = useCallback((key: SidebarHoverKey) => hoverCtrlRef.current?.enter(key), []);
  const leaveSidebar = useCallback(() => hoverCtrlRef.current?.scheduleLeave(), []);

  const mascot = resolveSidebarMascot(status, hovered, isTalking);
  const capsule = resolveCapsuleCopy(status);
  const capTone: FloodTone = section === "overview" ? "quiet" : capsule.tone;
  const effectiveMood: MascotMoodV51 = petMood ?? (isTalking ? "m-talk" : capsule.mood);
  const dogAway = section === "overview";
  const dogHidden = dogAway || hovered !== null;
  const idleBrandSub = section === "overview" ? "Бесплатно и локально" : "Бесплатно";
  const brandSubText = hovered ? `${V4_TIP_NAMES[hovered]} — ${V4_NAV_TIPS[hovered]}` : idleBrandSub;
  const brandSubTipCls = hovered ? (hoverSeq % 2 === 1 ? "za-brand__sub--tip" : "za-brand__sub--tip2") : "";

  const renderNavButton = (id: ShellV4SectionId) => {
    const meta = resolveNavMeta(id, status, isCompact);
    const isCurrent = section === id;
    const cc = statusCountry(status);
    const showConnectFlag = id === "connect" && !isCompact && Boolean(cc) && status.protectionOn;
    const glyph = <SectionGlyph id={id} />;
    return (
      <button
        key={id}
        className={cx("za-nav__item za5-nv", isCurrent && "za-nav__item--active is-on")}
        type="button"
        aria-current={isCurrent ? "page" : undefined}
        aria-label={`${V4_SECTION_TITLES[id]}${meta.count > 0 ? `, ${V4_SHELL_COPY.hints.needsAttention}` : ""}`}
        title={V4_NAV_TIPS[id]}
        data-section={id}
        onClick={() => onSelectSection(id)}
        onMouseEnter={() => enterHover(id)}
        onFocus={() => enterHover(id)}
        onBlur={leaveSidebar}
      >
        {glyph}
        <span className="za-nav__text za5-g">{V4_NAV_LABELS[id]}</span>
        <span className="za-nav__tip" aria-hidden="true"><strong>{V4_NAV_LABELS[id]}</strong><span>{V4_NAV_TIPS[id]}</span></span>
        {showConnectFlag ? <Flag code={cc} size="sm" /> : meta.hint && <span className="za-nav__hint za5-h">{meta.hint}</span>}
        {meta.showCount && <span className="za-count za-count--warn za5-c">{meta.count}</span>}
        {meta.effectiveDot && <span className={cx("za-dot", `za-dot--${meta.effectiveDot}`, meta.dotLive && "za-dot--live")} aria-hidden="true" />}
      </button>
    );
  };

  return (
    <aside className="za-side za5-side" aria-label={V4_SHELL_COPY.sidebarAria} onMouseLeave={leaveSidebar}>
      <div className="za-brand za5-bnd">
        <div className="za5-sdogw">
          <button
            className={cx("za-mascot-btn za5-sdog", dogHidden && "is-away")}
            type="button"
            aria-label={V4_MASCOT_COPY.ariaLabel(mascot.says)}
            onClick={() => (onMascotClick ? onMascotClick() : onSelectSection("checks"))}
          >
            <WatchdogMascot variant="v51" decorative state={mascot.state} mood={effectiveMood} guardian={status.guardian} reactions={mascot.reactions} />
          </button>
        </div>
        <div className="za-brand__text">
          <b className="za-brand__name">{V4_SHELL_COPY.brandName}</b>
          <p className={cx("za-brand__sub za5-sub", brandSubTipCls)}>{brandSubText}</p>
        </div>
      </div>

      <div className={cx("za5-cap za5-ton", toneCls(capTone))}>
        <div className={cx("za5-spw", dogHidden && "is-away")} aria-hidden="true"><WatchdogPaws mood={effectiveMood} /></div>
        <button type="button" className="za5-cap-main" onClick={() => onSelectSection("overview")} aria-label={`${capsule.title}. ${capsule.sub}`}>
          <b>{capsule.title}</b><span>{capsule.sub}</span>
        </button>
        <button
          type="button"
          className="za5-cap-key"
          onClick={() => (onTogglePower ? onTogglePower() : onSelectSection("overview"))}
          aria-label={onTogglePower ? (status.protectionOn ? "Выключить защиту" : "Включить защиту") : "Перейти к обзору и питанию"}
        >
          <Power size={18} strokeWidth={2.2} aria-hidden="true" />
        </button>
      </div>

      <button className="za-search za5-find" type="button" onClick={onOpenPalette} onMouseEnter={() => enterHover("search")} onFocus={() => enterHover("search")} onBlur={leaveSidebar} aria-label={V4_SHELL_COPY.searchAria}>
        <Search className="zs-ic zi" size={16} strokeWidth={1.75} aria-hidden="true" />
        <span>{V4_SHELL_COPY.searchPlaceholder}</span>
        <span className="za-kbd za5-kbd">{V4_SHELL_COPY.searchKbd}</span>
        <span className="za-nav__tip" aria-hidden="true"><strong>{V4_SHELL_COPY.searchTipTitle}</strong><span>{V4_SHELL_COPY.searchTipText}</span></span>
      </button>

      <nav ref={navRef} className="za-nav za5-nav" aria-label={V4_SHELL_COPY.mainNavAria}>
        <i className="za5-nav-pill" aria-hidden="true" style={{ transform: `translateY(${pillTop}px)`, opacity: pillVisible ? 1 : 0 }} />
        {SIDEBAR_NAV_GROUPS.map((group) => (
          <div key={group.id} className="za-nav__group" data-nav-group={group.id} role="group" aria-label={group.label ?? V4_SHELL_COPY.mainNavAria}>
            {group.label && <div className="za-nav__label za5-ngl" aria-hidden="true">{group.label}</div>}
            {group.sections.map(renderNavButton)}
          </div>
        ))}
      </nav>

      <div className="za-side__foot za5-ft">
        {FOOTER_NAV_SECTIONS.map(renderNavButton)}
        <button
          className={cx("za-tg-radio", telegramConnected && "za-tg-radio--on", "za5-nv")}
          type="button"
          aria-label={telegramConnected ? "На связи в Telegram — настроить уведомления" : "Рация в Telegram — подключить уведомления"}
          title={telegramConnected ? "На связи в Telegram" : "Рация в Telegram"}
          onClick={onOpenTelegramGuard}
        >
          <Icon name="radio" size={18} />
          <span className="za-tg-radio__label za5-g">{telegramConnected ? "На связи в Telegram" : "Рация в Telegram"}</span>
          <span className={cx("za-tg-radio__dot za5-dot", telegramConnected ? "za-tg-radio__dot--on" : "is-nn")} aria-hidden="true" />
          <span className="za-nav__tip" aria-hidden="true">
            <strong>{telegramConnected ? "На связи в Telegram" : "Рация в Telegram"}</strong>
            <span>{telegramConnected ? `Устройство «${telegramDeviceLabel ?? "Компьютер"}» подключено` : "Уведомления и пульт в Telegram"}</span>
          </span>
        </button>
        <div className="za-side__links za5-ftr">
          <button className="za5-ftb" type="button" aria-label={V4_SHELL_COPY.supportAria} onClick={onOpenSupport} onMouseEnter={() => enterHover("support")} onFocus={() => enterHover("support")} onBlur={leaveSidebar}>
            <Heart className="zs-ic zi" size={15} strokeWidth={1.75} aria-hidden="true" /><span>{V4_SHELL_COPY.supportBtn}</span>
          </button>
          <button className="za5-ftb" type="button" aria-label={V4_SHELL_COPY.githubAria} onClick={onOpenGithub} onMouseEnter={() => enterHover("github")} onFocus={() => enterHover("github")} onBlur={leaveSidebar}>
            <Star className="zs-ic zi" size={15} strokeWidth={1.75} aria-hidden="true" /><span>{V4_SHELL_COPY.githubBtn}</span>
          </button>
        </div>
        <div className="za-version za5-ver">
          <span>{V4_SHELL_COPY.compactFooterNote}</span>
          <span className="zs-mono" style={{ fontSize: 12 }}>{status.version ?? V4_SHELL_COPY.defaultVersion}</span>
        </div>
      </div>
    </aside>
  );
}
