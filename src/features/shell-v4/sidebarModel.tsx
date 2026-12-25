import {
  Activity,
  Archive,
  BookOpen,
  DoorOpen,
  Home,
  Layers,
  LifeBuoy,
  Plug,
  Settings,
  Users,
} from "lucide-react";
import { V4_MASCOT_COPY, V4_SHELL_COPY } from "../../shared/copy/ru/v4ShellCopy";
import type { MascotBadgeTone, MascotReaction, MascotState } from "../mascot";
import type { NavDotTone, ShellV4SectionId, ShellV4Status } from "./types";

export const SIDEBAR_HOVER_LEAVE_MS = 140;

export interface SidebarNavGroup {
  readonly id: "core" | "accounts_ai" | "protection_system";
  readonly label?: string;
  readonly sections: readonly ShellV4SectionId[];
}

/** 3 логические группы основного меню сайдбара (100% Zero-Regression всех разделов). */
export const SIDEBAR_NAV_GROUPS: readonly SidebarNavGroup[] = [
  {
    id: "core",
    sections: ["overview", "connect", "apps"],
  },
  {
    id: "accounts_ai",
    label: "Аккаунты и ИИ",
    sections: ["claude", "antigravity", "cleanroom", "accounts"],
  },
  {
    id: "protection_system",
    label: "Защита и система",
    sections: ["bunker", "checks", "settings"],
  },
] as const;

export type SidebarHoverKey = ShellV4SectionId | "search" | "support" | "github";

export interface SidebarHoverController {
  getHovered: () => SidebarHoverKey | null;
  enter: (key: SidebarHoverKey) => void;
  scheduleLeave: () => void;
  destroy: () => void;
}

/** Чистый контроллер hover сайдбара: сброс через 140 мс только при уходе курсора со всего сайдбара. */
export function createSidebarHoverController(
  onChange: (hovered: SidebarHoverKey | null) => void,
  leaveDelayMs = SIDEBAR_HOVER_LEAVE_MS,
): SidebarHoverController {
  let hovered: SidebarHoverKey | null = null;
  let leaveTimer: ReturnType<typeof setTimeout> | null = null;
  let destroyed = false;

  const cancelLeave = () => {
    if (leaveTimer !== null) {
      globalThis.clearTimeout(leaveTimer);
      leaveTimer = null;
    }
  };

  return {
    getHovered: () => hovered,
    enter(key: SidebarHoverKey) {
      if (destroyed) return;
      cancelLeave();
      if (hovered !== key) {
        hovered = key;
        onChange(key);
      }
    },
    scheduleLeave() {
      if (destroyed) return;
      cancelLeave();
      leaveTimer = globalThis.setTimeout(() => {
        leaveTimer = null;
        if (!destroyed && hovered !== null) {
          hovered = null;
          onChange(null);
        }
      }, leaveDelayMs);
    },
    destroy() {
      destroyed = true;
      cancelLeave();
    },
  };
}

/** Все 12 разделов в порядке отображения (3 группы основного меню + Гайды и Помощь в футере). */
export const MAIN_NAV_SECTIONS: readonly ShellV4SectionId[] = SIDEBAR_NAV_GROUPS.flatMap(
  (group) => group.sections,
);

export const FOOTER_NAV_SECTIONS: readonly ShellV4SectionId[] = ["guides", "sos"] as const;

export const ALL_12_SECTIONS: readonly ShellV4SectionId[] = [
  ...MAIN_NAV_SECTIONS,
  ...FOOTER_NAV_SECTIONS,
] as const;

function BrandedAppGlyph({ kind }: { kind: "claude" | "antigravity" }) {
  if (kind === "claude") {
    return (
      <svg className="zs-ic" viewBox="0 0 24 24" fill="none" aria-hidden="true" style={{ color: "var(--warn-text)" }}>
        <path d="M12 3v18M5.6 5.6l12.8 12.8M3 12h18M18.4 5.6 5.6 18.4" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </svg>
    );
  }
  return (
    <svg className="zs-ic" viewBox="0 0 24 24" fill="none" aria-hidden="true" style={{ color: "var(--info-text)" }}>
      <path d="M12 3 4.5 19h3.6l1.7-3.8h4.4l1.7 3.8h3.6L12 3Zm-1.1 9.2L12 9.4l1.1 2.8h-2.2Z" fill="currentColor" />
    </svg>
  );
}

export function SectionGlyph({ id }: { id: ShellV4SectionId }) {
  switch (id) {
    case "overview":
      return <Home className="zs-ic" strokeWidth={1.75} aria-hidden="true" />;
    case "apps":
      return <Layers className="zs-ic" strokeWidth={1.75} aria-hidden="true" />;
    case "claude":
      return <BrandedAppGlyph kind="claude" />;
    case "antigravity":
      return <BrandedAppGlyph kind="antigravity" />;
    case "connect":
      return <Plug className="zs-ic" strokeWidth={1.75} aria-hidden="true" />;
    case "cleanroom":
      return <DoorOpen className="zs-ic" strokeWidth={1.75} aria-hidden="true" />;
    case "accounts":
      return <Users className="zs-ic" strokeWidth={1.75} aria-hidden="true" />;
    case "bunker":
      return <Archive className="zs-ic" strokeWidth={1.75} aria-hidden="true" />;
    case "checks":
      return <Activity className="zs-ic" strokeWidth={1.75} aria-hidden="true" />;
    case "settings":
      return <Settings className="zs-ic" strokeWidth={1.75} aria-hidden="true" />;
    case "guides":
      return <BookOpen className="zs-ic" strokeWidth={1.75} aria-hidden="true" />;
    case "sos":
      return <LifeBuoy className="zs-ic" strokeWidth={1.75} aria-hidden="true" />;
  }
}

export function formatRiskCountRu(count: number): string {
  const abs = Math.abs(Math.trunc(count));
  const mod100 = abs % 100;
  const mod10 = abs % 10;
  if (mod100 >= 11 && mod100 <= 14) return `${abs} рисков`;
  if (mod10 === 1) return `${abs} риск`;
  if (mod10 >= 2 && mod10 <= 4) return `${abs} риска`;
  return `${abs} рисков`;
}

export function resolveSidebarMascot(status: ShellV4Status, hovered: SidebarHoverKey | null, talking: boolean) {
  const on = status.protectionOn;
  const alert = on && !!status.vpnDropped;
  const paused = on && !!status.aiPaused;
  const busy = on && !!status.checksRunning;
  const attn = status.attentionCount ?? 0;
  const hygieneIssues = status.hygieneIssueCount ?? 0;
  const hygieneCritical = status.hygieneCriticalCount ?? 0;
  const effectiveAttn = Math.max(attn, hygieneIssues);
  const passed = status.checksPassed ?? 13;
  const total = status.checksTotal ?? 13;

  let state: MascotState = "protected";
  let says: string = V4_MASCOT_COPY.allProtected;
  const reactions: MascotReaction[] = [];

  if (!on) {
    state = "sleep";
    says = V4_MASCOT_COPY.protectionOff;
  } else if (alert) {
    state = "alert";
    says = V4_MASCOT_COPY.vpnDropped;
  } else if (paused) {
    state = "warmup";
    says = V4_MASCOT_COPY.aiPaused;
  } else if (busy) {
    state = "scanning";
    says = V4_MASCOT_COPY.scanning;
  } else if (effectiveAttn > 0 || hygieneCritical > 0) {
    state = "warmup";
    says = effectiveAttn <= 1 ? V4_MASCOT_COPY.oneAdvice : V4_MASCOT_COPY.manyAdvice(effectiveAttn);
  }

  if (hovered && on && !alert) reactions.push("look");
  if (talking) reactions.push("talk");

  const badgeTone: MascotBadgeTone = !on
    ? "danger"
    : busy
      ? "run"
      : hygieneCritical > 0
        ? "danger"
        : passed < total || hygieneIssues > 0
          ? "warn"
          : "ok";
  const riskCount = Math.max(hygieneCritical, hygieneIssues);
  const isRiskBadge = Boolean(on && !busy && badgeTone === "danger" && passed >= total && riskCount > 0);
  const badgeText = !on
    ? "—"
    : busy
      ? `${status.checksDone ?? 0}/${status.checksTotal ?? 14}`
      : isRiskBadge
        ? formatRiskCountRu(riskCount)
        : `${passed}/${total}`;

  return { state, says, reactions, badgeText, badgeTone, isRiskBadge };
}

export function resolveNavMeta(id: ShellV4SectionId, status: ShellV4Status, isCompact: boolean) {
  const on = status.protectionOn;
  const alert = on && !!status.vpnDropped;
  const paused = on && !!status.aiPaused;
  const passed = status.checksPassed ?? 13;
  const total = status.checksTotal ?? 13;
  const checksIssueCount = !status.checksRunning && passed < total ? total - passed : 0;

  let dot: NavDotTone | undefined;
  let dotLive = false;
  let count = 0;
  let hint = "";

  if (id === "apps") {
    const uncovered = (status.uncoveredAppsCount ?? 0) > 0;
    if (!on || alert || paused) {
      dot = "danger";
    } else if (uncovered) {
      dot = "warn";
    } else {
      dot = "ok";
      dotLive = true;
    }
  } else if (id === "claude") {
    count = status.claudeSilenceOn === false ? 1 : 0;
  } else if (id === "antigravity") {
    hint = status.antigravityConfigured ? "" : V4_SHELL_COPY.hints.notConfigured;
  } else if (id === "connect") {
    const rawHint = status.connectHint ?? V4_SHELL_COPY.hints.yourVpn;
    hint = rawHint === "Подключено" ? (status.compactLocationLabel || "Вкл") : rawHint;
    if (status.connectDot) {
      dot = status.connectDot;
      dotLive = Boolean(status.connectDotLive);
    }
  } else if (id === "cleanroom") {
    hint = V4_SHELL_COPY.hints.warmup;
  } else if (id === "accounts") {
    dot = "ok";
  } else if (id === "bunker") {
    hint = status.bunkerLastTime ?? "";
  } else if (id === "checks") {
    const hygieneIssues = status.hygieneIssueCount ?? 0;
    count = checksIssueCount + hygieneIssues;
    if (!status.checksRunning && passed === total && hygieneIssues === 0) dot = "ok";
  } else if (id === "settings") {
    if (status.updateAvailable) {
      dot = "warn";
      dotLive = true;
      hint = status.updateVersion ? `v${status.updateVersion}` : "Обновление";
    }
  }

  const showCount = !isCompact && count > 0;
  const effectiveDot = isCompact && count > 0 ? "warn" : dot;
  return { showCount, count, effectiveDot, dotLive, hint: !showCount ? hint : "" };
}
