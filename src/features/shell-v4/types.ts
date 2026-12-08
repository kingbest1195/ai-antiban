import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { V4SectionKey } from "../../shared/copy/ru/v4ShellCopy";

export type ShellV4SectionId = V4SectionKey;

export type NavDotTone = "ok" | "warn" | "danger";

export interface ShellV4NavBadge {
  dot?: NavDotTone;
  dotLive?: boolean;
  count?: number;
  countTone?: "warn" | "danger";
  hint?: string;
}

export interface ShellV4Status {
  protectionOn: boolean;
  vpnDropped?: boolean;
  aiPaused?: boolean;
  checksRunning?: boolean;
  checksDone?: number;
  checksPassed?: number;
  checksTotal?: number;
  attentionCount?: number;
  claudeSilenceOn?: boolean;
  antigravityConfigured?: boolean;
  uncoveredAppsCount?: number;
  bunkerLastTime?: string;
  guardian?: boolean;
  version?: string;
  locationLabel?: string;
  compactLocationLabel?: string;
  latencyMs?: number;
}

export interface ShellV4QuickAction {
  id: string;
  label: string;
  where?: string;
  keywords?: string;
  onSelect: () => void;
}

export type ExplainBinder = (key: ExplainKey) => {
  "data-explain": ExplainKey;
  onMouseEnter: () => void;
  onMouseLeave: () => void;
  onFocus: () => void;
  onBlur: () => void;
};
