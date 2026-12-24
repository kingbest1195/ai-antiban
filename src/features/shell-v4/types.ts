import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { V4SectionKey } from "../../shared/copy/ru/v4ShellCopy";
import type { ProviderId } from "../../types";

export type ShellV4SectionId = V4SectionKey;

export interface ShellV4RouteGroup {
  id: string;
  providers: ProviderId[];
  countryCode?: string;
  countryLabel?: string;
  routeLabel?: string;
  latencyMs?: number;
  isDirect: boolean;
}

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
  hygieneIssueCount?: number;
  hygieneCriticalCount?: number;
  claudeSilenceOn?: boolean;
  antigravityConfigured?: boolean;
  uncoveredAppsCount?: number;
  bunkerLastTime?: string;
  guardian?: boolean;
  version?: string;
  updateAvailable?: boolean;
  updateVersion?: string;
  locationLabel?: string;
  compactLocationLabel?: string;
  latencyMs?: number;
  routeGroups?: ShellV4RouteGroup[];
  connectHint?: string;
  connectDot?: NavDotTone;
  connectDotLive?: boolean;
}

export interface ShellV4QuickAction {
  id: string;
  label: string;
  where?: string;
  keywords?: string;
  phrases?: readonly string[];
  matchHint?: string;
  intentBoost?: number;
  onSelect: () => void;
}

export type ExplainBinder = (key: ExplainKey) => {
  "data-explain": ExplainKey;
  onMouseEnter: () => void;
  onMouseLeave: () => void;
  onFocus: () => void;
  onBlur: () => void;
};
