import type { RoutesSnapshot } from "../../types";
import type { ShowToast } from "../../shared/hooks";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ClaudeTelemetryStatus } from "../../utils/api/claudeTelemetry";
import { ProfilesSection } from "../backup/ProfilesSection";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Explain } from "../shell-v4";
import { ClaudePrivacyV4Card } from "./ClaudePrivacyV4Card";

export interface ClaudeV4ScreenProps {
  currentIp?: string;
  currentCountry?: string;
  hideIpMode?: boolean;
  routesSnapshot?: RoutesSnapshot | null;
  refreshTrigger?: number;
  visible?: boolean;
  initialTelemetryStatus?: ClaudeTelemetryStatus | null;
  onRoutesUpdated?: () => Promise<unknown> | void;
  onProfileSwitched?: (profileName: string, pinnedIp?: string | null) => Promise<unknown> | void;
  onToast?: ShowToast;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

const NOOP = () => {};

/**
 * Экран «Claude» DS v4:
 * - Batch 3 «Тишина Claude» / Proof-of-Privacy (`ClaudePrivacyV4Card`)
 * - Полный CRUD профилей Claude Desktop & Claude Code CLI §11.5 #20 (`ProfilesSection` + `ProfileModals` + `SafeLogoutSummary`)
 */
export function ClaudeV4Screen({
  currentIp = "--",
  currentCountry = "--",
  hideIpMode = false,
  routesSnapshot = null,
  refreshTrigger = 0,
  visible = true,
  initialTelemetryStatus = null,
  onRoutesUpdated,
  onProfileSwitched = NOOP,
  onToast = NOOP,
  getExplainProps,
}: ClaudeV4ScreenProps) {
  const shellExplain = useShellV4Explain();
  const resolvedExplainProps = getExplainProps ?? shellExplain?.getExplainProps;

  return (
    <div className="za-page" data-testid="claude-v4-screen">
      <div data-tour="claude-privacy">
        <ClaudePrivacyV4Card
          initialStatus={initialTelemetryStatus}
          onToast={onToast}
          getExplainProps={resolvedExplainProps}
        />
      </div>

      <div data-tour="claude-profiles">
        <ProfilesSection
          currentIp={currentIp}
          currentCountry={currentCountry}
          hideIpMode={hideIpMode}
          routesSnapshot={routesSnapshot}
          refreshTrigger={refreshTrigger}
          visible={visible}
          onRoutesUpdated={onRoutesUpdated}
          onProfileSwitched={onProfileSwitched}
          onToast={onToast}
          getExplainProps={resolvedExplainProps}
        />
      </div>
    </div>
  );
}
