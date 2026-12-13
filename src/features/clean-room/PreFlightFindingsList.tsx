import type { CleanRoomFinding, CleanRoomFixAction } from "../../types";
import { Badge, Button, ExpandRow, Rows } from "../../ui";
import type { BadgeTone } from "../../ui";
import { cleanRoom as copy } from "../../shared/copy/ru/cleanRoom";
import { maskIpsInText } from "../../shared/lib/format";

const SEVERITY_TONE: Record<CleanRoomFinding["severity"], BadgeTone> = {
  critical: "danger",
  warning: "warn",
  ok: "ok",
};

function fixButtonLabel(action: CleanRoomFixAction): string {
  switch (action.kind) {
    case "clean_app_cache":
      return copy.audit.fix.cleanCache(action.provider);
    case "sync_os_timezone":
      return copy.audit.fix.syncTz(action.target_iana);
    case "switch_route_or_vpn":
      return copy.audit.fix.switchRoute;
    case "close_running_app":
      return copy.audit.fix.closeApp(action.process_name);
    case "acknowledge_sandbox_isolation":
      return copy.audit.fix.ackIsolation;
  }
}

export interface PreFlightFindingsListProps {
  findings: readonly CleanRoomFinding[];
  ready: boolean;
  hideIpMode: boolean;
  fixingId: string | null;
  detailsOpen: boolean;
  onToggleDetails: () => void;
  onFix: (finding: CleanRoomFinding) => void;
}

/** Возвращает список замечаний pre-flight аудита «Чистой комнаты» (сворачивается при зелёном статусе). */
export function renderPreFlightFindings({
  findings,
  ready,
  hideIpMode,
  fixingId,
  detailsOpen,
  onToggleDetails,
  onFix,
}: PreFlightFindingsListProps) {
  if (findings.length === 0) return null;

  const renderList = (showPaths: boolean) => (
    <ul className="cr-findings">
      {findings.map((finding) => {
        const isBenignBrowserNote =
          finding.severity !== "critical" &&
          (finding.id === "personal_browsers_present" ||
            finding.id === "personal_browser_profiles" ||
            finding.fix_action?.kind === "acknowledge_sandbox_isolation");
        if (isBenignBrowserNote) {
          return (
            <li key={finding.id} className="cr-finding cr-finding--info">
              <div className="cr-row-between">
                <p className="cr-finding__title">{maskIpsInText(finding.title, hideIpMode)}</p>
                <Badge tone="info" icon="info">
                  {copy.audit.severity.info}
                </Badge>
              </div>
              <p className="cr-finding__detail">{copy.audit.personalBrowserNote}</p>
            </li>
          );
        }
        return (
          <li key={finding.id} className={`cr-finding cr-finding--${finding.severity}`}>
            <div className="cr-row-between">
              <p className="cr-finding__title">{maskIpsInText(finding.title, hideIpMode)}</p>
              <Badge
                tone={SEVERITY_TONE[finding.severity]}
                icon={finding.severity === "ok" ? "check" : "alert"}
              >
                {copy.audit.severity[finding.severity]}
              </Badge>
            </div>
            <p className="cr-finding__detail">{maskIpsInText(finding.detail, hideIpMode)}</p>
            {showPaths && finding.path_hint && (
              <span className="cr-finding__path">{finding.path_hint}</span>
            )}
            {finding.fix_action && (
              <div>
                <Button
                  size="sm"
                  variant={finding.severity === "critical" ? "danger" : "secondary"}
                  disabled={fixingId !== null}
                  onClick={() => onFix(finding)}
                >
                  {fixingId === finding.id ? copy.audit.fix.fixing : fixButtonLabel(finding.fix_action)}
                </Button>
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );

  if (ready) {
    return (
      <Rows className="cr-findings-collapse">
        <ExpandRow
          icon="info"
          title={copy.audit.detailsTitle(findings.length)}
          sub={copy.audit.detailsSub}
          open={detailsOpen}
          onToggle={onToggleDetails}
        >
          {renderList(true)}
        </ExpandRow>
      </Rows>
    );
  }

  return renderList(false);
}
