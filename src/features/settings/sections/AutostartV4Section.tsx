import type { AutostartStatus, CoworkGuardStatus } from "../../../types";
import type { ShowToast } from "../../../shared/hooks";
import { Badge, Banner, Mono, Row, Rows, Switch } from "../../../ui";
import { settings as copy } from "../../../shared/copy/ru";
import { ClaudeAutostartBlock } from "./ClaudeAutostartBlock";
import { StartupProofBlock } from "./StartupProofBlock";

const DMG_OR_TRANSLOCATION_RE = /\/Volumes\/|\/AppTranslocation\//i;
const TECH_JARGON_RE = /SMAppService/i;

function resolveAutostartIssue(status: AutostartStatus | null): { title: string; text: string } | null {
  if (!status) return null;
  const cleanDetail = status.detail && !TECH_JARGON_RE.test(status.detail) ? status.detail : undefined;
  if (status.requires_approval) {
    return {
      title: copy.autostart.approvalTitle,
      text: cleanDetail || copy.autostart.approvalText,
    };
  }
  if (DMG_OR_TRANSLOCATION_RE.test(`${status.target} ${status.detail ?? ""}`)) {
    return {
      title: copy.autostart.dmgTitle,
      text: cleanDetail || copy.autostart.dmgText,
    };
  }
  if (!status.supported || (status.enabled && !status.active_in_os)) {
    return {
      title: copy.autostart.error,
      text: cleanDetail || copy.autostart.errorText,
    };
  }
  return null;
}

export interface AutostartV4SectionProps {
  autostartStatus: AutostartStatus | null;
  autostartBusy: boolean;
  onToggleAutostart: () => void;
  coworkStatus?: CoworkGuardStatus | null;
  coworkBusy?: boolean;
  onRefreshCoworkGuard?: () => void;
  onToast?: ShowToast;
}

/** Секция «Автозапуск»: переключатель входа в систему, порядок запуска и обнаруженные ИИ-процессы. */
export function AutostartV4Section({
  autostartStatus,
  autostartBusy,
  onToggleAutostart,
  coworkStatus = null,
  coworkBusy = false,
  onRefreshCoworkGuard,
  onToast,
}: AutostartV4SectionProps) {
  const autostartIssue = resolveAutostartIssue(autostartStatus);
  const zastavaAutostartEnabled = Boolean(autostartStatus?.active_in_os ?? autostartStatus?.enabled);
  const detectedApps = coworkStatus?.detected_ai_apps ?? [];

  return (
    <section className="za-settings-group">
      <h2 className="zs-overline">{copy.autostart.section}</h2>
      <div className="zs-card">
        <Rows>
          <Row
            icon="power"
            title={copy.autostart.title}
            sub={
              (autostartStatus?.active_in_os ?? autostartStatus?.enabled)
                ? copy.autostart.subOn
                : copy.autostart.subOff
            }
            trail={
              <Switch
                checked={Boolean(autostartStatus?.active_in_os ?? autostartStatus?.enabled)}
                disabled={autostartBusy || (autostartStatus !== null && !autostartStatus.supported)}
                onChange={onToggleAutostart}
                aria-label={copy.autostart.label}
              />
            }
          />
        </Rows>

        {autostartIssue && (
          <Banner tone="warn" className="zs-settings__result" title={autostartIssue.title}>
            {autostartIssue.text}
          </Banner>
        )}

        <StartupProofBlock
          onToast={onToast}
          onRecheckExtra={onRefreshCoworkGuard}
          recheckBusy={coworkBusy}
        />

        <ClaudeAutostartBlock
          zastavaAutostartEnabled={zastavaAutostartEnabled}
          onToast={onToast}
        />

        {detectedApps.length > 0 && (
          <div className="zs-settings__detected">
            <p className="zs-settings__sub">{copy.coworkGuard.macosDetectedTitle}</p>
            <Rows>
              {detectedApps.map((item) => (
                <Row
                  key={`${item.kind}:${item.name}:${item.detail}`}
                  icon="shield"
                  title={item.name}
                  sub={
                    <Mono className="zs-settings__path" title={item.detail}>
                      {item.detail}
                    </Mono>
                  }
                  trail={<Badge tone="info">{item.kind === "process" ? "Процесс" : "Автозапуск"}</Badge>}
                />
              ))}
            </Rows>
          </div>
        )}
      </div>
    </section>
  );
}
