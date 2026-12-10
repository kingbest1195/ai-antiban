import { Banner, Button } from "../../ui";
import { settings as copy } from "../../shared/copy/ru";
import type { ClaudeAutostartStatus } from "../../utils/api/autostart";

const t = copy.claudeAutostart;

export interface PreFlightClaudeAutostartBannerProps {
  status: ClaudeAutostartStatus | null;
  dismissed: boolean;
  busy: boolean;
  onDisable: () => void;
  onOpenOsSettings: () => void;
  onDismiss: () => void;
}

/** Мягкое предупреждение PreFlight (F3) только для цели Claude; никогда не блокирует `green_light`. */
export function PreFlightClaudeAutostartBanner({
  status,
  dismissed,
  busy,
  onDisable,
  onOpenOsSettings,
  onDismiss,
}: PreFlightClaudeAutostartBannerProps) {
  if (!status || !status.installed || dismissed) return null;
  if (status.startup_proof === "after_protection") return null;

  if (status.platform === "windows" && status.enabled === true) {
    const canOneClick = status.can_disable_one_click && !status.policy_locked;
    return (
      <div className="zs-preflight__banner" data-testid="preflight-claude-autostart">
        <Banner tone="warn" title={t.windowsWarnTitle} role="status">
          <p className="zs-preflight__hint">
            {status.policy_locked ? t.windowsPolicyText : status.detail || t.windowsWarnText}
          </p>
          <div className="zs-settings__form">
            {canOneClick && (
              <Button variant="primary" size="sm" disabled={busy} onClick={onDisable}>
                {busy ? t.disablingAction : t.disableAction}
              </Button>
            )}
            <Button variant="secondary" size="sm" disabled={busy} onClick={onOpenOsSettings}>
              {t.openOsAction}
            </Button>
            <Button variant="quiet" size="sm" disabled={busy} onClick={onDismiss}>
              {t.ignoreAction}
            </Button>
          </div>
        </Banner>
      </div>
    );
  }

  if (status.platform === "macos" && status.startup_proof === "before_protection") {
    return (
      <div className="zs-preflight__banner" data-testid="preflight-claude-autostart">
        <Banner tone="warn" title={t.macosBeforeTitle} role="status">
          <p className="zs-preflight__hint">{t.macosBeforeText}</p>
          <div className="zs-settings__form">
            <Button variant="secondary" size="sm" disabled={busy} onClick={onOpenOsSettings}>
              {t.openMacOsAction}
            </Button>
            <Button variant="quiet" size="sm" disabled={busy} onClick={onDismiss}>
              {t.ignoreAction}
            </Button>
          </div>
        </Banner>
      </div>
    );
  }

  return null;
}
