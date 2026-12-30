import { tunnel as copy } from "../../shared/copy/ru";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { CoreTunnelMode } from "../../types/tunnel";
import { Badge, Banner, cx } from "../../ui";
import type { ExplainTargetProps } from "../mascot";
import { detectTunnelPlatform } from "./tunnelHelpers";

export type TunnelOsPlatform = "macos" | "windows" | "other";

const MODE_ORDER: CoreTunnelMode[] = ["smart_ai_tunnel", "full_vpn_except_ru"];

const MODE_EXPLAIN_KEY: Record<CoreTunnelMode, ExplainKey> = {
  smart_ai_tunnel: "tunnelModeSmart",
  full_vpn_except_ru: "tunnelModeFull",
};

export function isApplicationsGateReason(reason?: string | null): boolean {
  if (!reason) return false;
  return /переместите.*(?:программы|\/applications(?:$|[\s),.!?:;]))|папку\s*«программы»|\b(?:move|need|not\s+in)\b[^.\n]*\/applications(?:$|[\s),.!?:;])/i.test(
    reason,
  );
}

export interface TunnelModeSelectorProps {
  value: CoreTunnelMode;
  disabled: boolean;
  isRunning?: boolean;
  tunAvailable?: boolean;
  proxyOnlyGated?: boolean;
  systemDegraded?: boolean;
  osPlatform?: TunnelOsPlatform;
  signingGateReason?: string | null;
  onSelect: (mode: CoreTunnelMode) => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

/** Переключатель режима покрытия трафика простым человеческим языком. */
export function TunnelModeSelector({
  value,
  disabled,
  isRunning = false,
  tunAvailable = false,
  proxyOnlyGated = false,
  systemDegraded = false,
  osPlatform = detectTunnelPlatform(),
  signingGateReason = null,
  onSelect,
  getExplainProps,
}: TunnelModeSelectorProps) {
  const osGate = osPlatform === "macos" && !tunAvailable;
  const fullModeGated = proxyOnlyGated || osGate;
  const applicationsGate = isApplicationsGateReason(signingGateReason);
  const fullModePreHint =
    !fullModeGated && value === "full_vpn_except_ru" && !isRunning
      ? osPlatform === "windows"
        ? "Перед стартом выключите Happ / Amnezia / V2Box. Windows спросит права администратора (UAC) для WinTun — это штатно."
        : osPlatform === "macos"
          ? "Перед стартом выключите Happ / Amnezia / V2Box. macOS один раз попросит разрешить «Сетевое расширение» — это штатно."
          : null
      : null;

  return (
    <div>
      <span className="zt-section-label">{copy.modesLabel}</span>
      <div className="zt-modes" role="radiogroup" aria-label={copy.modesLabel}>
        {MODE_ORDER.map((modeKey) => {
          const isGated = fullModeGated && modeKey === "full_vpn_except_ru";
          const checked = fullModeGated
            ? modeKey === "smart_ai_tunnel"
            : value === modeKey;
          const modeCopy = copy.modes[modeKey];
          const explainKey = MODE_EXPLAIN_KEY[modeKey];
          const explainAttrs = getExplainProps
            ? getExplainProps(explainKey)
            : { "data-explain": explainKey };
          const defaultBadge = "badge" in modeCopy ? modeCopy.badge : null;
          const gateBadge = proxyOnlyGated
            ? copy.modes.gate.badgeProxyOnly
            : applicationsGate
              ? copy.modes.gate.badgeApplications
              : copy.modes.gate.badgeSigning;
          const description = isGated
            ? proxyOnlyGated
              ? copy.modes.gate.noteProxyOnly
              : applicationsGate
                ? copy.modes.gate.noteApplications
                : copy.modes.gate.noteSigning
            : modeCopy.description;

          return (
            <button
              key={modeKey}
              type="button"
              role="radio"
              aria-checked={checked}
              aria-disabled={isGated ? "true" : undefined}
              disabled={disabled || isGated}
              className={cx("zt-mode", isGated && "zt-mode--gated")}
              data-tunnel-mode={modeKey}
              onClick={() => {
                if (!isGated) onSelect(modeKey);
              }}
              {...explainAttrs}
            >
              <span className="zt-mode__head">
                <span className="zt-mode__radio" aria-hidden="true" />
                <span className="zt-mode__title">{modeCopy.title}</span>
                {isGated ? (
                  <Badge
                    tone="neutral"
                    className="zt-mode__badge zt-mode__badge--gate"
                    data-testid="tunnel-mode-gate-badge"
                  >
                    {gateBadge}
                  </Badge>
                ) : systemDegraded && modeKey === "full_vpn_except_ru" ? (
                  <Badge
                    tone="warn"
                    className="zt-mode__badge"
                    data-testid="tunnel-mode-degraded-badge"
                  >
                    Только ИИ
                  </Badge>
                ) : (
                  defaultBadge && (
                    <Badge tone="ok" className="zt-mode__badge">
                      {defaultBadge}
                    </Badge>
                  )
                )}
              </span>
              <span className="zt-mode__desc">{description}</span>
            </button>
          );
        })}
      </div>
      {proxyOnlyGated && (
        <div className="zt-mode-gate-banner" data-testid="tunnel-mode-proxy-only-banner">
          <Banner tone="info" title={copy.modes.gate.proxyOnlyBannerTitle}>
            {copy.modes.gate.proxyOnlyBannerBody}
          </Banner>
        </div>
      )}
      {fullModePreHint && (
        <p
          className="zt-failover-desc"
          role="note"
          data-testid="tunnel-mode-full-hint"
          style={{ marginTop: 8 }}
        >
          {fullModePreHint}
        </p>
      )}
    </div>
  );
}
