import { useId, useState, type ReactNode } from "react";
import { tunnel as copy } from "../../shared/copy/ru";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { CoreTunnelTransportMode } from "../../types/tunnel";
import { Badge, Button, Collapse, Icon, Segmented } from "../../ui";
import type { SegmentedOption } from "../../ui";
import type { ExplainTargetProps } from "../mascot";
import { isApplicationsGateReason, type TunnelOsPlatform } from "./TunnelModeSelector";
import { detectTunnelPlatform } from "./tunnelHelpers";

const TRANSPORT_OPTIONS: SegmentedOption<CoreTunnelTransportMode>[] = [
  { value: "auto", label: copy.transport.options.auto, explainKey: "tunnelTransport" },
  { value: "pac_compat", label: copy.transport.options.pac_compat, explainKey: "tunnelTransport" },
];

export interface TunnelTransportBoxProps {
  transportMode: CoreTunnelTransportMode;
  tunAvailable: boolean;
  tunElevated?: boolean;
  signingGateReason?: string | null;
  platform?: TunnelOsPlatform;
  osPlatform?: TunnelOsPlatform;
  resetting: boolean;
  onChangeTransport: (next: CoreTunnelTransportMode) => void;
  onResetConnections: () => void;
  supportDisclosure: ReactNode;
  children?: ReactNode;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

/** Технические настройки подключения под спойлером «Для опытных» (закрыт по умолчанию). */
export function TunnelTransportBox({
  transportMode,
  tunAvailable,
  tunElevated = false,
  signingGateReason = null,
  platform,
  osPlatform: osPlatformProp,
  resetting,
  onChangeTransport,
  onResetConnections,
  supportDisclosure,
  children,
  getExplainProps,
}: TunnelTransportBoxProps) {
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const advancedPanelId = useId();
  const osPlatform = osPlatformProp ?? platform ?? detectTunnelPlatform();

  const systemBadgeLabel =
    osPlatform === "macos"
      ? tunElevated
        ? copy.systemTunnel.macBadgeActive
        : copy.systemTunnel.macBadgeAvailable
      : tunElevated
        ? copy.systemTunnel.badgeElevated
        : copy.systemTunnel.badgeAvailable;

  const transportNote =
    transportMode === "pac_compat"
      ? copy.transport.compatActiveNote
      : osPlatform === "macos"
        ? tunAvailable
          ? copy.systemTunnel.macApprovalHint
          : isApplicationsGateReason(signingGateReason)
            ? copy.systemTunnel.macGateApplicationsHint
            : copy.systemTunnel.macGateSigningHint
        : tunAvailable
          ? tunElevated
            ? copy.transport.tunAvailableNote
            : osPlatform === "windows"
              ? copy.systemTunnel.uacHint
              : copy.transport.tunAvailableNote
          : copy.transport.localGatewayNote;

  const resetExplainAttrs = getExplainProps
    ? getExplainProps("tunnelReset")
    : { "data-explain": "tunnelReset" as const };
  const systemExplainAttrs = getExplainProps
    ? getExplainProps("tunnelSystem")
    : { "data-explain": "tunnelSystem" as const };

  return (
    <div className="zt-advanced">
      <button
        type="button"
        className="za-disclosure zt-advanced__toggle"
        aria-expanded={advancedOpen}
        aria-controls={advancedPanelId}
        onClick={() => setAdvancedOpen((prev) => !prev)}
        data-testid="core-tunnel-advanced-toggle"
      >
        <Icon name="chev" size={14} />
        <span>{copy.transport.advancedToggle}</span>
      </button>

      <Collapse open={advancedOpen} id={advancedPanelId}>
        <div className="zt-transport" data-testid="core-tunnel-advanced-panel">
          <div className="zt-transport__row">
            <div className="zt-transport__title-group">
              <span className="zs-row__title">{copy.transport.label}</span>
              {tunAvailable && (
                <Badge
                  tone={tunElevated ? "ok" : "info"}
                  icon="shield"
                  data-testid="core-tunnel-system-tun-badge"
                  {...systemExplainAttrs}
                >
                  {systemBadgeLabel}
                </Badge>
              )}
            </div>
            <Segmented<CoreTunnelTransportMode>
              aria-label={copy.transport.label}
              className="zt-transport__seg"
              options={TRANSPORT_OPTIONS}
              value={transportMode}
              onChange={onChangeTransport}
              getExplainProps={getExplainProps}
            />
          </div>
          <p className="zt-transport__note" data-testid="core-tunnel-transport-note">
            {transportNote}
          </p>
          {children}
          <div className="zt-transport__footer">
            <Button
              size="sm"
              variant="quiet"
              icon="refresh"
              disabled={resetting}
              onClick={onResetConnections}
              {...resetExplainAttrs}
            >
              {resetting
                ? copy.transport.resettingConnections
                : copy.transport.resetConnections}
            </Button>
            {supportDisclosure}
          </div>
        </div>
      </Collapse>
    </div>
  );
}
