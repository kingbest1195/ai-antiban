import { tunnel as copy } from "../../shared/copy/ru";
import { Button, Flag, Icon, cx } from "../../ui";
import type { CoreTunnelMode, TunnelStatusDto } from "../../types/tunnel";
import { TunnelChannelPill } from "../tunnel";
import type { TunnelOsPlatform } from "../tunnel/TunnelModeSelector";
import {
  detectTunnelPlatform,
  formatThirdPartyVpnBlockingMessage,
  isPacketTunnelStatus1Error,
  isTunnelSystemDegraded,
  parseThirdPartyVpnBlockingError,
} from "../tunnel/tunnelHelpers";
import type { TrayConnectionMeta } from "./trayQuotaModel";

export interface TrayConnectionCardProps {
  meta: TrayConnectionMeta;
  tunnelStatus: TunnelStatusDto | null;
  thirdPartyVpnConflict?: string | null;
  osPlatform?: TunnelOsPlatform;
  busy: boolean;
  onToggleTunnel: () => void;
  onSetTunnelMode: (mode: CoreTunnelMode) => void;
  onOpenConnect: () => void;
}

/** Компактная живая мини-карточка «Подключение» в верхней части поповера трея. */
export function TrayConnectionCard({
  meta,
  tunnelStatus,
  thirdPartyVpnConflict = null,
  osPlatform = detectTunnelPlatform(),
  busy,
  onToggleTunnel,
  onSetTunnelMode,
  onOpenConnect,
}: TrayConnectionCardProps) {
  const isRunning = tunnelStatus?.state === "running";
  const isDegraded = isTunnelSystemDegraded(tunnelStatus);
  const fullModeGated = osPlatform === "macos" && !(tunnelStatus?.tun_available ?? false);
  const rawConflict =
    tunnelStatus?.tunnel_mode === "full_vpn_except_ru"
      ? (tunnelStatus.third_party_vpn_conflict ?? thirdPartyVpnConflict)?.trim() || null
      : null;
  const blockingVpnFromError = parseThirdPartyVpnBlockingError(tunnelStatus?.last_error);
  const hasStatus1Error = isPacketTunnelStatus1Error(tunnelStatus?.last_error);
  const vpnConflict = rawConflict || blockingVpnFromError;
  const showVpnConflict = Boolean(
    vpnConflict || (tunnelStatus?.tunnel_mode === "full_vpn_except_ru" && hasStatus1Error),
  );
  const vpnConflictText =
    blockingVpnFromError || hasStatus1Error
      ? formatThirdPartyVpnBlockingMessage(vpnConflict, osPlatform)
      : `Активен ${vpnConflict} — он перехватывает системный трафик. Отключите его, чтобы Застава покрыла весь интернет без конфликта.`;
  const dotClass = cx(
    "za-dot",
    meta.dotTone === "ok" && "za-dot--ok",
    meta.dotTone === "warn" && "za-dot--warn",
    meta.dotTone === "danger" && "za-dot--danger",
    meta.dotTone === "muted" && "za-dot--muted",
    meta.pulse && "za-dot--live",
  );

  return (
    <div className="zp-conn" data-testid="tray-connection-card">
      {meta.hasProfile ? (
        <>
          <div className="zp-conn__top">
            <span className={dotClass} aria-hidden="true" />
            <div className="zp-conn__info">
              <span className="zp-conn__name" title={meta.title}>
                {meta.countryCode && <Flag code={meta.countryCode} size={14} className="zp-conn__flag" />}
                <span>{meta.title}</span>
              </span>
              {isRunning && !isDegraded ? (
                <span className="zp-tray__channel" data-testid="tray-tunnel-channel">
                  <TunnelChannelPill status={tunnelStatus} testId="tray-tunnel-channel-pill" />
                </span>
              ) : (
                <span
                  className={cx("zp-conn__status", isDegraded && "zp-conn__status--warn")}
                  data-testid={isDegraded ? "tray-tunnel-degraded-label" : undefined}
                >
                  {meta.statusText}
                </span>
              )}
            </div>
            <Button
              size="sm"
              variant={meta.isRunning || meta.isStarting ? "secondary" : "primary"}
              className="zp-conn__btn"
              disabled={busy || meta.isStarting}
              onClick={onToggleTunnel}
              data-testid="tray-tunnel-toggle"
            >
              {meta.actionLabel}
            </Button>
          </div>
          <div className="zp-conn__seg" role="radiogroup" aria-label="Режим подключения">
            {(
              [
                { value: "smart_ai_tunnel", label: "Только ИИ" },
                { value: "full_vpn_except_ru", label: "Весь интернет" },
              ] as const
            ).map((opt) => {
              const isGated = fullModeGated && opt.value === "full_vpn_except_ru";
              const active = fullModeGated ? opt.value === "smart_ai_tunnel" : meta.mode === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  aria-disabled={isGated ? "true" : undefined}
                  disabled={busy || isGated}
                  title={isGated ? copy.modes.gate.trayTooltip : undefined}
                  className={cx("zp-conn__opt", active && "zp-conn__opt--active", isGated && "zp-conn__opt--gated")}
                  onClick={() => {
                    if (!isGated) onSetTunnelMode(opt.value);
                  }}
                  data-testid={`tray-tunnel-mode-${opt.value}`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
          {showVpnConflict && (
            <div
              className="zp-conn__warn"
              role="status"
              data-testid="tray-vpn-conflict-banner"
            >
              <Icon name="alert" size={14} />
              <span>{vpnConflictText}</span>
            </div>
          )}
        </>
      ) : (
        <div className="zp-conn__top">
          <span className={dotClass} aria-hidden="true" />
          <div className="zp-conn__info">
            <span className="zp-conn__title">Подключение</span>
            <span className="zp-conn__mode">{meta.fallbackLabel}</span>
          </div>
          <button
            type="button"
            className="zp-conn__link"
            data-testid="tray-connect-configure"
            onClick={onOpenConnect}
          >
            Настроить
          </button>
        </div>
      )}
    </div>
  );
}
