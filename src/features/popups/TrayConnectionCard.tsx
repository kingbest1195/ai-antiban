import { tunnel as copy } from "../../shared/copy/ru";
import { Button, cx } from "../../ui";
import type { CoreTunnelMode, TunnelStatusDto } from "../../types/tunnel";
import { TunnelChannelPill } from "../tunnel";
import type { TunnelOsPlatform } from "../tunnel/TunnelModeSelector";
import { detectTunnelPlatform } from "../tunnel/tunnelHelpers";
import type { TrayConnectionMeta } from "./trayQuotaModel";

export interface TrayConnectionCardProps {
  meta: TrayConnectionMeta;
  tunnelStatus: TunnelStatusDto | null;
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
  osPlatform = detectTunnelPlatform(),
  busy,
  onToggleTunnel,
  onSetTunnelMode,
  onOpenConnect,
}: TrayConnectionCardProps) {
  const isRunning = tunnelStatus?.state === "running";
  const fullModeGated = osPlatform === "macos" && !(tunnelStatus?.tun_available ?? false);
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
                {meta.title}
              </span>
              {isRunning ? (
                <span className="zp-tray__channel" data-testid="tray-tunnel-channel">
                  <TunnelChannelPill status={tunnelStatus} testId="tray-tunnel-channel-pill" />
                </span>
              ) : (
                <span className="zp-conn__status">{meta.statusText}</span>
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
