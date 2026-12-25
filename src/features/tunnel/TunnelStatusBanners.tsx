import { useState } from "react";
import type { ShowToast } from "../../shared/hooks";
import { Banner, Button } from "../../ui";
import type { TunnelStatusDto } from "../../types/tunnel";
import { openOsNetworkSettings, type OsNetworkSettingsPane } from "../../utils/api/sysproxy";
import { humanizeTunnelError, isTunnelSystemDegraded } from "./tunnelHelpers";
import type { TunnelOsPlatform } from "./TunnelModeSelector";

export interface TunnelStatusBannersProps {
  status: TunnelStatusDto;
  osPlatform: TunnelOsPlatform;
  thirdPartyVpnConflict?: string | null;
  retrying: boolean;
  onRetryTunnel: () => void;
  onToast?: ShowToast;
}

/** Компактные предупреждения в DS v4 для деградированного системного туннеля и конфликта со сторонним VPN. */
export function TunnelStatusBanners({
  status,
  osPlatform,
  thirdPartyVpnConflict,
  retrying,
  onRetryTunnel,
  onToast,
}: TunnelStatusBannersProps) {
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const systemDegraded = isTunnelSystemDegraded(status);
  const rawConflict =
    status.tunnel_mode === "full_vpn_except_ru"
      ? (status.third_party_vpn_conflict ?? thirdPartyVpnConflict)?.trim() || null
      : null;
  const hasOsSettingsAction = osPlatform === "macos";

  if (!systemDegraded && !rawConflict) {
    return null;
  }

  const handleOpenOsSettings = async (pane: OsNetworkSettingsPane) => {
    setSettingsError(null);
    try {
      await openOsNetworkSettings(pane);
    } catch (err) {
      const msg = humanizeTunnelError(err, "Не удалось открыть Настройки macOS.");
      setSettingsError(msg);
      onToast?.("Настройки macOS", msg, "error");
    }
  };

  return (
    <div className="zt-status-banners">
      {systemDegraded && (
        <div data-testid="core-tunnel-degraded-banner">
          <Banner
            tone="warn"
            icon="alert"
            title="Только ИИ · системный туннель не активен"
            action={
              <div className="zt-banner-actions">
                {hasOsSettingsAction && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleOpenOsSettings("extensions")}
                    data-testid="core-tunnel-open-os-settings-btn"
                  >
                    Разрешить в Настройках macOS
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="primary"
                  disabled={retrying}
                  onClick={onRetryTunnel}
                  data-testid="core-tunnel-retry-btn"
                >
                  {retrying ? "Запускаем…" : "Повторить"}
                </Button>
              </div>
            }
          >
            ИИ-приложения и браузеры защищены через локальный шлюз, но системный туннель для всего интернета ещё не активен.
          </Banner>
        </div>
      )}

      {rawConflict && (
        <div data-testid="core-tunnel-vpn-conflict-banner">
          <Banner
            tone="warn"
            icon="alert"
            title={`Активен ${rawConflict}`}
            action={
              hasOsSettingsAction ? (
                <div className="zt-banner-actions">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleOpenOsSettings("vpn")}
                    data-testid="core-tunnel-open-vpn-settings-btn"
                  >
                    Открыть VPN в macOS
                  </Button>
                </div>
              ) : undefined
            }
          >
            {`Активен ${rawConflict} — он перехватывает системный трафик. Отключите его, чтобы Застава покрыла весь интернет без конфликта.`}
          </Banner>
        </div>
      )}

      {settingsError && (
        <p className="zt-error" role="alert" data-testid="core-tunnel-os-settings-error">
          {settingsError}
        </p>
      )}
    </div>
  );
}
