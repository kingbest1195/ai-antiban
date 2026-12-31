import { useState } from "react";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ShowToast } from "../../shared/hooks";
import { Banner, Button } from "../../ui";
import type { TunnelStatusDto } from "../../types/tunnel";
import { openOsNetworkSettings, type OsNetworkSettingsPane } from "../../utils/api/sysproxy";
import type { ExplainTargetProps } from "../mascot";
import {
  formatThirdPartyVpnBlockingMessage,
  humanizeTunnelError,
  isPacketTunnelStatus1Error,
  isTunnelApprovalRequired,
  isTunnelSystemDegraded,
  parseThirdPartyVpnBlockingError,
} from "./tunnelHelpers";
import type { TunnelOsPlatform } from "./TunnelModeSelector";

export interface TunnelStatusBannersProps {
  status: TunnelStatusDto;
  osPlatform: TunnelOsPlatform;
  thirdPartyVpnConflict?: string | null;
  retrying: boolean;
  onRetryTunnel: () => void;
  onToast?: ShowToast;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

/** Компактные предупреждения в DS v4 для деградированного системного туннеля и конфликта со сторонним VPN. */
export function TunnelStatusBanners({
  status,
  osPlatform,
  thirdPartyVpnConflict,
  retrying,
  onRetryTunnel,
  onToast,
  getExplainProps,
}: TunnelStatusBannersProps) {
  const explainAttrs = (key: ExplainKey) =>
    getExplainProps ? getExplainProps(key) : { "data-explain": key };
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const isMacos = osPlatform === "macos";
  const isWindows = osPlatform === "windows";
  const systemDegraded = isTunnelSystemDegraded(status);
  const approvalRequired = systemDegraded && isTunnelApprovalRequired(status.last_error);
  const waitingForSysext = isMacos && approvalRequired && status.macos_sysext_enabled === false;
  const rawConflict =
    status.tunnel_mode === "full_vpn_except_ru"
      ? (status.third_party_vpn_conflict ?? thirdPartyVpnConflict)?.trim() || null
      : null;
  const blockingVpnFromError = parseThirdPartyVpnBlockingError(status.last_error);
  const hasStatus1Error = isPacketTunnelStatus1Error(status.last_error);
  const conflictName = rawConflict || blockingVpnFromError;
  const showConflictBanner = Boolean(
    conflictName || (status.tunnel_mode === "full_vpn_except_ru" && hasStatus1Error),
  );
  const hasOsSettingsAction = isMacos;
  const hasVpnSettingsAction = isMacos || isWindows;
  const sysextEnabledWithVpnBlocking =
    status.macos_sysext_enabled === true &&
    !approvalRequired &&
    Boolean(
      blockingVpnFromError || (status.tunnel_mode === "full_vpn_except_ru" && hasStatus1Error),
    );
  const showOsSettingsButton = hasOsSettingsAction && !sysextEnabledWithVpnBlocking;

  if (!systemDegraded && !showConflictBanner) {
    return null;
  }

  const handleOpenOsSettings = async (pane: OsNetworkSettingsPane) => {
    setSettingsError(null);
    const settingsTitle = isWindows
      ? "Настройки Windows"
      : isMacos
        ? "Настройки macOS"
        : "Настройки сети";
    const fallbackMsg = isWindows
      ? "Не удалось открыть Настройки Windows."
      : isMacos
        ? "Не удалось открыть Настройки macOS."
        : "Не удалось открыть настройки сети.";
    try {
      await openOsNetworkSettings(pane);
    } catch (err) {
      const msg = humanizeTunnelError(err, fallbackMsg, osPlatform);
      setSettingsError(msg);
      onToast?.(settingsTitle, msg, "error");
    }
  };

  const needsElevationRetry =
    isWindows &&
    !status.tun_elevated &&
    Boolean(
      !status.last_error?.trim() ||
        /UAC|elevation|elevate|WinTun|TUN-адаптер|helper/i.test(status.last_error),
    );
  const retryLabel = retrying
    ? "Запускаем…"
    : needsElevationRetry
      ? "Повторить (с правами)"
      : "Повторить";
  const conflictTitle = conflictName
    ? `Активен ${conflictName}`
    : "Сторонний VPN мешает системному туннелю";
  const conflictBody =
    blockingVpnFromError || hasStatus1Error
      ? formatThirdPartyVpnBlockingMessage(conflictName, osPlatform)
      : `Активен ${conflictName} — он перехватывает системный трафик. Отключите его, чтобы Застава покрыла весь интернет без конфликта.`;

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
                {showOsSettingsButton && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleOpenOsSettings("extensions")}
                    data-testid="core-tunnel-open-os-settings-btn"
                    {...explainAttrs("tunnelOsSettings")}
                  >
                    {approvalRequired ? "Открыть настройки macOS" : "Разрешить в Настройках macOS"}
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="primary"
                  disabled={retrying}
                  onClick={onRetryTunnel}
                  data-testid="core-tunnel-retry-btn"
                  {...explainAttrs("tunnelSystem")}
                >
                  {retryLabel}
                </Button>
              </div>
            }
          >
            <p className="zt-banner-text">
              ИИ-приложения защищены через локальный шлюз, но обычные сайты и проверка IP в браузере идут напрямую, пока системный туннель не активен.
            </p>
            {approvalRequired && hasOsSettingsAction && (
              <ol className="zt-sysext-steps" data-testid="core-tunnel-sysext-steps">
                <li>
                  Нажмите <strong>«Открыть настройки macOS»</strong>
                </li>
                <li>
                  Пролистайте вниз до <strong>«Сетевые расширения»</strong> и нажмите{" "}
                  <code className="zt-sysext-info">ⓘ</code>
                </li>
                <li>
                  Включите тумблер <strong>Zastava</strong> — Застава подключится автоматически
                </li>
              </ol>
            )}
            {waitingForSysext && (
              <div className="zt-sysext-wait" role="status" data-testid="core-tunnel-sysext-waiting">
                <span className="za-dot za-dot--warn za-dot--live" aria-hidden="true" />
                <span>Ждём включения тумблера в Настройках macOS…</span>
              </div>
            )}
          </Banner>
        </div>
      )}

      {showConflictBanner && (
        <div data-testid="core-tunnel-vpn-conflict-banner">
          <Banner
            tone="warn"
            icon="alert"
            title={conflictTitle}
            action={
              hasVpnSettingsAction ? (
                <div className="zt-banner-actions">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleOpenOsSettings("vpn")}
                    data-testid="core-tunnel-open-vpn-settings-btn"
                    {...explainAttrs("tunnelVpnSettings")}
                  >
                    {isWindows ? "Открыть VPN в Windows" : "Открыть VPN в macOS"}
                  </Button>
                </div>
              ) : undefined
            }
          >
            {conflictBody}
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
