import type { ProActivationResult } from "../../utils/api";
import { Badge, Banner, Button } from "../../ui";
import type { ConnectInputKind } from "./keyInputDetection";

export interface KeyInputSmartHintProps {
  inputKind: ConnectInputKind;
  proActivation?: ProActivationResult | null;
  switchingToUserVpn?: boolean;
  onSwitchToUserVpn?: () => void;
}

/**
 * Встроенная подсказка и статус под полем ввода ключа/кода:
 * - подсказка для `/sub/` / `vless://` / `vmess://` с возможностью работать через Заставу напрямую или поверх своего VPN
 * - бейдж кода настройки `ZSTV-XXXX-XXXX`
 * - бейдж активации `zastava://pro/...` / `ZSTV-PRO-XXXX-XXXX` и статус активного Pro
 */
export function KeyInputSmartHint({
  inputKind,
  proActivation = null,
  switchingToUserVpn = false,
  onSwitchToUserVpn,
}: KeyInputSmartHintProps) {
  return (
    <>
      {inputKind === "full_vpn_sub" && (
        <Banner
          tone="info"
          title="Это ссылка полного VPN для Happ / v2rayN"
          action={
            onSwitchToUserVpn && (
              <Button
                size="sm"
                variant="secondary"
                disabled={switchingToUserVpn}
                onClick={onSwitchToUserVpn}
              >
                {switchingToUserVpn ? "Переключаем…" : "Переключиться в «Через ваш VPN»"}
              </Button>
            )
          }
        >
          Застава подключает такие ссылки и ключи сама — добавьте их в карточку «Подключение» выше, либо включите ваш VPN и работайте поверх него.
        </Banner>
      )}

      {inputKind === "pro_token" && (
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <Badge tone="ok" icon="zap">
            Zastava Pro
          </Badge>
          <span className="zs-t-caption text-ink-2">
            Нажмите «Активировать Pro» — откроются квоты API, запасной профиль и защита конфигов
          </span>
        </div>
      )}

      {inputKind === "setup_bundle" && (
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <Badge tone="info">Код настройки</Badge>
          <span className="zs-t-caption text-ink-2">
            Откроем список изменений перед применением — без паролей и доступа к компьютеру
          </span>
        </div>
      )}

      {proActivation && proActivation.is_pro_allowed && (
        <Banner tone="ok" icon="check" title="Zastava Pro активирован">
          Тариф: {proActivation.plan} · действует до{" "}
          {new Date(proActivation.expires_at * 1000).toLocaleDateString("ru-RU")}.
        </Banner>
      )}
    </>
  );
}
