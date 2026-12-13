import type { ShowToast } from "../../../shared/hooks";
import { Badge, Banner, Button, Row, Rows } from "../../../ui";
import type { GuardBridgeStatus } from "../../../utils/api";
import { useGuardBridge } from "../../mascot";

export interface TelegramGuardRowProps {
  initialStatus?: GuardBridgeStatus;
  onToast?: ShowToast;
  onStateUpdated?: () => Promise<unknown> | void;
}

/** Спокойная строка в настройках для добровольного подключения уведомлений и пульта в Telegram (F3). */
export function TelegramGuardRow({ initialStatus, onToast, onStateUpdated }: TelegramGuardRowProps) {
  const {
    status,
    code,
    setCode,
    cleanCode,
    busy,
    error,
    clearError,
    handlePair,
    handleDisconnect,
  } = useGuardBridge({
    initialStatus,
    onToast,
    onStateUpdated,
  });

  return (
    <section className="za-settings-group">
      <h2 className="zs-overline">Telegram</h2>
      <div className="zs-card">
        <Rows>
          <Row
            icon="zap"
            tone={status.connected ? "ok" : "neutral"}
            title="Уведомления и пульт в Telegram"
            sub={
              status.connected
                ? `Подключено устройство «${status.device_label}» — при сбое можно сменить маршрут или остановить сеть из бота`
                : "Выключено по умолчанию — программа ничего не отправляет, пока вы сами не введёте 6-значный код из Telegram-бота"
            }
            trail={
              status.connected ? (
                <div className="zs-settings__badges">
                  <Badge tone="ok">{status.device_label}</Badge>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => void handleDisconnect()}
                  >
                    {busy ? "Отключаем…" : "Отключить"}
                  </Button>
                </div>
              ) : (
                <form
                  className="zs-settings__tg-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void handlePair();
                  }}
                >
                  <input
                    type="text"
                    className="zs-input zs-settings__tg-code"
                    value={code}
                    onChange={(e) => {
                      setCode(e.target.value);
                      if (error) clearError();
                    }}
                    placeholder="6-значный код"
                    aria-label="6-значный код из Telegram-бота"
                    maxLength={12}
                    disabled={busy}
                  />
                  <Button
                    type="submit"
                    size="sm"
                    variant="secondary"
                    disabled={busy || cleanCode.length !== 6}
                  >
                    {busy ? "Подключаем…" : "Подключить по коду"}
                  </Button>
                </form>
              )
            }
          />
        </Rows>
        {error && (
          <Banner className="zs-settings__result" tone="warn" role="alert" title="Не удалось подключить">
            {error}
          </Banner>
        )}
      </div>
    </section>
  );
}
