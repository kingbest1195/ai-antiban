import { Button, Card } from "../../ui";
import { guides as copy } from "../../shared/copy/ru";
import { humanizeErrorText } from "../../shared/errors";
import type { ShowToast } from "../../shared/hooks";
import { openOsDatetimeSettings, openOsNetworkSettings } from "../../utils/api";
import { CopyBlock } from "./CopyBlock";
import { CMD_TZ_MAC, PROXY_EXPORT_LINE } from "./commands";
import { Rich } from "./Rich";

export interface GuidesV4OsTabProps {
  currentIp?: string;
  currentTimezone?: string;
  onPinIp?: (ip: string) => void;
  onSyncTimezone?: () => void;
  onNavigateToApps?: () => void;
  onToast?: ShowToast;
}

/** Вкладка «ОС и сеть» в гайдах DS v4 с командами, системными настройками и защитой CLI. */
export function GuidesV4OsTab({
  currentIp,
  currentTimezone,
  onPinIp,
  onSyncTimezone,
  onNavigateToApps,
  onToast,
}: GuidesV4OsTabProps) {
  const { tz, mac, win, ipv6, dns, cli } = copy.os;

  const openClock = async () => {
    try {
      await openOsDatetimeSettings();
      onToast?.(copy.toast.osClock, copy.toast.osClockText, "info");
    } catch (err: unknown) {
      onToast?.(copy.toast.osClockError, humanizeErrorText(err), "error");
    }
  };

  const openNetwork = async () => {
    try {
      await openOsNetworkSettings();
      onToast?.(copy.toast.osNetwork, copy.toast.osNetworkText, "info");
    } catch (err: unknown) {
      onToast?.(copy.toast.osNetworkError, humanizeErrorText(err), "error");
    }
  };

  return (
    <Card>
      <div className="zs-card__head">
        <h3 className="zs-card__title">Что выдаёт вас, кроме адреса</h3>
        <span className="zs-card__aside">macOS · Windows · редакторы</span>
      </div>
      <ol className="za-numlist">
        <li>
          <span className="za-num za-num--on">1</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">Синхронизируйте часовой пояс</p>
            <p className="za-lead">
              Снижает риск проверки с 48% до 31%.{" "}
              <Rich text={tz.wayAText(currentTimezone || "Europe/London")} />
            </p>
            <p className="guides-note">{tz.wayBText}</p>
            <CopyBlock id={CMD_TZ_MAC.id} lines={[CMD_TZ_MAC.command]} label={CMD_TZ_MAC.label} />
            <div className="zs-guides-v4__actions">
              {onSyncTimezone && (
                <Button size="sm" variant="primary" onClick={onSyncTimezone}>
                  Синхронизировать
                </Button>
              )}{" "}
              <Button size="sm" variant="secondary" icon="arrow" onClick={openClock}>
                {tz.openClock}
              </Button>
            </div>
          </div>
        </li>
        <li>
          <span className="za-num">2</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">Выключите геолокацию по Wi-Fi</p>
            <p className="za-lead">
              <Rich text={mac.text} />
            </p>
            <p className="guides-note">{win.text}</p>
          </div>
        </li>
        <li>
          <span className="za-num">3</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">Закройте утечку IPv6 и DNS провайдера</p>
            <p className="za-lead">
              <Rich text={dns.text} />
            </p>
            <p className="guides-note">{ipv6.text}</p>
            <div className="zs-guides-v4__actions">
              <Button size="sm" variant="secondary" icon="arrow" onClick={openNetwork}>
                {dns.openNetwork}
              </Button>{" "}
              {currentIp && onPinIp && (
                <Button size="sm" variant="secondary" onClick={() => onPinIp(currentIp)}>
                  {copy.actions.pinIp}
                </Button>
              )}
            </div>
          </div>
        </li>
        <li>
          <span className="za-num">4</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">Защитите редакторы и CLI</p>
            <p className="za-lead">
              <Rich text={cli.text} />
            </p>
            <CopyBlock id="cmd-proxy-export" lines={[PROXY_EXPORT_LINE]} label="Переменные прокси для ~/.zshrc" />
            <p className="guides-note">{cli.note}</p>
            {onNavigateToApps && (
              <div className="zs-guides-v4__actions">
                <Button size="sm" variant="secondary" onClick={onNavigateToApps}>
                  Открыть «Программы»
                </Button>
              </div>
            )}
          </div>
        </li>
      </ol>
    </Card>
  );
}
