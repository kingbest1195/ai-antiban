import { Button, Card } from "../../ui";
import { guides as copy } from "../../shared/copy/ru";
import { humanizeErrorText } from "../../shared/errors";
import type { ShowToast } from "../../shared/hooks";
import { formatIp } from "../../shared/lib/format";
import { openOsDatetimeSettings, openOsNetworkSettings } from "../../utils/api";
import { Rich } from "./Rich";

export interface GuidesV4OsTabProps {
  currentIp?: string;
  hideIpMode?: boolean;
  currentTimezone?: string;
  onPinIp?: (ip: string) => void;
  onSyncTimezone?: () => void;
  onNavigateToApps?: () => void;
  onNavigateToChecks?: () => void;
  onToast?: ShowToast;
}

/** Вкладка «Защита компьютера» в гайдах DS v4: 4 шага поверх встроенной защиты Заставы без ручных команд терминала. */
export function GuidesV4OsTab({
  currentIp,
  hideIpMode = false,
  currentTimezone,
  onPinIp,
  onSyncTimezone,
  onNavigateToApps,
  onNavigateToChecks,
  onToast,
}: GuidesV4OsTabProps) {
  const t = copy.osV4;
  const displayIp = currentIp ? formatIp(currentIp, hideIpMode) : "текущий адрес";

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
        <h3 className="zs-card__title">{t.title}</h3>
        <span className="zs-card__aside">{t.aside}</span>
      </div>
      <ol className="za-numlist">
        <li>
          <span className="za-num za-num--on">1</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">{t.steps.timezone.title}</p>
            <p className="za-lead">
              <Rich text={t.steps.timezone.text(currentTimezone || "<ВАШ_ЧАСОВОЙ_ПОЯС>")} />
            </p>
            <p className="guides-note">{t.steps.timezone.note}</p>
            <div className="zs-guides-v4__actions zs-guides-v4__actions--row">
              {onSyncTimezone && (
                <Button size="sm" variant="primary" onClick={onSyncTimezone}>
                  {t.steps.timezone.syncBtn}
                </Button>
              )}
              <Button size="sm" variant="secondary" icon="arrow" onClick={openClock}>
                {t.steps.timezone.openTimeBtn}
              </Button>
            </div>
          </div>
        </li>
        <li>
          <span className="za-num">2</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">{t.steps.apps.title}</p>
            <p className="za-lead">{t.steps.apps.text}</p>
            <p className="guides-note">{t.steps.apps.note}</p>
            {onNavigateToApps && (
              <div className="zs-guides-v4__actions">
                <Button size="sm" variant="secondary" onClick={onNavigateToApps}>
                  {t.steps.apps.openAppsBtn}
                </Button>
              </div>
            )}
          </div>
        </li>
        <li>
          <span className="za-num">3</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">{t.steps.leaks.title}</p>
            <p className="za-lead">{t.steps.leaks.text}</p>
            <p className="guides-note">{t.steps.leaks.note}</p>
            <div className="zs-guides-v4__actions zs-guides-v4__actions--row">
              {onNavigateToChecks && (
                <Button size="sm" variant="secondary" onClick={onNavigateToChecks}>
                  {t.steps.leaks.openChecksBtn}
                </Button>
              )}
              <Button size="sm" variant="secondary" icon="arrow" onClick={openNetwork}>
                {t.steps.leaks.openNetworkBtn}
              </Button>
            </div>
          </div>
        </li>
        <li>
          <span className="za-num">4</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">{t.steps.pinIp.title}</p>
            <p className="za-lead">
              <Rich text={t.steps.pinIp.text(displayIp)} />
            </p>
            {currentIp && onPinIp && (
              <div className="zs-guides-v4__actions">
                <Button size="sm" variant="secondary" onClick={() => onPinIp(currentIp)}>
                  {copy.actions.pinIp}
                </Button>
              </div>
            )}
          </div>
        </li>
      </ol>
    </Card>
  );
}
