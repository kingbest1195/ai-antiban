import { Button, Icon } from "../../ui";

export interface TraySandboxRowProps {
  profileId?: string | null;
  profileLabel?: string | null;
  routeLabel?: string | null;
  profileStatus?: string | null;
  sandboxRunning?: boolean;
  manualKillswitch: boolean;
  launching: boolean;
  errorText: string | null;
  onLaunch: (profileId: string) => void;
  onOpenCleanRoom: () => void;
}

/** Компактная строка поповера трея для быстрого запуска изолированного браузера «Чистой комнаты». */
export function TraySandboxRow({
  profileId,
  profileLabel,
  routeLabel,
  profileStatus,
  sandboxRunning = false,
  manualKillswitch,
  launching,
  errorText,
  onLaunch,
  onOpenCleanRoom,
}: TraySandboxRowProps) {
  const hasProfile = Boolean(profileId && profileId.trim().length > 0);
  const isTainted = hasProfile && profileStatus === "tainted";
  const resolvedName = profileLabel?.trim() || "Профиль";
  const resolvedRoute = routeLabel?.trim() || "Через ваш VPN";

  let subtitle: string;
  let subtitleColor: string | undefined;
  let btnLabel: string;
  let btnDisabled = false;
  let handleClick: () => void;

  if (!hasProfile) {
    subtitle = "Профиль ещё не создан";
    btnLabel = "Выбрать";
    handleClick = onOpenCleanRoom;
  } else if (isTainted) {
    subtitle = `${resolvedName} · Профиль отмечен`;
    subtitleColor = "var(--danger-text)";
    btnLabel = "Открыть";
    handleClick = onOpenCleanRoom;
  } else if (manualKillswitch) {
    subtitle = `${resolvedName} · ИИ на паузе`;
    subtitleColor = "var(--danger-text)";
    btnLabel = sandboxRunning ? "Перезапустить" : "Открыть";
    btnDisabled = true;
    handleClick = () => {};
  } else {
    subtitle = `${resolvedName} · ${resolvedRoute}${sandboxRunning ? " · Запущена" : ""}`;
    btnLabel = launching ? "Запуск…" : sandboxRunning ? "Перезапустить" : "Открыть";
    btnDisabled = launching;
    handleClick = () => {
      if (profileId) onLaunch(profileId);
    };
  }

  return (
    <div className="zp-row" data-testid="tray-sandbox-row">
      <Icon name="globe" size={16} />
      <div className="zp-row__b">
        <p className="zp-row__t">Чистый браузер</p>
        <p className="zp-row__s zp-row__s--clamp" style={subtitleColor ? { color: subtitleColor } : undefined}>
          {subtitle}
        </p>
        {errorText && (
          <p className="zp-row__s zp-row__err" data-testid="tray-sandbox-error">
            {errorText}
          </p>
        )}
      </div>
      <Button size="sm" variant={hasProfile && !isTainted ? "secondary" : "quiet"} disabled={btnDisabled} onClick={handleClick}>
        {btnLabel}
      </Button>
    </div>
  );
}
