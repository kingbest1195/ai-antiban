import { tunnel as copy } from "../../shared/copy/ru";
import type { TunnelStatusDto } from "../../types/tunnel";
import { Badge } from "../../ui";
import { resolveChannelBadge } from "./tunnelHelpers";

export interface TunnelChannelPillProps {
  status: TunnelStatusDto | null | undefined;
  /** Показывать статус профиля/ошибки вне состояния running (для карточки «Подключение»). */
  showWhenProfileLoaded?: boolean;
  hasProfile?: boolean;
  testId?: string;
  className?: string;
}

/** Компактный бейдж статуса канала: в трее/обзоре только при running; в карточке подключения также при загруженном профиле или ошибке. */
export function TunnelChannelPill({
  status,
  showWhenProfileLoaded = false,
  hasProfile = false,
  testId = "tunnel-channel-pill",
  className,
}: TunnelChannelPillProps) {
  if (!status) {
    return null;
  }

  if (status.state === "running") {
    const meta = resolveChannelBadge(status.channel_status);
    return (
      <Badge
        tone={meta.tone}
        icon={meta.icon}
        className={className}
        data-testid={testId}
      >
        {meta.label}
      </Badge>
    );
  }

  if (!showWhenProfileLoaded) {
    return null;
  }

  if (status.state === "error" || status.state === "quarantined") {
    return (
      <Badge
        tone="warn"
        icon="alert"
        className={className}
        data-testid={testId}
      >
        {copy.channels.error}
      </Badge>
    );
  }

  const profilePresent =
    hasProfile || Boolean(status.profile_id || status.profile_name);
  if (!profilePresent) {
    return null;
  }

  return (
    <Badge
      tone="neutral"
      icon="shield"
      className={className}
      data-testid={testId}
    >
      {copy.channels.ready}
    </Badge>
  );
}
