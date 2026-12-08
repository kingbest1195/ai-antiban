import type { CleanRoomProfile, RouteView } from "../../types";
import { Badge, Button, Mono, Select } from "../../ui";
import type { SelectOption } from "../../ui";
import { cleanRoom as copy } from "../../shared/copy/ru/cleanRoom";
import { countryName } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import {
  STATUS_TONE,
  providerLabel,
  resolveBoundRouteLabel,
  resolveSandboxBlockReason,
} from "./sandboxProfileHelpers";

export interface CleanRoomV4ProfileItemProps {
  profile: CleanRoomProfile;
  isActive: boolean;
  showCreate: boolean;
  routes: readonly RouteView[];
  routeSelectOptions: SelectOption[];
  directValue: string;
  hideIpMode: boolean;
  readyToLaunch: boolean;
  manualKillswitch: boolean;
  busyId: string | null;
  onChangeRoute: (profileId: string, nextValue: string) => void;
  onLaunch: (profile: CleanRoomProfile) => void;
  onSelectProfile: (profileId: string) => void;
  onRequestTaint: (profile: CleanRoomProfile) => void;
  onRequestDelete: (profile: CleanRoomProfile) => void;
}

/** Карточка одной комнаты песочницы в DS v4 (смена маршрута, запуск, Taint, удаление). */
export function CleanRoomV4ProfileItem({
  profile,
  isActive,
  showCreate,
  routes,
  routeSelectOptions,
  directValue,
  hideIpMode,
  readyToLaunch,
  manualKillswitch,
  busyId,
  onChangeRoute,
  onLaunch,
  onSelectProfile,
  onRequestTaint,
  onRequestDelete,
}: CleanRoomV4ProfileItemProps) {
  const blockReason = resolveSandboxBlockReason(profile, readyToLaunch, manualKillswitch);
  const canLaunch = blockReason === null;
  const maskedExitIp = profile.last_exit_ip ? formatIp(profile.last_exit_ip, hideIpMode) : null;
  const exitCountryLabel = profile.last_exit_country
    ? countryName(profile.last_exit_country) || profile.last_exit_country
    : "";
  const ipMeta = maskedExitIp
    ? `${maskedExitIp}${exitCountryLabel ? ` (${exitCountryLabel})` : ""}`
    : copy.sandbox.profileCard.neverOpened;

  return (
    <li
      className={`cr-profile-card ${isActive ? "cr-profile-card--active" : ""} ${profile.status === "tainted" ? "cr-profile-card--tainted" : ""}`.trim()}
    >
      <div className="cr-row-between">
        <p className="cr-profile-card__title">{profile.label}</p>
        <Badge
          tone={STATUS_TONE[profile.status]}
          icon={profile.status === "tainted" ? "alert" : profile.status === "ready" ? "check" : undefined}
        >
          {copy.sandbox.status[profile.status]}
        </Badge>
      </div>
      <div className="cr-profile-card__meta">
        <span>{providerLabel(profile.provider)}</span>
        <Mono>{profile.browser_engine}</Mono>
      </div>
      <div className="cr-profile-card__meta">
        <span>{copy.sandbox.profileCard.routeLabel}:</span>
        <span>{resolveBoundRouteLabel(profile.bound_route_id, routes, hideIpMode)}</span>
      </div>
      <div className="cr-profile-card__meta">
        <span>{copy.sandbox.profileCard.lastIp}</span>
        <Mono>{ipMeta}</Mono>
      </div>
      <Select
        label={copy.sandbox.profileCard.routeLabel}
        value={profile.bound_route_id ?? directValue}
        disabled={busyId !== null}
        onChange={(e) => onChangeRoute(profile.id, e.target.value)}
        options={routeSelectOptions}
      />
      {blockReason && <p className="cr-blocked-reason">{blockReason}</p>}
      <div className="cr-row-inline">
        <Button
          size="sm"
          variant={isActive && !showCreate ? "primary" : "secondary"}
          icon="shield"
          disabled={!canLaunch || busyId !== null}
          aria-disabled={!canLaunch ? "true" : undefined}
          title={blockReason ?? undefined}
          onClick={() => onLaunch(profile)}
        >
          {busyId === profile.id ? copy.sandbox.profileCard.launching : copy.sandbox.profileCard.launchBtn}
        </Button>
        {!isActive && (
          <Button size="sm" variant="secondary" onClick={() => onSelectProfile(profile.id)}>
            {copy.sandbox.profileCard.select}
          </Button>
        )}
        {profile.status !== "tainted" && (
          <Button size="sm" variant="quiet" disabled={busyId !== null} onClick={() => onRequestTaint(profile)}>
            {copy.sandbox.profileCard.taintBtn}
          </Button>
        )}
        <Button size="sm" variant="quiet" disabled={busyId !== null} onClick={() => onRequestDelete(profile)}>
          {copy.sandbox.profileCard.deleteBtn}
        </Button>
      </div>
    </li>
  );
}
