import type { CleanRoomFinding, CleanRoomProfile, RouteView } from "../../types";

export type RoomPurpose = "primary" | "separate";

export interface RouteCreationConflict {
  conflictProfile: CleanRoomProfile;
  reason: "same_route" | "same_exit_ip" | "both_direct";
  exitIp: string | null;
}

export interface FindingCollisionInfo {
  findingId: string;
  conflictProfileId: string;
  conflictProfileLabel: string;
  lastOpenedAt: number | null;
  isUnusedDuplicate: boolean;
}

/**
 * Превентивная проверка коллизии маршрута/exit_ip при создании 2-й комнаты (§11.4).
 * 1 комната = 1 IP / 1 личность браузера для всех AI сразу.
 */
export function findRouteConflictForCreation(
  routeChoice: string,
  profiles: readonly CleanRoomProfile[],
  routes: readonly RouteView[],
  directValue: string,
): RouteCreationConflict | null {
  if (profiles.length === 0) return null;

  if (routeChoice === directValue) {
    const directProfile = profiles.find((p) => p.bound_route_id === null);
    if (!directProfile) return null;
    return {
      conflictProfile: directProfile,
      reason: "both_direct",
      exitIp: directProfile.last_exit_ip ?? null,
    };
  }

  const sameRouteProfile = profiles.find((p) => p.bound_route_id === routeChoice);
  if (sameRouteProfile) {
    const route = routes.find((r) => r.id === routeChoice);
    return {
      conflictProfile: sameRouteProfile,
      reason: "same_route",
      exitIp: route?.exit_ip ?? sameRouteProfile.last_exit_ip ?? null,
    };
  }

  const selectedRoute = routes.find((r) => r.id === routeChoice);
  const selectedIp = selectedRoute?.exit_ip?.trim() || null;
  if (!selectedIp) return null;

  for (const profile of profiles) {
    const profileRouteIp = profile.bound_route_id
      ? routes.find((r) => r.id === profile.bound_route_id)?.exit_ip?.trim() || null
      : null;
    const profileIp = profile.last_exit_ip?.trim() || profileRouteIp;
    if (profileIp && profileIp === selectedIp) {
      return {
        conflictProfile: profile,
        reason: "same_exit_ip",
        exitIp: selectedIp,
      };
    }
  }

  return null;
}

/** Подбирает следующий свободный включённый маршрут, не занятый ни одной комнатой. */
export function pickNextFreeRouteId(
  currentRouteChoice: string,
  profiles: readonly CleanRoomProfile[],
  routes: readonly RouteView[],
  directValue: string,
): string | null {
  const candidate = routes.find((r) => {
    if (!r.enabled || r.id === currentRouteChoice) return false;
    return findRouteConflictForCreation(r.id, profiles, routes, directValue) === null;
  });
  return candidate?.id ?? null;
}

/** Извлекает обогащённые метаданные коллизии из CleanRoomFinding (§11.4). */
export function resolveFindingCollision(
  finding: CleanRoomFinding,
  profiles: readonly CleanRoomProfile[],
): FindingCollisionInfo | null {
  const isCollision =
    finding.id === "ip_used_by_other_profile" || Boolean(finding.conflict_profile_id);
  if (!isCollision) return null;

  const matched = finding.conflict_profile_id
    ? profiles.find((p) => p.id === finding.conflict_profile_id) ?? null
    : null;

  const conflictProfileId = finding.conflict_profile_id ?? matched?.id ?? "";
  if (!conflictProfileId) return null;

  const conflictProfileLabel =
    finding.conflict_profile_label?.trim() ||
    matched?.label ||
    "Существующая комната";

  const lastOpenedAt =
    finding.last_opened_at !== undefined
      ? finding.last_opened_at
      : (matched?.last_opened_at ?? null);

  return {
    findingId: finding.id,
    conflictProfileId,
    conflictProfileLabel,
    lastOpenedAt,
    isUnusedDuplicate: lastOpenedAt === null,
  };
}
