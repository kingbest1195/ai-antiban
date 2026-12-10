import type { RouteView } from "../../types";
import { connect as copy } from "../../shared/copy/ru";
import {
  EXPIRING_SOON_SECONDS,
  getRouteExpiryUrgency,
  isTrialKeyMeta,
  TRIAL_DURATION_CAP_SECONDS,
  TRIAL_EXPIRING_SOON_SECONDS,
  type ExpiryUrgency,
} from "../../shared/lib/zastavaKey";

export {
  EXPIRING_SOON_SECONDS,
  TRIAL_DURATION_CAP_SECONDS,
  TRIAL_EXPIRING_SOON_SECONDS,
  type ExpiryUrgency,
};

export type RouteExpirySubject = Pick<RouteView, "id" | "tier" | "expires_at" | "issued_at">;

/** Returns `true` for trial / gift routes (`tier === "trial"`, `zst_gift_*`/`gift_*`, or untiered duration <= 7d). */
export function isTrialRoute(route: RouteExpirySubject): boolean {
  return isTrialKeyMeta({
    routeId: route.id,
    tier: route.tier,
    expiresAt: route.expires_at,
    issuedAt: route.issued_at,
  });
}

/** Classifies route expiry urgency with `< 24h` threshold for trials and `min(3d, 20%)` for paid keys. */
export function classifyRouteExpiry(
  route: RouteExpirySubject,
  nowSec = Math.floor(Date.now() / 1000),
): ExpiryUrgency {
  return getRouteExpiryUrgency(route.expires_at, nowSec, {
    routeId: route.id,
    tier: route.tier,
    issuedAt: route.issued_at,
  });
}

/** Returns the first enabled non-grace route that is soon to expire, critical, or expired. */
export function findExpiringRoute(
  routes?: RouteView[] | null,
  nowSec = Math.floor(Date.now() / 1000),
): RouteView | null {
  if (!routes || routes.length === 0) return null;
  return (
    routes.find((r) => {
      if (!r.enabled || !r.expires_at || r.grace_extended) return false;
      const urgency = classifyRouteExpiry(r, nowSec);
      return urgency === "expired" || urgency === "critical" || urgency === "soon";
    }) ?? null
  );
}

/** Maps a `KeyV2` tier slug to its compact Russian UI badge label. */
export function getRouteTierLabel(tier?: string | null): string | null {
  const normalized = tier?.trim().toLowerCase();
  if (!normalized) return null;
  if (normalized === "dedicated_isp") return copy.key.tiers.dedicated_isp;
  if (normalized === "isp") return copy.key.tiers.isp;
  if (normalized === "residential") return copy.key.tiers.residential;
  if (normalized === "trial") return copy.key.tiers.trial;
  return null;
}

/** Formats nominal package quota from `KeyV2` metadata for display (e.g. `2 ГБ`, `5 ГБ`). */
export function formatQuotaGb(quotaGb?: number | null): string | null {
  if (quotaGb == null || !Number.isFinite(quotaGb) || quotaGb <= 0) return null;
  const rounded = Math.round(quotaGb * 100) / 100;
  const text = Number.isInteger(rounded) ? String(rounded) : String(rounded).replace(".", ",");
  return `${text} ГБ`;
}
