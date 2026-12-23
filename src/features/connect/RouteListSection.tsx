import type { RouteView, UpstreamProxyConfig } from "../../types";
import { openZastavaBot } from "../../utils/opener";
import {
  Badge,
  Button,
  Card,
  Mono,
  Row,
  Rows,
  Switch,
} from "../../ui";
import type { BadgeTone, RowTone } from "../../ui";
import { connect as copy } from "../../shared/copy/ru";
import { useExplainProps } from "../shell-v4/ShellV4Layout";
import { formatCountryWithCode } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import { formatRouteEntryFallback, resolveRouteCountry, resolveRouteExitIp } from "../../shared/lib/routeDisplay";
import { formatRemainingTimeRu, isAiProxyRoute, isGiftRoute, isVpnRoute } from "../../shared/lib/zastavaKey";
import type { ProActivationResult } from "../../utils/api";
import { CONNECT_KEY_FOCUS_EVENT } from "../supporter/useV33DeepLinks";
import { classifyRouteExpiry, formatQuotaGb, getRouteTierLabel, isTrialRoute } from "./routeExpiry";

export type AddKeyScope = "all" | "save_only";

function getRouteTypeLabel(route: RouteView): string {
  if (isVpnRoute(route.id)) return copy.key.routeTypes.vpn;
  if (isAiProxyRoute(route.id, route.tier)) return copy.key.routeTypes.aiProxy;
  return copy.key.routeTypes.thirdPartyProxy;
}

function formatRouteScopeBadge(route: RouteView): string | null {
  if (route.is_default) return "Для всех ИИ";
  if (route.bound_providers.length > 0) {
    const n = route.bound_providers.length;
    return n === 1 ? "Для 1 сервиса" : `Для ${n} сервисов`;
  }
  return null;
}

interface RouteListSectionProps {
  routes: RouteView[];
  upstream: UpstreamProxyConfig | null;
  currentIp: string;
  currentCountry: string;
  hideIpMode: boolean;
  addScope?: AddKeyScope;
  setAddScope?: (scope: AddKeyScope) => void;
  inputKey?: string;
  onInputKeyChange?: (val: string) => void;
  error?: string | null;
  connecting?: boolean;
  testingId: string | null;
  refreshingId?: string | null;
  togglingId: string | null;
  deletingId: string | null;
  onAddKey?: () => void;
  onFocusAddInput?: () => void;
  onToggleRoute: (routeId: string, enabled: boolean) => void;
  onTestRoute: (routeId: string) => void;
  onRefreshSubscription?: (routeId: string) => void;
  onSetDefaultRoute: (routeId: string) => void;
  onRemoveRoute: (routeId: string) => void;
  onLegacyToggle: () => void;
  onLegacyDisconnect: () => void;
  onSwitchToUserVpn?: () => void;
  switchingToUserVpn?: boolean;
  proActivation?: ProActivationResult | null;
  suppressPrimaryCta?: boolean;
  focusKeySeq?: number;
}

function RouteListAddButton({ onClick }: { onClick: () => void }) {
  const keyExplain = useExplainProps("key");
  return (
    <Button
      size="sm"
      variant="secondary"
      onClick={onClick}
      data-testid="route-list-add-btn"
      {...keyExplain}
    >
      + Добавить ключ или прокси
    </Button>
  );
}

export function RouteListSection({
  routes,
  upstream,
  currentIp,
  currentCountry,
  hideIpMode,
  testingId,
  refreshingId,
  togglingId,
  deletingId,
  onFocusAddInput,
  onToggleRoute,
  onTestRoute,
  onRefreshSubscription,
  onSetDefaultRoute,
  onRemoveRoute,
  onLegacyToggle,
  onLegacyDisconnect,
}: RouteListSectionProps) {
  const hasRoutes = routes.length > 0;
  const isLegacyConfigured = Boolean(upstream);
  const isLegacyActive = upstream?.enabled ?? false;
  const exitKnown = currentIp !== "--";

  const handleFocusAddInput = () => {
    if (onFocusAddInput) {
      onFocusAddInput();
      return;
    }
    if (typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent(CONNECT_KEY_FOCUS_EVENT));
    }
  };

  return (
    <Card title={copy.key.listTitle}>
      <p className="zs-t-body mb-3 text-ink-2">{copy.key.listSubtitle}</p>

      {hasRoutes ? (
        <>
          <Rows>
            {routes.map((r) => {
              const isTesting = testingId === r.id;
              const isRefreshingSub = refreshingId === r.id;
              const isToggling = togglingId === r.id;
              const isDeleting = deletingId === r.id;
              const isGraceExtended = Boolean(r.grace_extended);
              const isGift = isGiftRoute(r.id);
              const isTrial = isTrialRoute(r);
              const expiryUrgency = classifyRouteExpiry(r);
              const isExpired = !isGraceExtended && (r.status === "expired" || expiryUrgency === "expired");
              const tierLabel = getRouteTierLabel(r.tier);
              const quotaLabel = formatQuotaGb(r.quota_gb);
              const showBotRenew =
                !isGift &&
                (Boolean(r.tier) ||
                  quotaLabel !== null ||
                  expiryUrgency !== "none" ||
                  isExpired ||
                  isGraceExtended ||
                  Boolean(r.expires_at) ||
                  Boolean(r.has_sub_url));

              const statusTone: BadgeTone =
                r.status === "active"
                  ? "ok"
                  : r.status === "unreachable" || isExpired
                  ? "danger"
                  : r.status === "exit_ip_mismatch"
                  ? "warn"
                  : "neutral";
              const rowTone: RowTone = statusTone;
              const statusText =
                r.status === "active"
                  ? copy.key.switchOn
                  : isExpired
                  ? copy.key.expired
                  : r.status === "unreachable"
                  ? copy.key.unreachable
                  : r.status === "exit_ip_mismatch"
                  ? copy.key.ipMismatch
                  : copy.key.switchOff;

              const exitIp = resolveRouteExitIp(r);
              const entryFallback = !exitIp ? formatRouteEntryFallback(r, hideIpMode) : null;
              const resolvedCountry = resolveRouteCountry(r);
              const locationText = resolvedCountry ? formatCountryWithCode(resolvedCountry) || resolvedCountry : "";
              const latencyText = r.health?.latency_ms ? copy.key.latency(r.health.latency_ms) : "";
              const dateText = r.expires_at ? copy.key.expires(new Date(r.expires_at * 1000).toLocaleDateString()) : "";

              return (
                <div key={r.id} className="zs-stack gap-2 py-2 border-b border-line last:border-b-0">
                  <Row
                    icon="key"
                    tone={rowTone}
                    title={
                      <span className="inline-flex items-center gap-2 flex-wrap">
                        <span>{r.label || copy.key.defaultLabel}</span>
                        <Badge tone={isVpnRoute(r.id) ? "info" : "neutral"}>
                          {getRouteTypeLabel(r)}
                        </Badge>
                        {r.is_default && <Badge tone="info">{copy.key.defaultBadge}</Badge>}
                        {r.is_profile_route && <Badge tone="neutral">{copy.key.profileBadge}</Badge>}
                        {tierLabel && (
                          <Badge tone={r.tier?.trim().toLowerCase() === "dedicated_isp" ? "info" : "neutral"}>
                            {tierLabel}
                          </Badge>
                        )}
                        {quotaLabel && <Badge tone="neutral">{quotaLabel}</Badge>}
                        <Badge tone={statusTone}>{statusText}</Badge>
                        {r.enabled && r.status === "active" && !isVpnRoute(r.id) && (() => {
                          const scopeLabel = formatRouteScopeBadge(r);
                          return scopeLabel ? <Badge tone="info">{scopeLabel}</Badge> : null;
                        })()}
                        {isGraceExtended && r.status === "active" && (
                          <Badge tone="info">{copy.key.graceExtendedBadge}</Badge>
                        )}
                        {isTrial && !isExpired && expiryUrgency === "none" && r.expires_at && (
                          <Badge tone={isGift && !r.tier ? "info" : "neutral"}>
                            {isGift && !r.tier
                              ? copy.key.giftBadge(formatRemainingTimeRu(r.expires_at))
                              : copy.key.trialBadge(formatRemainingTimeRu(r.expires_at))}
                          </Badge>
                        )}
                        {!isGraceExtended && (expiryUrgency === "soon" || expiryUrgency === "critical") && r.expires_at && (
                          <Badge tone={expiryUrgency === "critical" ? "danger" : "warn"}>
                            {copy.key.expiringSoon(formatRemainingTimeRu(r.expires_at))}
                          </Badge>
                        )}
                      </span>
                    }
                    sub={
                      <span className="inline-flex items-center gap-2 flex-wrap">
                        {exitIp ? (
                          <Mono>{formatIp(exitIp, hideIpMode)}</Mono>
                        ) : (
                          <>
                            {entryFallback && <Mono>{entryFallback}</Mono>}
                            <span className="text-ink-3">{copy.key.checkForIpHint}</span>
                          </>
                        )}
                        {locationText && <span>· {locationText}</span>}
                        {latencyText && <span>· {latencyText}</span>}
                        {dateText && <span>· {dateText}</span>}
                      </span>
                    }
                    trail={
                      <Switch
                        checked={r.enabled}
                        disabled={isToggling}
                        onChange={() => onToggleRoute(r.id, !r.enabled)}
                        aria-label={copy.key.switchLabel}
                      />
                    }
                  />

                  <div className="flex items-center gap-2 pl-9 flex-wrap">
                    <Button size="sm" variant="secondary" disabled={isTesting || isRefreshingSub} onClick={() => onTestRoute(r.id)}>
                      {isTesting ? copy.key.testing : copy.key.test}
                    </Button>
                    {r.has_sub_url && onRefreshSubscription && (
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={isRefreshingSub || isTesting}
                        onClick={() => onRefreshSubscription(r.id)}
                      >
                        {isRefreshingSub ? copy.key.refreshingSub : copy.key.refreshSub}
                      </Button>
                    )}
                    {isGift && (
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => openZastavaBot(r.id, { tier: r.tier })}
                      >
                        {copy.key.getPermanent}
                      </Button>
                    )}
                    {showBotRenew && (
                      <Button
                        size="sm"
                        variant="quiet"
                        className="zs-route-bot-cta"
                        onClick={() => openZastavaBot(r.id, { tier: r.tier })}
                      >
                        {copy.key.botRenew}
                      </Button>
                    )}
                    {!r.is_default && (
                      <Button size="sm" variant="quiet" onClick={() => onSetDefaultRoute(r.id)}>
                        {copy.key.makeDefault}
                      </Button>
                    )}
                    <Button size="sm" variant="quiet" disabled={isDeleting} onClick={() => onRemoveRoute(r.id)}>
                      {copy.key.remove}
                    </Button>
                  </div>
                </div>
              );
            })}
          </Rows>

          <div className="mt-4 pt-3 border-t border-line flex items-center gap-2 flex-wrap">
            <RouteListAddButton onClick={handleFocusAddInput} />
          </div>
        </>
      ) : isLegacyConfigured && upstream ? (
        <>
          <Rows>
            <Row
              icon="key"
              tone={isLegacyActive ? "ok" : "neutral"}
              title={
                <span className="inline-flex items-center gap-2 flex-wrap">
                  <span>{upstream.label || copy.key.defaultLabel}</span>
                  <Badge tone="neutral">{copy.key.routeTypes.thirdPartyProxy}</Badge>
                  {isLegacyActive && <Badge tone="info">Для всех ИИ</Badge>}
                </span>
              }
              sub={isLegacyActive ? copy.key.switchOn : copy.key.switchOff}
              trail={
                <Switch
                  checked={isLegacyActive}
                  onChange={onLegacyToggle}
                  aria-label={copy.key.switchLabel}
                />
              }
            />
            <Row
              icon="globe"
              title={copy.key.exit}
              sub={
                exitKnown ? (
                  <>
                    <Mono>{formatIp(currentIp, hideIpMode)}</Mono>
                    {formatCountryWithCode(currentCountry) ? ` · ${formatCountryWithCode(currentCountry)}` : ""}
                  </>
                ) : (
                  copy.key.exitUnknown
                )
              }
            />
          </Rows>
          <div className="mt-3 flex items-center gap-2 flex-wrap">
            <Button variant="danger" size="sm" onClick={onLegacyDisconnect}>
              {copy.key.disconnect}
            </Button>
            <RouteListAddButton onClick={handleFocusAddInput} />
          </div>
        </>
      ) : (
        <RouteListAddButton onClick={handleFocusAddInput} />
      )}
    </Card>
  );
}
