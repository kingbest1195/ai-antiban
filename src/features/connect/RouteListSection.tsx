import { useEffect, useRef } from "react";
import type { RouteView, UpstreamProxyConfig } from "../../types";
import { openZastavaBot } from "../../utils/opener";
import {
  Badge,
  Button,
  Card,
  Field,
  Mono,
  Row,
  Rows,
  Segmented,
  Switch,
} from "../../ui";
import type { BadgeTone, RowTone, SegmentedOption } from "../../ui";
import { connect as copy } from "../../shared/copy/ru";
import { useExplainProps } from "../shell-v4/ShellV4Layout";
import { formatCountryWithCode } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import { formatRouteEntryFallback, resolveRouteCountry, resolveRouteExitIp } from "../../shared/lib/routeDisplay";
import { formatRemainingTimeRu, isGiftRoute, isVpnRoute } from "../../shared/lib/zastavaKey";
import type { ProActivationResult } from "../../utils/api";
import { isSetupBundleInput } from "../../utils/api/setupBundle";
import { CONNECT_KEY_FOCUS_EVENT } from "../supporter/useV33DeepLinks";
import { classifyConnectInput } from "./keyInputDetection";
import { KeyInputSmartHint } from "./KeyInputSmartHint";
import { classifyRouteExpiry, formatQuotaGb, getRouteTierLabel, isTrialRoute } from "./routeExpiry";

export type AddKeyScope = "all" | "save_only";

function formatRouteScopeBadge(route: RouteView): string | null {
  if (route.is_default) return "Для всех ИИ";
  if (route.bound_providers.length > 0) {
    const n = route.bound_providers.length;
    return n === 1 ? "Для 1 сервиса" : `Для ${n} сервисов`;
  }
  return null;
}

const ADD_SCOPE_OPTIONS: SegmentedOption<AddKeyScope>[] = [
  { value: "all", label: copy.key.scopeOptions.all },
  { value: "save_only", label: copy.key.scopeOptions.save_only },
];

interface AddKeyFormProps {
  addScope: AddKeyScope;
  setAddScope: (scope: AddKeyScope) => void;
  inputKey: string;
  onInputKeyChange: (val: string) => void;
  error: string | null;
  connecting: boolean;
  onAddKey: () => void;
  onSwitchToUserVpn?: () => void;
  switchingToUserVpn?: boolean;
  proActivation?: ProActivationResult | null;
  suppressPrimaryCta?: boolean;
  focusKeySeq?: number;
}

function AddKeyForm({
  addScope,
  setAddScope,
  inputKey,
  onInputKeyChange,
  error,
  connecting,
  onAddKey,
  onSwitchToUserVpn,
  switchingToUserVpn = false,
  proActivation = null,
  suppressPrimaryCta = false,
  focusKeySeq,
}: AddKeyFormProps) {
  const keyExplain = useExplainProps("key");
  const inputRef = useRef<HTMLInputElement>(null);
  const inputKind = classifyConnectInput(inputKey);
  const isSetupCode = inputKind === "setup_bundle" || isSetupBundleInput(inputKey);
  useEffect(() => {
    if (!focusKeySeq || typeof window === "undefined") return;
    const id = window.requestAnimationFrame(() => {
      inputRef.current?.scrollIntoView?.({ behavior: "smooth", block: "center" });
      inputRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(id);
  }, [focusKeySeq]);
  useEffect(() => {
    if (typeof window === "undefined") return;
    const onFocusReq = () => {
      window.requestAnimationFrame(() => {
        inputRef.current?.scrollIntoView?.({ behavior: "smooth", block: "center" });
        inputRef.current?.focus();
      });
    };
    window.addEventListener(CONNECT_KEY_FOCUS_EVENT, onFocusReq);
    return () => window.removeEventListener(CONNECT_KEY_FOCUS_EVENT, onFocusReq);
  }, []);
  return (
    <div className="zs-stack gap-3">
      <div className="zs-stack gap-1">
        <span className="zs-t-label text-ink-2">{copy.key.scopeLabel}</span>
        <Segmented
          aria-label={copy.key.scopeLabel}
          options={ADD_SCOPE_OPTIONS}
          value={addScope}
          onChange={setAddScope}
        />
      </div>
      <Field
        ref={inputRef}
        label={copy.key.fieldLabel}
        placeholder="ZSTV-XXXX-XXXX, ZSTV-PRO-…, zastava://… или host:port:user:pass"
        value={inputKey}
        onChange={(e) => onInputKeyChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter") onAddKey();
        }}
        autoComplete="off"
        spellCheck={false}
        help={copy.key.caption}
        error={error ?? undefined}
        action={
          <Button onClick={onAddKey} disabled={connecting || inputKind === "full_vpn_sub"} {...keyExplain}>
            {isSetupCode
              ? "Проверить код"
              : inputKind === "pro_token"
                ? connecting
                  ? "Активируем…"
                  : "Активировать Pro"
                : connecting
                  ? copy.key.connecting
                  : copy.key.connect}
          </Button>
        }
      />
      <KeyInputSmartHint
        inputKind={inputKind}
        proActivation={proActivation}
        switchingToUserVpn={switchingToUserVpn}
        onSwitchToUserVpn={onSwitchToUserVpn}
      />
      <Button variant={suppressPrimaryCta ? "secondary" : "primary"} block onClick={() => openZastavaBot()}>
        {copy.key.get}
      </Button>
    </div>
  );
}

interface RouteListSectionProps {
  routes: RouteView[];
  upstream: UpstreamProxyConfig | null;
  currentIp: string;
  currentCountry: string;
  hideIpMode: boolean;
  addScope: AddKeyScope;
  setAddScope: (scope: AddKeyScope) => void;
  inputKey: string;
  onInputKeyChange: (val: string) => void;
  error: string | null;
  connecting: boolean;
  testingId: string | null;
  refreshingId?: string | null;
  togglingId: string | null;
  deletingId: string | null;
  onAddKey: () => void;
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

export function RouteListSection({
  routes,
  upstream,
  currentIp,
  currentCountry,
  hideIpMode,
  addScope,
  setAddScope,
  inputKey,
  onInputKeyChange,
  error,
  connecting,
  testingId,
  refreshingId,
  togglingId,
  deletingId,
  onAddKey,
  onToggleRoute,
  onTestRoute,
  onRefreshSubscription,
  onSetDefaultRoute,
  onRemoveRoute,
  onLegacyToggle,
  onLegacyDisconnect,
  onSwitchToUserVpn,
  switchingToUserVpn = false,
  proActivation = null,
  suppressPrimaryCta = false,
  focusKeySeq,
}: RouteListSectionProps) {
  const hasRoutes = routes.length > 0;
  const isLegacyConfigured = Boolean(upstream);
  const isLegacyActive = upstream?.enabled ?? false;
  const exitKnown = currentIp !== "--";

  return (
    <Card title={copy.key.title}>
      <p className="zs-t-body mb-3 text-ink-2">{copy.key.text}</p>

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

          <div className="mt-4 pt-3 border-t border-line">
            <AddKeyForm
              addScope={addScope}
              setAddScope={setAddScope}
              inputKey={inputKey}
              onInputKeyChange={onInputKeyChange}
              error={error}
              connecting={connecting}
              onAddKey={onAddKey}
              onSwitchToUserVpn={onSwitchToUserVpn}
              switchingToUserVpn={switchingToUserVpn}
              proActivation={proActivation}
              suppressPrimaryCta={suppressPrimaryCta}
              focusKeySeq={focusKeySeq}
            />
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
          <Button variant="danger" block className="mt-3" onClick={onLegacyDisconnect}>
            {copy.key.disconnect}
          </Button>
        </>
      ) : (
        <AddKeyForm
          addScope={addScope}
          setAddScope={setAddScope}
          inputKey={inputKey}
          onInputKeyChange={onInputKeyChange}
          error={error}
          connecting={connecting}
          onAddKey={onAddKey}
          onSwitchToUserVpn={onSwitchToUserVpn}
          switchingToUserVpn={switchingToUserVpn}
          proActivation={proActivation}
          suppressPrimaryCta={suppressPrimaryCta}
          focusKeySeq={focusKeySeq}
        />
      )}
    </Card>
  );
}
