import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { humanizeErrorText } from "../../shared/errors";
import type {
  CleanProfileRoutePreflight,
  CleanRoomAuditReport,
  CleanRoomFinding,
  CleanRoomState,
  ProviderId,
  RouteView,
  RoutesSnapshot,
} from "../../types";
import {
  checkCleanProfileRoute,
  cleanAppCache,
  runCleanRoomAudit,
  setRouteEnabled,
  syncOsTimezone,
  untaintCleanRoomIp,
} from "../../utils/api";
import { Badge, Banner, Button, Card, EmptyState, InfoTip, Mono, Select } from "../../ui";
import type { ShowToast } from "../../shared/hooks";
import { cleanRoom as copy } from "../../shared/copy/ru/cleanRoom";
import { formatCountryWithCode, formatRouteOptionLabel } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import { formatRouteIdentifier, resolveRouteCountry } from "../../shared/lib/routeDisplay";
import { CleanRoomRadarAnim } from "../mascot";
import { buildRadarLayers, isCleanRoomReadyToLaunch, resolveCleanRoomAuditRouteId, sortFindingsBySeverity } from "./auditRadarModel";
import { renderPreFlightFindings } from "./PreFlightFindingsList";

export { buildRadarLayers, isCleanRoomReadyToLaunch, sortFindingsBySeverity };

const DIRECT_VALUE = "__direct__";

export interface PreFlightAuditCardProps {
  activeProfileId?: string | null;
  activeProfileRouteId?: string | null;
  routes?: readonly RouteView[];
  defaultRouteId?: string | null;
  taintedIps?: Record<string, number>;
  hideIpMode?: boolean;
  manualKillswitch?: boolean;
  /** Предзагруженный отчёт (синхронизируется с родителем и используется для SSR/тестов). */
  audit?: CleanRoomAuditReport | null;
  onAuditUpdated?: (report: CleanRoomAuditReport) => void;
  onRoutesUpdated?: (snapshot: RoutesSnapshot) => void;
  onTaintedStateUpdated?: (nextState: CleanRoomState) => Promise<unknown> | void;
  onNavigateToConnect?: () => void;
  onAcknowledgeIsolation?: () => void;
  onStateUpdated?: () => Promise<unknown> | void;
  toast?: ShowToast;
}

function toProviderId(raw: string): ProviderId | null {
  const lower = raw.toLowerCase();
  if (lower.includes("claude") || lower === "anthropic") return "anthropic";
  if (lower.includes("chatgpt") || lower === "openai") return "openai";
  if (lower.includes("gemini")) return "gemini";
  return null;
}

/** Карточка «Детектор хвостов» с CleanRoomRadarAnim, выбором маршрута и 1-click действиями. */
export function PreFlightAuditCard({
  activeProfileId,
  activeProfileRouteId,
  routes = [],
  defaultRouteId = null,
  taintedIps,
  hideIpMode = false,
  manualKillswitch = false,
  audit: externalAudit,
  onAuditUpdated,
  onRoutesUpdated,
  onTaintedStateUpdated,
  onNavigateToConnect,
  onAcknowledgeIsolation,
  onStateUpdated,
  toast,
}: PreFlightAuditCardProps) {
  const [localAudit, setLocalAudit] = useState<CleanRoomAuditReport | null>(externalAudit ?? null);
  const [scanning, setScanning] = useState<boolean>(false);
  const [fixingId, setFixingId] = useState<string | null>(null);
  const [enablingRoute, setEnablingRoute] = useState<boolean>(false);
  const [untainting, setUntainting] = useState<boolean>(false);
  const [detailsOpen, setDetailsOpen] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [manualRouteChoice, setManualRouteChoice] = useState<string | null>(null);
  const [routePreflight, setRoutePreflight] = useState<CleanProfileRoutePreflight | null>(null);

  const audit = externalAudit !== undefined ? externalAudit : localAudit;

  const autoRouteId = useMemo(
    () =>
      resolveCleanRoomAuditRouteId({
        activeProfileId,
        activeProfileRouteId,
        routes,
        defaultRouteId,
        directValue: DIRECT_VALUE,
      }),
    [activeProfileId, activeProfileRouteId, defaultRouteId, routes],
  );

  const effectiveRouteChoice = useMemo(() => {
    if (manualRouteChoice === DIRECT_VALUE) return DIRECT_VALUE;
    if (manualRouteChoice && routes.some((r) => r.id === manualRouteChoice)) return manualRouteChoice;
    return autoRouteId;
  }, [manualRouteChoice, routes, autoRouteId]);

  const resolvedRouteId = effectiveRouteChoice === DIRECT_VALUE ? null : effectiveRouteChoice;
  const routesSignature = useMemo(
    () => routes.map((r) => `${r.id}:${r.enabled}:${r.exit_ip ?? ""}`).join("|"),
    [routes],
  );
  const taintedSignature = useMemo(
    () => (taintedIps ? Object.keys(taintedIps).sort().join("|") : ""),
    [taintedIps],
  );

  useEffect(() => {
    setManualRouteChoice(null);
  }, [activeProfileId, activeProfileRouteId]);

  const scanSeqRef = useRef(0);

  const runScan = useCallback(async () => {
    const seq = ++scanSeqRef.current;
    setScanning(true);
    setError(null);
    try {
      const [next, preflight] = await Promise.all([
        runCleanRoomAudit(activeProfileId ?? null, resolvedRouteId),
        activeProfileId && manualRouteChoice === null
          ? checkCleanProfileRoute(activeProfileId).catch(() => null)
          : Promise.resolve(null),
      ]);
      if (seq !== scanSeqRef.current) return;
      setLocalAudit(next);
      setRoutePreflight(preflight);
      onAuditUpdated?.(next);
    } catch (err) {
      if (seq !== scanSeqRef.current) return;
      const msg = humanizeErrorText(err);
      setError(msg);
      toast?.(copy.audit.toast.error, msg, "error");
    } finally {
      if (seq === scanSeqRef.current) {
        setScanning(false);
      }
    }
  }, [activeProfileId, resolvedRouteId, onAuditUpdated, toast]);

  useEffect(() => {
    if (externalAudit === undefined) {
      void runScan();
    }
  }, [activeProfileId, resolvedRouteId, routesSignature, defaultRouteId, taintedSignature, externalAudit, runScan]);

  const handleUntaintCurrentIp = async () => {
    if (!audit?.exit_ip || untainting) return;
    setUntainting(true);
    try {
      const nextState = await untaintCleanRoomIp(audit.exit_ip);
      await onTaintedStateUpdated?.(nextState);
      toast?.(
        copy.audit.untaintToastTitle,
        copy.audit.untaintToastText(formatIp(audit.exit_ip, hideIpMode)),
        "success",
      );
      await onStateUpdated?.();
      await runScan();
    } catch (err) {
      const msg = humanizeErrorText(err);
      toast?.(copy.audit.toast.error, msg, "error");
    } finally {
      setUntainting(false);
    }
  };

  const handleFix = async (finding: CleanRoomFinding) => {
    const action = finding.fix_action;
    if (!action || fixingId) return;
    setFixingId(finding.id);
    try {
      if (action.kind === "clean_app_cache") {
        const provider = toProviderId(action.provider) ?? "anthropic";
        const res = await cleanAppCache(provider);
        if (res.locked_targets && res.locked_targets.length > 0) {
          toast?.(copy.audit.toast.error, copy.audit.toast.cacheLocked(res.locked_targets), "warning");
        } else if (!res.found_dir || res.files_removed === 0) {
          toast?.(copy.audit.toast.cacheCleaned, copy.audit.toast.cacheCleanEmpty, "info");
        } else {
          toast?.(copy.audit.toast.cacheCleaned, res.message, "success");
        }
        await onStateUpdated?.();
        await runScan();
      } else if (action.kind === "sync_os_timezone") {
        await syncOsTimezone(action.target_iana);
        toast?.(copy.audit.toast.tzSynced, copy.audit.toast.tzSyncedText(action.target_iana), "success");
        await onStateUpdated?.();
        await runScan();
      } else if (action.kind === "switch_route_or_vpn") {
        onNavigateToConnect?.();
      } else if (action.kind === "close_running_app") {
        const provider = toProviderId(action.process_name);
        if (provider) {
          const res = await cleanAppCache(provider);
          if (res.locked_targets && res.locked_targets.length > 0) {
            toast?.(copy.audit.toast.error, copy.audit.toast.closeAppHint(action.process_name), "warning");
          } else {
            toast?.(copy.audit.toast.cacheCleaned, res.message, "success");
          }
          await onStateUpdated?.();
        } else {
          toast?.(copy.audit.fix.closeApp(action.process_name), copy.audit.toast.closeAppHint(action.process_name), "info");
        }
        await runScan();
      } else if (action.kind === "acknowledge_sandbox_isolation") {
        onAcknowledgeIsolation?.();
        toast?.(copy.audit.toast.isolationAck, copy.audit.toast.isolationAckText, "info");
      }
    } catch (err) {
      const msg = humanizeErrorText(err);
      toast?.(copy.audit.toast.error, msg, "error");
    } finally {
      setFixingId(null);
    }
  };

  const effectiveProfileRouteId =
    manualRouteChoice === null ? (activeProfileRouteId ?? resolvedRouteId) : resolvedRouteId;
  const boundRoute = useMemo(
    () =>
      effectiveProfileRouteId ? routes.find((r) => r.id === effectiveProfileRouteId) : undefined,
    [effectiveProfileRouteId, routes],
  );
  const routeDisabled =
    Boolean(boundRoute && !boundRoute.enabled) ||
    audit?.route_disabled === true ||
    (manualRouteChoice === null && routePreflight?.route_disabled === true);
  const routeMissing =
    Boolean(activeProfileRouteId && manualRouteChoice === null && routes.length > 0 && !routes.some((r) => r.id === activeProfileRouteId)) ||
    audit?.route_missing === true ||
    (manualRouteChoice === null && routePreflight?.route_missing === true);
  const routeUnreachable =
    routeDisabled ||
    routeMissing ||
    audit?.route_reachable === false ||
    (manualRouteChoice === null && routePreflight !== null && routePreflight.reachable === false);
  const routeErrorRaw =
    (audit?.route_reachable === false ? audit.route_error : null) ??
    (manualRouteChoice === null && routePreflight?.reachable === false ? routePreflight.error : null);
  const routeErrorMsg = routeMissing
    ? "Привязанный маршрут был удалён — выберите новый маршрут."
    : routeDisabled
      ? `Маршрут «${boundRoute?.label ?? ""}» отключён — включите его, чтобы запустить песочницу.`.replace("«» ", "")
      : routeErrorRaw?.trim()
        ? routeErrorRaw.startsWith("Маршрут профиля недоступен")
          ? `${routeErrorRaw} — Cloudflare и ИИ не загрузятся.`
          : `Маршрут профиля недоступен: ${routeErrorRaw} — Cloudflare и ИИ не загрузятся.`
        : "Маршрут профиля недоступен — Cloudflare и ИИ не загрузятся.";

  const handleEnableBoundRoute = async () => {
    if (!boundRoute || enablingRoute) return;
    setEnablingRoute(true);
    try {
      const nextSnap = await setRouteEnabled(boundRoute.id, true);
      onRoutesUpdated?.(nextSnap);
      await onStateUpdated?.();
      await runScan();
      toast?.(copy.work.routeEnabledTitle, copy.work.routeEnabledText(boundRoute.label), "success");
    } catch (err) {
      toast?.(copy.audit.toast.error, humanizeErrorText(err), "error");
    } finally {
      setEnablingRoute(false);
    }
  };

  const ready = isCleanRoomReadyToLaunch(audit, manualKillswitch) && !routeUnreachable;
  const tzUnchecked = Boolean(
    audit && (!audit.exit_timezone?.trim() || routeDisabled || routeMissing),
  );
  const rawFindings = audit ? sortFindingsBySeverity(audit.findings) : [];
  const findings = rawFindings.filter((f) => {
    if (audit?.ip_is_tainted && (f.id === "exit_ip_tainted" || f.id === "ip_tainted")) return false;
    if (routeUnreachable && f.id === "profile_route_unreachable") return false;
    if (audit && !audit.requires_os_sync && f.id === "windows_os_tz_mismatch") return false;
    return true;
  });

  const gateBadge = manualKillswitch ? (
    <Badge tone="danger" icon="lock">{copy.audit.gate.blockedKillswitch}</Badge>
  ) : !audit ? (
    <Badge tone="neutral" busy={scanning}>{copy.audit.gate.pending}</Badge>
  ) : ready ? (
    <Badge tone="ok" icon="check">{copy.audit.gate.ready}</Badge>
  ) : routeMissing ? (
    <Badge tone="warn" icon="alert">Нужно выбрать маршрут</Badge>
  ) : routeDisabled ? (
    <Badge tone="warn" icon="alert">Маршрут выключен</Badge>
  ) : audit.critical_count === 0 ? (
    <Badge tone="warn" icon="alert">{routeUnreachable ? "Маршрут недоступен" : "Нужна проверка"}</Badge>
  ) : (
    <Badge tone="danger" icon="alert">{copy.audit.gate.blockedCritical(audit.critical_count)}</Badge>
  );

  return (
    <Card
      title={
        <span className="cr-title-inline">
          <span>{copy.audit.title}</span>
          <InfoTip title={copy.audit.tips.readiness.title} text={copy.audit.tips.readiness.text} />
        </span>
      }
    >
      <p className="zs-t-caption cr-lead">{copy.audit.aside}</p>

      <div className="cr-row-between">
        {gateBadge}
        <Button size="sm" icon="refresh" disabled={scanning} onClick={() => void runScan()}>
          {scanning ? copy.audit.scanningBtn : copy.audit.scanBtn}
        </Button>
      </div>

      <div style={{ marginTop: "var(--space-3)" }}>
        <Select
          label={copy.audit.routeField}
          value={effectiveRouteChoice}
          onChange={(e) => setManualRouteChoice(e.target.value)}
          options={[
            ...routes.map((r) => ({
              value: r.id,
              label: formatRouteOptionLabel({
                label: r.label,
                country: resolveRouteCountry(r),
                ipOrHost: formatRouteIdentifier(r, hideIpMode),
              }),
            })),
            { value: DIRECT_VALUE, label: copy.audit.routeDirect },
          ]}
        />
      </div>

      <div style={{ marginTop: "var(--space-3)" }}>
        <CleanRoomRadarAnim
          scanning={scanning}
          layers={buildRadarLayers(
            audit && (routeDisabled || routeMissing)
              ? { ...audit, route_disabled: routeDisabled || audit.route_disabled, route_missing: routeMissing || audit.route_missing }
              : audit,
            scanning,
          )}
        />
      </div>

      {error && (
        <div style={{ marginTop: "var(--space-3)" }}>
          <Banner tone="danger" role="alert" title={copy.audit.toast.error}>
            {error}
          </Banner>
        </div>
      )}

      {audit ? (
        <>
          <div className="cr-meta-grid">
            <div className="cr-meta-item">
              <span className="cr-meta-item__label">
                {copy.audit.meta.exitIp}
                <InfoTip title={copy.audit.tips.tainted.title} text={copy.audit.tips.tainted.text} />
              </span>
              <span className="cr-meta-item__value">
                <Mono>{audit.exit_ip ? formatIp(audit.exit_ip, hideIpMode) : copy.audit.meta.unknown}</Mono>
              </span>
            </div>
            <div className="cr-meta-item">
              <span className="cr-meta-item__label">{copy.audit.meta.country}</span>
              <span className="cr-meta-item__value">
                {audit.exit_country ? formatCountryWithCode(audit.exit_country) : copy.audit.meta.unknownFem}
              </span>
            </div>
            <div className="cr-meta-item">
              <span className="cr-meta-item__label">{copy.audit.meta.timezone}</span>
              <span className="cr-meta-item__value">
                <Mono>{audit.exit_timezone ?? copy.audit.meta.unknown}</Mono>
              </span>
            </div>
            <div className="cr-meta-item">
              <span className="cr-meta-item__label">
                {copy.audit.meta.osTz}
                <InfoTip title={copy.audit.tips.osTz.title} text={copy.audit.tips.osTz.text} />
              </span>
              <span className="cr-meta-item__value">
                <Badge
                  tone={tzUnchecked ? "neutral" : !audit.requires_os_sync ? "ok" : "warn"}
                  icon={tzUnchecked ? undefined : !audit.requires_os_sync ? "check" : "alert"}
                >
                  {tzUnchecked
                    ? copy.audit.meta.tzUnchecked
                    : audit.requires_os_sync
                      ? copy.audit.meta.tzMismatch
                      : audit.os_tz_matches_exit
                        ? copy.audit.meta.tzMatch
                        : copy.audit.meta.tzAutoSandbox}
                </Badge>
              </span>
            </div>
          </div>

          {routeUnreachable && (
            <Banner
              tone={routeDisabled || routeMissing ? "warn" : "danger"}
              role="alert"
              title={
                routeMissing
                  ? "Нужно выбрать маршрут"
                  : routeDisabled
                    ? "Маршрут профиля отключён"
                    : "Маршрут профиля недоступен"
              }
              action={
                routeDisabled && boundRoute ? (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={enablingRoute}
                    onClick={() => void handleEnableBoundRoute()}
                  >
                    {enablingRoute ? "Включаем…" : "Включить маршрут"}
                  </Button>
                ) : onNavigateToConnect ? (
                  <Button size="sm" variant="secondary" onClick={onNavigateToConnect}>
                    {routeMissing ? "Выбрать маршрут" : copy.audit.fix.switchRoute}
                  </Button>
                ) : undefined
              }
            >
              {routeErrorMsg}
            </Banner>
          )}

          {audit.ip_is_tainted && (
            <Banner
              tone="danger"
              role="alert"
              title={copy.audit.taintedBannerTitle}
              action={
                <div className="zs-banner__actions">
                  {onNavigateToConnect && (
                    <Button size="sm" variant="secondary" onClick={onNavigateToConnect}>
                      {copy.audit.fix.switchRoute}
                    </Button>
                  )}
                  {audit.exit_ip && (
                    <Button
                      size="sm"
                      variant="quiet"
                      disabled={untainting}
                      onClick={() => void handleUntaintCurrentIp()}
                    >
                      {untainting ? copy.audit.untaintingBtn : copy.audit.untaintBtn}
                    </Button>
                  )}
                </div>
              }
            >
              {copy.audit.taintedBannerText}
            </Banner>
          )}

          {renderPreFlightFindings({
            findings,
            ready,
            hideIpMode,
            fixingId,
            detailsOpen,
            onToggleDetails: () => setDetailsOpen((v) => !v),
            onFix: (finding) => void handleFix(finding),
          })}

          <p className="cr-honesty-note">{copy.audit.proxyDnsNote}</p>
        </>
      ) : (
        <EmptyState
          icon="shield"
          title={copy.audit.emptyTitle}
          description={copy.audit.emptyText}
          primaryAction={
            <Button variant="secondary" disabled={scanning} onClick={() => void runScan()}>
              {copy.audit.scanBtn}
            </Button>
          }
        />
      )}
    </Card>
  );
}
