import { useCallback, useEffect, useState } from "react";
import type { CleanRoomAuditReport, CleanRoomFinding, CleanRoomProfile, ProviderId, RouteView, RoutesSnapshot } from "../../types";
import { cleanAppCache, launchCleanBrowser, runCleanRoomAudit, setRouteEnabled, syncOsTimezone } from "../../utils/api";
import { Badge, Banner, Button, Card, EmptyState, Mono, Segmented, Switch } from "../../ui";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import { cleanRoom as copy } from "../../shared/copy/ru/cleanRoom";
import { formatCountryWithCode, formatRouteOptionLabel } from "../../shared/lib/country";
import { formatIp, maskIpsInText } from "../../shared/lib/format";
import { formatRouteIdentifier, resolveRouteCountry } from "../../shared/lib/routeDisplay";
import { isCleanRoomReadyToLaunch } from "./auditRadarModel";
import { resolveSandboxBlockReason } from "./sandboxProfileHelpers";

export type WorkAiTargetId = "claude" | "chatgpt" | "gemini" | "aistudio";

export const WORK_AI_TARGETS: ReadonlyArray<{ id: WorkAiTargetId; label: string; url: string }> = [
  { id: "claude", label: "Claude", url: "https://claude.ai" },
  { id: "chatgpt", label: "ChatGPT", url: "https://chatgpt.com" },
  { id: "gemini", label: "Gemini", url: "https://gemini.google.com" },
  { id: "aistudio", label: "AI Studio", url: "https://aistudio.google.com" },
];

const defaultAi = (p?: string): WorkAiTargetId =>
  p === "openai" || p === "chatgpt" ? "chatgpt" : p === "gemini" ? "aistudio" : "claude";

const statusMeta = (s: CleanRoomProfile["status"]) =>
  s === "warming_up"
    ? { label: copy.work.statusWarmup, tone: "warn" as const }
    : s === "tainted"
      ? { label: copy.work.statusTainted, tone: "danger" as const }
      : { label: copy.work.statusReady, tone: "ok" as const };

function toProviderId(raw: string): ProviderId | null {
  const lower = raw.toLowerCase();
  if (lower.includes("claude") || lower === "anthropic") return "anthropic";
  if (lower.includes("chatgpt") || lower === "openai") return "openai";
  if (lower.includes("gemini")) return "gemini";
  return null;
}

export interface CleanRoomWorkViewProps {
  profiles: readonly CleanRoomProfile[];
  activeProfile: CleanRoomProfile | null;
  routes: readonly RouteView[];
  auditReport: CleanRoomAuditReport | null | undefined;
  externalAuditMode?: boolean;
  hideIpMode: boolean;
  manualKillswitch: boolean;
  onSelectProfile: (profileId: string) => void;
  onAuditUpdated: (report: CleanRoomAuditReport) => void;
  onRoutesUpdated?: (snapshot: RoutesSnapshot) => void;
  onProfilesChanged: () => Promise<unknown> | void;
  onGoLaunchpad: () => void;
  onNavigateToConnect?: () => void;
  toast?: ShowToast;
}

/** Вкладка «Постоянная работа»: быстрый ежедневный запуск созданных комнат. */
export function CleanRoomWorkView({
  profiles, activeProfile, routes, auditReport, externalAuditMode = false,
  hideIpMode, manualKillswitch, onSelectProfile, onAuditUpdated, onRoutesUpdated,
  onProfilesChanged, onGoLaunchpad, onNavigateToConnect, toast,
}: CleanRoomWorkViewProps) {
  const [aiTarget, setAiTarget] = useState<WorkAiTargetId>(() => defaultAi(activeProfile?.provider));
  const [openPreflightTab, setOpenPreflightTab] = useState<boolean>(true);
  const [launching, setLaunching] = useState<boolean>(false);
  const [scanning, setScanning] = useState<boolean>(false);
  const [enablingRoute, setEnablingRoute] = useState<boolean>(false);
  const [fixingId, setFixingId] = useState<string | null>(null);

  useEffect(() => {
    setAiTarget(defaultAi(activeProfile?.provider));
  }, [activeProfile?.id, activeProfile?.provider]);

  const refreshAudit = useCallback(async () => {
    setScanning(true);
    try {
      onAuditUpdated(await runCleanRoomAudit(activeProfile?.id ?? null, activeProfile?.bound_route_id ?? null));
    } catch (err) {
      toast?.(copy.audit.toast.error, humanizeErrorText(err), "error");
    } finally {
      setScanning(false);
    }
  }, [activeProfile?.id, activeProfile?.bound_route_id, onAuditUpdated, toast]);

  useEffect(() => {
    if (!externalAuditMode && activeProfile) void refreshAudit();
  }, [externalAuditMode, activeProfile?.id, activeProfile?.bound_route_id, refreshAudit]);

  if (profiles.length === 0) {
    return (
      <div data-tour="clean-room-sandbox">
        <Card title={copy.work.title}>
          <EmptyState
            icon="globe"
            title={copy.work.emptyTitle}
            description={copy.work.emptyText}
            primaryAction={<Button variant="primary" icon="arrow" onClick={onGoLaunchpad}>{copy.work.emptyCta}</Button>}
          />
        </Card>
      </div>
    );
  }

  const boundRoute = activeProfile?.bound_route_id
    ? routes.find((r) => r.id === activeProfile.bound_route_id)
    : undefined;
  const boundRouteDisabled =
    Boolean(boundRoute && !boundRoute.enabled) || auditReport?.route_disabled === true;
  const boundRouteMissing =
    Boolean(activeProfile?.bound_route_id && routes.length > 0 && !boundRoute) ||
    auditReport?.route_missing === true;
  const readyToLaunch =
    !boundRouteDisabled &&
    !boundRouteMissing &&
    isCleanRoomReadyToLaunch(auditReport, manualKillswitch) &&
    auditReport?.route_reachable !== false;
  const blockReason = activeProfile
    ? resolveSandboxBlockReason(activeProfile, readyToLaunch, manualKillswitch)
    : copy.sandbox.profileCard.blockedReasonAudit;
  const canLaunch = Boolean(activeProfile) && !boundRouteDisabled && !boundRouteMissing && blockReason === null;
  const selectedAi = WORK_AI_TARGETS.find((t) => t.id === aiTarget) ?? WORK_AI_TARGETS[0];

  const criticalFindings = (auditReport?.findings ?? []).filter(
    (f) => f.severity === "critical" && !(boundRouteDisabled && f.id === "profile_route_unreachable"),
  );

  const handleEnableBoundRoute = async (routeId: string, routeLabel: string) => {
    if (enablingRoute) return;
    setEnablingRoute(true);
    try {
      const nextSnap = await setRouteEnabled(routeId, true);
      onRoutesUpdated?.(nextSnap);
      await onProfilesChanged();
      await refreshAudit();
      toast?.(copy.work.routeEnabledTitle, copy.work.routeEnabledText(routeLabel), "success");
    } catch (err) {
      toast?.(copy.audit.toast.error, humanizeErrorText(err), "error");
    } finally {
      setEnablingRoute(false);
    }
  };

  const handleFixFinding = async (finding: CleanRoomFinding) => {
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
        await onProfilesChanged();
        await refreshAudit();
      } else if (action.kind === "sync_os_timezone") {
        await syncOsTimezone(action.target_iana);
        toast?.(copy.audit.toast.tzSynced, copy.audit.toast.tzSyncedText(action.target_iana), "success");
        await onProfilesChanged();
        await refreshAudit();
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
          await onProfilesChanged();
        } else {
          toast?.(copy.audit.fix.closeApp(action.process_name), copy.audit.toast.closeAppHint(action.process_name), "info");
        }
        await refreshAudit();
      } else if (action.kind === "acknowledge_sandbox_isolation") {
        onGoLaunchpad();
      }
    } catch (err) {
      toast?.(copy.audit.toast.error, humanizeErrorText(err), "error");
    } finally {
      setFixingId(null);
    }
  };

  const renderFindingAction = (finding: CleanRoomFinding) => {
    const action = finding.fix_action;
    if (!action) return undefined;
    const busy = fixingId === finding.id;
    let label: string | null = null;
    if (action.kind === "clean_app_cache") label = copy.audit.fix.cleanCache(action.provider);
    else if (action.kind === "sync_os_timezone") label = copy.audit.fix.syncTz(action.target_iana);
    else if (action.kind === "switch_route_or_vpn" && onNavigateToConnect) label = copy.audit.fix.switchRoute;
    else if (action.kind === "close_running_app") label = copy.audit.fix.closeApp(action.process_name);
    if (!label) return undefined;
    return (
      <Button size="sm" variant="secondary" disabled={busy} onClick={() => void handleFixFinding(finding)}>
        {busy ? copy.audit.fix.fixing : label}
      </Button>
    );
  };

  const handleLaunch = async () => {
    if (!activeProfile || !canLaunch || launching) return;
    setLaunching(true);
    try {
      const res = await launchCleanBrowser(activeProfile.id, selectedAi.url, openPreflightTab);
      toast?.(copy.sandbox.toast.launched, copy.sandbox.toast.launchedText(res.browser_engine, res.alias_port), "success");
      await onProfilesChanged();
    } catch (err) {
      toast?.(copy.sandbox.toast.error, humanizeErrorText(err), "error");
    } finally {
      setLaunching(false);
    }
  };

  const routeErrorText = auditReport?.route_error?.trim()
    ? `${auditReport.route_error} — проверьте подключение или смените маршрут.`
    : "Привязанный маршрут не отвечает — проверьте подключение или выберите другой.";

  const effectiveBlocked = !canLaunch && Boolean(activeProfile);
  const bottomProblemLabel = boundRouteMissing
    ? "Нужно выбрать маршрут"
    : boundRouteDisabled
      ? `Маршрут «${boundRoute?.label ?? ""}» выключен`
      : manualKillswitch
        ? copy.audit.gate.blockedKillswitch
        : activeProfile?.status === "tainted"
          ? copy.work.statusTainted
          : auditReport?.route_reachable === false
            ? "Маршрут профиля недоступен"
            : criticalFindings[0]?.title
              ? criticalFindings[0].title
              : auditReport && !readyToLaunch
                ? auditReport.critical_count > 0
                  ? copy.audit.gate.blockedCritical(auditReport.critical_count)
                  : "Нужна проверка"
                : null;

  return (
    <div className="cr-stack">
      <div data-tour="clean-room-sandbox">
        <Card title={copy.work.title}>
          <p className="zs-t-caption cr-lead">{copy.work.subtitle}</p>
          <ul className="cr-work-grid">
            {profiles.map((p) => {
              const isActive = p.id === activeProfile?.id;
              const route = p.bound_route_id ? routes.find((r) => r.id === p.bound_route_id) : undefined;
              const isRouteMissing = Boolean(p.bound_route_id && routes.length > 0 && !route);
              const isRouteDisabled = Boolean(route && !route.enabled);
              const routeText = isRouteMissing
                ? copy.sandbox.profileCard.routeMissing
                : route
                  ? formatRouteOptionLabel({ label: route.label, country: resolveRouteCountry(route), ipOrHost: formatRouteIdentifier(route, hideIpMode) })
                  : copy.work.routeDirect;
              const st = isRouteMissing
                ? { label: "Нужно выбрать маршрут", tone: "warn" as const }
                : isRouteDisabled
                  ? { label: "Маршрут выключен", tone: "warn" as const }
                  : statusMeta(p.status);
              return (
                <li key={p.id} className={`cr-profile-card ${isActive ? "cr-profile-card--active" : ""} ${p.status === "tainted" ? "cr-profile-card--tainted" : ""}`.trim()}>
                  <div className="cr-row-between">
                    <p className="cr-profile-card__title">{p.label}</p>
                    <Badge tone={st.tone} icon={p.status === "tainted" ? "alert" : p.status === "ready" ? "check" : undefined}>{st.label}</Badge>
                  </div>
                  <div className="cr-profile-card__meta"><span>{routeText}</span><Mono>{p.browser_engine}</Mono></div>
                  {!isActive && (
                    <div className="cr-row-inline">
                      <Button size="sm" variant="secondary" onClick={() => onSelectProfile(p.id)}>{copy.sandbox.profileCard.select}</Button>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
          <div className="cr-work-controls">
            <div className="cr-work-ai">
              <span className="zs-t-caption">{copy.work.aiLabel}</span>
              <Segmented<WorkAiTargetId> aria-label={copy.work.aiLabel} value={aiTarget} onChange={setAiTarget} options={WORK_AI_TARGETS.map((t) => ({ value: t.id, label: t.label }))} />
            </div>
            <div className="cr-cdp-tz-row">
              <div className="cr-cdp-tz-row__info">
                <p className="cr-cdp-tz-row__title">{copy.work.preflightToggle}</p>
                <p className="cr-cdp-tz-row__sub">{copy.work.preflightHint}</p>
              </div>
              <Switch checked={openPreflightTab} aria-label={copy.work.preflightToggle} onChange={setOpenPreflightTab} />
            </div>

            {boundRouteMissing ? (
              <Banner
                tone="warn"
                icon="alert"
                title="Привязанный маршрут был удалён"
                action={
                  <Button size="sm" variant="secondary" onClick={onGoLaunchpad}>
                    Выбрать маршрут
                  </Button>
                }
              >
                Выберите новый маршрут для этой комнаты, чтобы продолжить работу.
              </Banner>
            ) : boundRouteDisabled && boundRoute ? (
              <Banner
                tone="warn"
                icon="alert"
                title={`Привязанный маршрут «${boundRoute.label}» сейчас выключен`}
                action={
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={enablingRoute}
                    onClick={() => void handleEnableBoundRoute(boundRoute.id, boundRoute.label)}
                  >
                    {enablingRoute ? "Включаем…" : "Включить маршрут"}
                  </Button>
                }
              >
                Включите маршрут, чтобы разблокировать запуск браузера для этой комнаты.
              </Banner>
            ) : manualKillswitch ? (
              <Banner tone="danger" icon="lock" title={copy.sandbox.profileCard.blockedReasonKillswitch} />
            ) : activeProfile?.status === "tainted" ? (
              <Banner tone="danger" icon="alert" title={copy.sandbox.profileCard.blockedReasonTainted} />
            ) : auditReport?.route_reachable === false ? (
              <Banner
                tone="danger"
                role="alert"
                title="Маршрут профиля недоступен"
                action={
                  onNavigateToConnect ? (
                    <Button size="sm" variant="secondary" onClick={onNavigateToConnect}>
                      {copy.work.switchRouteBtn}
                    </Button>
                  ) : undefined
                }
              >
                {routeErrorText}
              </Banner>
            ) : criticalFindings.length > 0 ? (
              criticalFindings.map((finding) => (
                <Banner
                  key={finding.id}
                  tone="danger"
                  role="alert"
                  title={finding.title}
                  action={renderFindingAction(finding)}
                >
                  {maskIpsInText(finding.detail, hideIpMode)}
                </Banner>
              ))
            ) : auditReport && !readyToLaunch ? (
              <Banner
                tone="danger"
                role="alert"
                title="Среда требует исправления"
                action={
                  <Button size="sm" variant="secondary" onClick={onGoLaunchpad}>
                    {copy.work.fixInWizardBtn}
                  </Button>
                }
              >
                Нажмите «Перепроверить» ниже или откройте мастер настройки.
              </Banner>
            ) : !auditReport ? (
              <p className="zs-t-caption cr-lead">Проверяем среду комнаты перед запуском…</p>
            ) : null}

            <Button
              variant="primary"
              icon="shield"
              disabled={!canLaunch || launching}
              aria-disabled={!canLaunch ? "true" : undefined}
              title={bottomProblemLabel ?? undefined}
              onClick={() => void handleLaunch()}
            >
              {launching ? copy.work.launchingBtn : copy.work.launchBtn}
            </Button>
          </div>
        </Card>
      </div>
      <div data-tour="clean-room-audit">
        <Card title={copy.work.auditLabel} aside={<Button size="sm" variant="quiet" icon="refresh" disabled={scanning} onClick={() => void refreshAudit()}>{copy.work.recheckBtn}</Button>}>
          <div className="cr-row-between">
            <div className="cr-row-inline">
              {effectiveBlocked && bottomProblemLabel ? (
                <Badge
                  tone={boundRouteDisabled ? "warn" : "danger"}
                  icon={manualKillswitch ? "lock" : "alert"}
                >
                  {bottomProblemLabel}
                </Badge>
              ) : (
                <>
                  <Badge
                    tone={!auditReport ? "neutral" : "ok"}
                    busy={scanning && !auditReport}
                    icon={auditReport ? "check" : undefined}
                  >
                    {auditReport ? copy.audit.gate.ready : copy.audit.gate.pending}
                  </Badge>
                  {auditReport?.exit_ip && <Mono>{formatIp(auditReport.exit_ip, hideIpMode)}</Mono>}
                  {auditReport?.exit_country && <span>{formatCountryWithCode(auditReport.exit_country)}</span>}
                  {auditReport?.requires_os_sync && (
                    <Badge tone="warn">{copy.audit.meta.tzMismatch}</Badge>
                  )}
                </>
              )}
            </div>
            {effectiveBlocked && !boundRouteDisabled && (
              <div className="cr-row-inline">
                {boundRouteMissing ? (
                  <Button size="sm" variant="secondary" onClick={onGoLaunchpad}>
                    Выбрать маршрут
                  </Button>
                ) : (
                  <>
                    {onNavigateToConnect && (
                      <Button size="sm" variant="secondary" onClick={onNavigateToConnect}>
                        {copy.work.switchRouteBtn}
                      </Button>
                    )}
                    <Button size="sm" variant="quiet" onClick={onGoLaunchpad}>
                      {copy.work.fixInWizardBtn}
                    </Button>
                  </>
                )}
              </div>
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}
