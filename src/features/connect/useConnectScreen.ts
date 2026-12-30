import { useEffect, useState } from "react";
import { humanizeAppError, humanizeErrorText } from "../../shared/errors";
import type { AppStateData, ProviderId, RoutesSnapshot } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import {
  activateProToken,
  bindProviderRoute,
  bindRouteToClaudeProfile,
  clearUpstreamProxy,
  getRoutesSnapshot,
  getTunnelStatus,
  listClaudeProfiles,
  refreshRouteSubscription,
  removeRoute,
  setDefaultRoute,
  setProviderTunnelNode,
  setRouteEnabled,
  stopTunnel,
  testRoute,
  toggleUpstreamProxy,
  upsertRoute,
  type ProActivationResult,
} from "../../utils/api";
import { connect as copy } from "../../shared/copy/ru";
import { formatIp } from "../../shared/lib/format";
import type { ShowToast } from "../../shared/hooks";
import { isSetupBundleInput, normalizeSetupBundleInput } from "../../utils/api/setupBundle";
import { requestSetupBundlePreview } from "../supporter/useV33DeepLinks";
import { classifyConnectInput } from "./keyInputDetection";
import { switchZastavaToUserVpnMode } from "./switchToUserVpn";
import type { AddKeyScope } from "./RouteListSection";
import {
  disableRouteAndSwitchBindingsToDirect,
  getAffectedProvidersForRoute,
  inspectRouteUsageForDisable,
  resetProfileRouteAndDisable,
  type PendingDisableRoute,
} from "./routeDisableModel";
import { useQuarantineGuard } from "../subscription/useQuarantineGuard";

const SMART_TARGET_MAP: Record<string, "all" | "save_only" | ProviderId> = {
  save_only: "save_only",
  claude: "anthropic",
  anthropic: "anthropic",
  chatgpt: "openai",
  openai: "openai",
  gemini: "gemini",
  antigravity: "antigravity",
};

function normalizeSmartTarget(target: string): "all" | "save_only" | ProviderId {
  return SMART_TARGET_MAP[target] ?? "all";
}

export interface UseConnectScreenOptions {
  state: AppStateData | null;
  propSnapshot?: RoutesSnapshot | null;
  hideIpMode: boolean;
  onRefreshState: () => Promise<unknown>;
  onRefreshRoutes?: () => Promise<unknown>;
  onAuditRefresh?: (providerId?: ProviderId) => Promise<void> | void;
  onToast: ShowToast;
}

export function useConnectScreen({
  state,
  propSnapshot,
  hideIpMode,
  onRefreshState,
  onRefreshRoutes,
  onAuditRefresh,
  onToast,
}: UseConnectScreenOptions) {
  const [localSnapshot, setLocalSnapshot] = useState<RoutesSnapshot | null>(null);
  const [localDismissed, setLocalDismissed] = useState<string[]>(() => state?.dismissed_hints ?? []);
  const [inputKey, setInputKey] = useState<string>("");
  const [addScope, setAddScope] = useState<AddKeyScope>("all");
  const [error, setError] = useState<string | null>(null);
  const [connecting, setConnecting] = useState<boolean>(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [refreshingId, setRefreshingId] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [pendingDisable, setPendingDisable] = useState<PendingDisableRoute | null>(null);
  const [confirmProfileReset, setConfirmProfileReset] = useState<PendingDisableRoute | null>(null);
  const [disablingAction, setDisablingAction] = useState<"direct" | "stop" | null>(null);
  const [proActivation, setProActivation] = useState<ProActivationResult | null>(null);
  const [switchingToUserVpn, setSwitchingToUserVpn] = useState<boolean>(false);
  const quarantine = useQuarantineGuard({ profileId: state?.clean_room?.active_profile_id ?? null });

  const snapshot = propSnapshot ?? localSnapshot;
  const upstream = state?.upstream_proxy ?? null;
  const routes = snapshot?.routes ?? [];

  const refresh = async (auditScope: ProviderId | ProviderId[] | "all" | "none" = "all") => {
    try {
      if (onRefreshRoutes) await onRefreshRoutes();
      else setLocalSnapshot(await getRoutesSnapshot());
    } catch {
      // Игнорируем ошибки при обновлении снимка
    }
    await onRefreshState();
    if (!onAuditRefresh || auditScope === "none") return;
    if (auditScope === "all") {
      await onAuditRefresh();
    } else if (Array.isArray(auditScope)) {
      for (const providerId of Array.from(new Set(auditScope))) await onAuditRefresh(providerId);
    } else {
      await onAuditRefresh(auditScope);
    }
  };

  useEffect(() => {
    if (state?.dismissed_hints) setLocalDismissed(state.dismissed_hints);
  }, [state?.dismissed_hints]);

  useEffect(() => {
    if (!propSnapshot) getRoutesSnapshot().then(setLocalSnapshot).catch(() => null);
  }, [propSnapshot]);

  const handleSubmitRouteOrPro = async (
    raw: string,
    target = "all",
  ): Promise<{ ok: boolean; error?: string }> => {
    const key = raw.trim();
    const kind = classifyConnectInput(key);
    if (kind === "empty") {
      setError(copy.key.empty);
      return { ok: false, error: copy.key.empty };
    }
    if (kind === "full_vpn_sub") {
      setError(null);
      return { ok: false };
    }
    if (kind === "setup_bundle" || isSetupBundleInput(key)) {
      setError(null);
      requestSetupBundlePreview(normalizeSetupBundleInput(key));
      return { ok: true };
    }
    setError(null);
    setConnecting(true);
    try {
      if (kind === "pro_token") {
        const res = await activateProToken(key);
        setProActivation(res);
        setInputKey("");
        await onRefreshState();
        onToast(
          "Zastava Pro активирован",
          `Тариф ${res.plan} активен до ${new Date(res.expires_at * 1000).toLocaleDateString("ru-RU")}.`,
          "success",
        );
        return { ok: true };
      }
      const normalizedTarget = normalizeSmartTarget(target);
      const applyToAll = normalizedTarget === "all";
      const created = await upsertRoute(key, null, applyToAll);
      if (normalizedTarget !== "all" && normalizedTarget !== "save_only" && created?.id) {
        await bindProviderRoute(normalizedTarget, created.id);
      }
      await refresh(applyToAll ? "all" : normalizedTarget === "save_only" ? "none" : [normalizedTarget]);
      setInputKey("");
      const toastBody =
        normalizedTarget === "all"
          ? copy.key.toast.connectedText
          : normalizedTarget === "save_only"
            ? copy.key.toast.savedOnlyText
            : copy.routes.toast.boundSuccessText(copy.routes.services[normalizedTarget]);
      onToast(copy.key.toast.connected, toastBody, "success");
      return { ok: true };
    } catch (err: unknown) {
      const rawErr = err instanceof Error ? err.message : String(err);
      const msg = /invalid proxy url|invalid port|relative url|parse error|empty host/i.test(rawErr)
        ? copy.key.invalidKeyFormat
        : rawErr;
      setError(msg);
      onToast(kind === "pro_token" ? "Не удалось активировать Pro" : copy.key.toast.connectError, msg, "error");
      return { ok: false, error: msg };
    } finally {
      setConnecting(false);
    }
  };

  const handleAddKey = async () => {
    await handleSubmitRouteOrPro(inputKey, addScope === "all" ? "all" : "save_only");
  };

  const handleSwitchToUserVpn = async () => {
    if (switchingToUserVpn) return;
    setSwitchingToUserVpn(true);
    setError(null);
    try {
      const tunnelState = await getTunnelStatus().catch(() => null);
      if (tunnelState && (tunnelState.state === "running" || tunnelState.state === "starting")) {
        await stopTunnel().catch(() => {});
      }
      await switchZastavaToUserVpnMode({
        routesSnapshot: snapshot,
        hasUpstreamProxy: Boolean(upstream),
        onRefreshRoutes,
        onRefreshState,
        onAuditRefresh: () => onAuditRefresh?.(),
      });
      setInputKey("");
      onToast(
        "Режим «Через ваш VPN» включён",
        "Включите Happ или другой системный VPN — Застава проверит утечки и DNS поверх него.",
        "success",
      );
    } catch (err: unknown) {
      onToast("Не удалось переключить режим", humanizeErrorText(err), "error");
    } finally {
      setSwitchingToUserVpn(false);
    }
  };

  const performToggleRoute = async (routeId: string, enabled: boolean, affected: "all" | ProviderId[]) => {
    setTogglingId(routeId);
    try {
      await setRouteEnabled(routeId, enabled);
      await refresh(affected);
      onToast(enabled ? copy.key.toast.on : copy.key.toast.off, enabled ? copy.key.toast.onText : copy.key.toast.offText, "info");
    } catch (err: unknown) {
      onToast(copy.key.toast.toggleError, humanizeErrorText(err), "error");
    } finally {
      setTogglingId(null);
    }
  };

  const handleToggleRoute = async (routeId: string, enabled: boolean) => {
    quarantine.guardRouteSwitch(async () => {
      if (!enabled) {
        const usage = inspectRouteUsageForDisable(routeId, snapshot, routes);
        if (usage.inUse) {
          const route = routes.find((r) => r.id === routeId);
          setPendingDisable({ routeId, routeLabel: route?.label || copy.key.defaultLabel, usage });
          return;
        }
      }
      await performToggleRoute(routeId, enabled, getAffectedProvidersForRoute(routeId, snapshot));
    });
  };

  const handleChooseStopAndBlock = async () => {
    if (!pendingDisable) return;
    setDisablingAction("stop");
    try {
      await performToggleRoute(pendingDisable.routeId, false, pendingDisable.usage.affected);
      setPendingDisable(null);
    } finally {
      setDisablingAction(null);
    }
  };

  const handleChooseDirect = async () => {
    if (!pendingDisable) return;
    const target = pendingDisable;
    if (target.usage.isProfileRoute) {
      setPendingDisable(null);
      setConfirmProfileReset(target);
      return;
    }
    setDisablingAction("direct");
    try {
      await disableRouteAndSwitchBindingsToDirect(target);
      await refresh(target.usage.affected);
      onToast(copy.routes.disableModal.toastDirectTitle, copy.routes.disableModal.toastDirectText, "info");
      setPendingDisable(null);
    } catch (err: unknown) {
      onToast(copy.key.toast.toggleError, humanizeErrorText(err), "error");
    } finally {
      setDisablingAction(null);
    }
  };

  const handleConfirmProfileReset = async () => {
    if (!confirmProfileReset) return;
    const target = confirmProfileReset;
    setDisablingAction("direct");
    try {
      await resetProfileRouteAndDisable(target);
      await refresh(target.usage.affected);
      onToast(copy.routes.disableModal.toastDirectTitle, copy.routes.disableModal.toastDirectText, "info");
      setConfirmProfileReset(null);
    } catch (err: unknown) {
      onToast(copy.routes.toast.boundError, humanizeErrorText(err), "error");
    } finally {
      setDisablingAction(null);
    }
  };

  const handleTestRoute = async (routeId: string) => {
    setTestingId(routeId);
    try {
      const res = await testRoute(routeId);
      if (res.ok) {
        const ipLabel = res.exit_ip ? formatIp(res.exit_ip, hideIpMode) : "—";
        onToast(
          copy.key.toast.testSuccess,
          res.grace_extended
            ? copy.key.toast.graceExtendedText(ipLabel, res.latency_ms)
            : copy.key.toast.testSuccessText(ipLabel, res.latency_ms),
          "success",
        );
      } else {
        onToast(copy.key.toast.testError, res.error || copy.key.unreachable, "error");
      }
      await refresh("none");
    } catch (err: unknown) {
      onToast(copy.key.toast.testError, humanizeErrorText(err), "error");
    } finally {
      setTestingId(null);
    }
  };

  const handleRefreshSubscription = async (routeId: string) => {
    setRefreshingId(routeId);
    try {
      const updated = await refreshRouteSubscription(routeId);
      const dateStr = updated.expires_at ? new Date(updated.expires_at * 1000).toLocaleDateString() : null;
      onToast(copy.key.toast.refreshSubSuccess, copy.key.toast.refreshSubSuccessText(dateStr), "success");
      await refresh("none");
    } catch (err: unknown) {
      onToast(copy.key.toast.refreshSubError, humanizeErrorText(err), "error");
    } finally {
      setRefreshingId(null);
    }
  };

  const handleRemoveRoute = async (routeId: string) => {
    quarantine.guardRouteSwitch(async () => {
      setDeletingId(routeId);
      const affected = routes.length <= 1 ? "all" : getAffectedProvidersForRoute(routeId, snapshot);
      try {
        await removeRoute(routeId);
        if (routes.length <= 1) await clearUpstreamProxy().catch(() => {});
        await refresh(affected);
        onToast(copy.key.toast.disconnected, copy.key.toast.disconnectedText, "info");
      } catch (err: unknown) {
        onToast(copy.key.toast.disconnectError, humanizeErrorText(err), "error");
      } finally {
        setDeletingId(null);
      }
    });
  };

  const handleSetDefaultRoute = async (routeId: string) => {
    quarantine.guardRouteSwitch(async () => {
      try {
        await setDefaultRoute(routeId);
        await refresh();
      } catch (err: unknown) {
        onToast(copy.routes.toast.boundError, humanizeErrorText(err), "error");
      }
    });
  };

  const formatBindError = (err: unknown): string => {
    const humanized = humanizeAppError(err, { hideIpMode });
    if (
      humanized.code === "UNKNOWN_ERROR" &&
      humanized.rawDetail &&
      humanized.rawDetail !== "UNKNOWN_ERROR"
    ) {
      return humanized.rawDetail;
    }
    return `${humanized.title}. ${humanized.description}`;
  };

  const handleBindProvider = async (provider: ProviderId, target: string) => {
    quarantine.guardRouteSwitch(async () => {
      try {
        await bindProviderRoute(provider, target);
        await refresh(provider);
        onToast(copy.routes.toast.boundSuccess, copy.routes.toast.boundSuccessText(copy.routes.services[provider]), "success");
      } catch (err: unknown) {
        onToast(copy.routes.toast.boundError, formatBindError(err), "error");
      }
    });
  };

  const handleBindProviderTunnelNode = async (
    provider: ProviderId,
    node: string | null,
    onTunnelStatus?: (next: TunnelStatusDto) => void,
  ) => {
    quarantine.guardRouteSwitch(async () => {
      try {
        const next = await setProviderTunnelNode(provider, node);
        onTunnelStatus?.(next);
        await refresh(provider);
        onToast(
          copy.routes.toast.boundSuccess,
          copy.routes.toast.boundSuccessText(copy.routes.services[provider]),
          "success",
        );
      } catch (err: unknown) {
        onToast(copy.routes.toast.boundError, formatBindError(err), "error");
      }
    });
  };

  const handleResetActiveProfileRoute = async () => {
    try {
      const list = await listClaudeProfiles();
      if (list.active_profile_id) await bindRouteToClaudeProfile(list.active_profile_id, null);
      await refresh(["anthropic"]);
      onToast(copy.routes.toast.resetSuccess, copy.routes.toast.resetSuccessText, "info");
    } catch (err: unknown) {
      onToast(copy.routes.toast.boundError, humanizeErrorText(err), "error");
    }
  };

  const handleResetAllDangling = async () => {
    try {
      const dangling = snapshot?.dangling || [];
      let clearedDefault = false;
      const affectedProviders: ProviderId[] = [];
      for (const item of dangling) {
        if (item.kind === "default" && !clearedDefault) {
          await setDefaultRoute(null);
          clearedDefault = true;
        } else if (item.kind === "profile") {
          const list = await listClaudeProfiles();
          if (list.active_profile_id) await bindRouteToClaudeProfile(list.active_profile_id, null);
          affectedProviders.push("anthropic");
        } else if (item.provider) {
          await bindProviderRoute(item.provider as ProviderId, "direct");
          affectedProviders.push(item.provider as ProviderId);
        }
      }
      await refresh(clearedDefault ? "all" : affectedProviders.length > 0 ? affectedProviders : "none");
      onToast(copy.routes.toast.resetSuccess, copy.routes.toast.resetSuccessText, "info");
    } catch (err: unknown) {
      onToast(copy.routes.toast.boundError, humanizeErrorText(err), "error");
    }
  };

  const handleLegacyToggle = () => {
    if (!upstream) return;
    quarantine.guardRouteSwitch(async () => {
      try {
        const next = !upstream.enabled;
        await toggleUpstreamProxy(next);
        await refresh();
        onToast(next ? copy.key.toast.on : copy.key.toast.off, next ? copy.key.toast.onText : copy.key.toast.offText, "info");
      } catch (err: unknown) {
        onToast(copy.key.toast.toggleError, humanizeErrorText(err), "error");
      }
    });
  };

  const handleLegacyDisconnect = () => {
    quarantine.guardRouteSwitch(async () => {
      try {
        await clearUpstreamProxy();
        await refresh();
        onToast(copy.key.toast.disconnected, copy.key.toast.disconnectedText, "info");
      } catch (err: unknown) {
        onToast(copy.key.toast.disconnectError, humanizeErrorText(err), "error");
      }
    });
  };

  return {
    snapshot, upstream, routes, localDismissed, setLocalDismissed,
    inputKey, setInputKey, addScope, setAddScope, error, setError,
    connecting, testingId, refreshingId, togglingId, deletingId,
    pendingDisable, setPendingDisable, confirmProfileReset, setConfirmProfileReset,
    disablingAction, proActivation, switchingToUserVpn, quarantine,
    handleSubmitRouteOrPro, handleAddKey, handleSwitchToUserVpn,
    handleToggleRoute, handleChooseStopAndBlock, handleChooseDirect,
    handleConfirmProfileReset, handleTestRoute, handleRefreshSubscription,
    handleRemoveRoute, handleSetDefaultRoute, handleBindProvider, handleBindProviderTunnelNode,
    handleResetActiveProfileRoute, handleResetAllDangling,
    handleLegacyToggle, handleLegacyDisconnect,
  };
}
