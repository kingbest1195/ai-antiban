import { type RefObject, useEffect, useId, useState } from "react";
import { tunnel as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import type {
  CoreTunnelMode,
  CoreTunnelTransportMode,
  FailoverPolicy,
  ImportedTunnelProfileDto,
  StrictPinConflict,
  TunnelStatusDto,
} from "../../types/tunnel";
import {
  DEFAULT_MOCK_TUNNEL_STATUS, deleteTunnelNode, deleteTunnelProfile, getTunnelStatus,
  pingTunnelNodes, pingTunnelProfile, refreshTunnelProfile, refreshTunnelSubscription,
  resetAiTunnelConnections, selectTunnelNode, selectTunnelNodeInProfile,
  setTunnelFailoverPolicy, setTunnelMode, setTunnelTransportMode,
  startTunnel, stopTunnel, subscribeTunnelEvents,
} from "../../utils/api/tunnel";
import { detectTunnelSmartInput, type TunnelSmartTarget } from "../connect/keyInputDetection";
import {
  executeSmartTunnelImport,
  mergeNodePingResults,
  runSysextAutoConnect,
  runWithStrictPinConflictGuard,
} from "./tunnelCardActions";
import {
  formatServerCountRu,
  humanizeTunnelError,
  humanizeTunnelImportError,
  isHappEncryptedError,
  isSingleSurfaceError,
} from "./tunnelHelpers";
import { useSysextAutoConnect, useTunnelLiveSync } from "./useTunnelLiveStatus";

export interface UseCoreTunnelCardOptions {
  initialStatus?: TunnelStatusDto;
  initialImported?: ImportedTunnelProfileDto | null;
  visible?: boolean;
  paused?: boolean;
  onStatusChange?: (status: TunnelStatusDto) => void;
  onStateSync?: () => Promise<unknown> | void;
  onToast?: ShowToast;
  onSubmitRouteOrPro?: (raw: string, target: string) => Promise<{ ok: boolean; error?: string }>;
  onSwitchToUserVpn?: () => void | Promise<void>;
  smartInputRef?: RefObject<HTMLInputElement | null>;
}

export function useCoreTunnelCard({
  initialStatus,
  initialImported = null,
  visible = true,
  paused = false,
  onStatusChange,
  onStateSync,
  onToast,
  onSubmitRouteOrPro,
  onSwitchToUserVpn,
  smartInputRef,
}: UseCoreTunnelCardOptions) {
  const [status, setStatus] = useState<TunnelStatusDto>(initialStatus ?? DEFAULT_MOCK_TUNNEL_STATUS);
  const [imported, setImported] = useState<ImportedTunnelProfileDto | null>(initialImported);
  const [rawInput, setRawInput] = useState<string>("");
  const [target, setTarget] = useState<TunnelSmartTarget>("all");
  const [inputExpanded, setInputExpanded] = useState<boolean>(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [happEncryptedError, setHappEncryptedError] = useState<boolean>(false);
  const [softPrompt, setSoftPrompt] = useState<string | null>(null);
  const [clipboardHint, setClipboardHint] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [importing, setImporting] = useState<boolean>(false);
  const [switchingToUserVpn, setSwitchingToUserVpn] = useState<boolean>(false);
  const [busyLifecycle, setBusyLifecycle] = useState<boolean>(false);
  const [busyMode, setBusyMode] = useState<boolean>(false);
  const [busyFailover, setBusyFailover] = useState<boolean>(false);
  const [busyNode, setBusyNode] = useState<boolean>(false);
  const [busyPing, setBusyPing] = useState<boolean>(false);
  const [busyRefresh, setBusyRefresh] = useState<boolean>(false);
  const [busyProfileId, setBusyProfileId] = useState<string | null>(null);
  const [busyDeleteKey, setBusyDeleteKey] = useState<string | null>(null);
  const [busyTransport, setBusyTransport] = useState<boolean>(false);
  const [resetting, setResetting] = useState<boolean>(false);
  const [supportOpen, setSupportOpen] = useState<boolean>(false);
  const [pinConflict, setPinConflict] = useState<StrictPinConflict | null>(null);
  const [pendingRepinAction, setPendingRepinAction] = useState<(() => Promise<void>) | null>(null);
  const [busyRepin, setBusyRepin] = useState<boolean>(false);
  const [fallbackInputRef] = useState<{ current: HTMLInputElement | null }>(() => ({ current: null }));
  const resolvedInputRef = smartInputRef ?? fallbackInputRef;
  const inputId = useId();
  const supportPanelId = useId();

  const [mountedBox] = useState(() => ({ active: true }));
  useEffect(() => {
    mountedBox.active = true;
    return () => { mountedBox.active = false; };
  }, [mountedBox]);

  useEffect(() => {
    if (initialStatus) setStatus(initialStatus);
  }, [initialStatus]);

  useTunnelLiveSync({
    enabled: true,
    visible,
    paused,
    status,
    onRefresh: () => {
      void getTunnelStatus().then((next) => {
        if (!mountedBox.active) return;
        setStatus(next);
        if (next.tun_elevated === true || (next.state === "running" && !next.last_error)) {
          setActionError(null);
        }
        onStatusChange?.(next);
      }).catch(() => {});
    },
  });

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;
    subscribeTunnelEvents({
      onStatusChanged: (next) => {
        if (!active) return;
        setStatus(next);
        setActionError(null);
        onStatusChange?.(next);
      },
      onProfileImported: (profile) => {
        if (active) setImported(profile);
      },
    })
      .then((fn) => { if (active) unlisten = fn; else fn(); })
      .catch(() => {});
    return () => { active = false; unlisten?.(); };
  }, [onStatusChange]);

  const detected = detectTunnelSmartInput(rawInput);
  const showHappHint = detected.kind === "happ_encrypted" || happEncryptedError;
  const hasProfile = Boolean(
    imported?.name ||
      status.profile_id ||
      status.profile_name ||
      (status.profiles?.length ?? 0) > 0 ||
      (status.nodes?.length ?? 0) > 0 ||
      (status.available_nodes?.length ?? 0) > 0,
  );

  const focusInputSoon = () => {
    if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
      window.requestAnimationFrame(() => resolvedInputRef.current?.focus());
    } else {
      resolvedInputRef.current?.focus?.();
    }
  };

  const applyStatus = (next: TunnelStatusDto) => {
    setStatus(next);
    setActionError(null);
    onStatusChange?.(next);
    void onStateSync?.();
  };

  useSysextAutoConnect({
    status,
    onAutoConnect: () => {
      if (busyLifecycle || status.state === "starting") return;
      void runSysextAutoConnect({
        applyStatus,
        setBusy: setBusyLifecycle,
        clearUiErrors: () => { setActionError(null); setSoftPrompt(null); },
        onSuccess: () => onToast?.(copy.controls.startedTitle, undefined, "info"),
        onConflict: (conflict, retry) => { setActionError(null); setPinConflict(conflict); setPendingRepinAction(() => retry); },
        onError: (msg) => { setActionError(msg); onToast?.(copy.title, msg, "error"); },
      });
    },
  });

  const runGuarded = (
    runner: (allowRepin: boolean) => Promise<TunnelStatusDto>,
    onSuccess?: (next: TunnelStatusDto) => void,
  ) =>
    runWithStrictPinConflictGuard({
      runner,
      applyStatus,
      onSuccess,
      onConflict: (conflict, retry) => {
        setActionError(null);
        setPinConflict(conflict);
        setPendingRepinAction(() => retry);
      },
      onError: (msg) => {
        setActionError(msg);
        onToast?.(copy.title, msg, "error");
      },
    });

  const confirmStrictRepin = async () => {
    if (busyRepin || !pendingRepinAction) return;
    setBusyRepin(true);
    try {
      await pendingRepinAction();
      setPinConflict(null);
      setPendingRepinAction(null);
      onToast?.("Закреплённый IP обновлён", "Подключение запущено через выбранный сервер.", "success");
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setPinConflict(null);
      setPendingRepinAction(null);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyRepin(false); }
  };

  const cancelStrictRepin = () => {
    if (busyRepin) return;
    setPinConflict(null);
    setPendingRepinAction(null);
  };

  const handleToggleLifecycle = async (fallbackLegacyToggle?: () => Promise<void> | void) => {
    if (busyLifecycle || status.state === "starting") return;
    const isRunning = status.state === "running";
    if (!isRunning && !hasProfile) {
      if (fallbackLegacyToggle) {
        setBusyLifecycle(true);
        try { await fallbackLegacyToggle(); } finally { setBusyLifecycle(false); }
        return;
      }
      setInputExpanded(true);
      setImportError(null);
      setActionError(null);
      setSoftPrompt(copy.controls.startMissingProfile);
      focusInputSoon();
      return;
    }
    setBusyLifecycle(true);
    setActionError(null);
    setSoftPrompt(null);
    try {
      if (isRunning) {
        applyStatus(await stopTunnel());
        onToast?.(copy.controls.stoppedTitle, undefined, "info");
      } else {
        await runGuarded(
          (allowRepin) => startTunnel(allowRepin),
          () => onToast?.(copy.controls.startedTitle, undefined, "info"),
        );
      }
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyLifecycle(false); }
  };

  const handleRetryTunnel = async () => {
    if (busyLifecycle || status.state === "starting") return;
    setBusyLifecycle(true);
    setActionError(null);
    setSoftPrompt(null);
    try {
      await runGuarded(
        (allowRepin) => startTunnel(allowRepin),
        () => onToast?.(copy.controls.startedTitle, undefined, "info"),
      );
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyLifecycle(false); }
  };

  const handleFailoverChange = async (policy: FailoverPolicy) => {
    if (busyFailover || status.failover_policy === policy) return;
    setBusyFailover(true);
    try { applyStatus(await setTunnelFailoverPolicy(policy)); }
    catch (err) {
      const msg = humanizeTunnelError(err);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyFailover(false); }
  };

  const handleSelectNode = async (node: string) => {
    const trimmed = node.trim();
    if (busyNode || !trimmed || status.active_node === trimmed) return;
    setBusyNode(true);
    try {
      await runGuarded(async (allowRepin) => {
        if (status.failover_policy === "auto_fallback" && status.state === "running") {
          await setTunnelFailoverPolicy("manual");
        }
        return await selectTunnelNode(trimmed, allowRepin);
      });
    } finally { setBusyNode(false); }
  };

  const handleSelectNodeInProfile = async (profileId: string, nodeName: string) => {
    const trimmed = nodeName.trim();
    if (busyNode || !profileId || !trimmed) return;
    setBusyNode(true);
    try {
      await runGuarded(async (allowRepin) => {
        if (status.failover_policy === "auto_fallback" && status.state === "running") {
          await setTunnelFailoverPolicy("manual");
        }
        return await selectTunnelNodeInProfile(profileId, trimmed, allowRepin);
      });
    } finally { setBusyNode(false); }
  };

  const handlePingNodes = async () => {
    if (busyPing) return;
    setBusyPing(true);
    try {
      const res = await pingTunnelNodes();
      setStatus((prev) => {
        const next = mergeNodePingResults(prev, res);
        onStatusChange?.(next);
        return next;
      });
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyPing(false); }
  };

  const handlePingProfile = async (profileId: string) => {
    if (busyPing || busyProfileId) return;
    setBusyPing(true);
    setBusyProfileId(profileId);
    try {
      const res = await pingTunnelProfile(profileId);
      setStatus((prev) => {
        const next = mergeNodePingResults(prev, res);
        onStatusChange?.(next);
        return next;
      });
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyPing(false); setBusyProfileId(null); }
  };

  const handleRefreshSubscription = async () => {
    if (busyRefresh) return;
    setBusyRefresh(true);
    try {
      const next = await refreshTunnelSubscription();
      setImported((prev) => prev ? { ...prev, name: next.profile_name?.trim() || prev.name, node_count: next.node_count } : null);
      applyStatus(next);
      onToast?.(copy.servers.refreshSuccessTitle, formatServerCountRu(next.node_count), "success");
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyRefresh(false); }
  };

  const handleRefreshProfile = async (profileId: string) => {
    if (busyRefresh || busyProfileId) return;
    setBusyRefresh(true);
    setBusyProfileId(profileId);
    try {
      const next = await refreshTunnelProfile(profileId);
      applyStatus(next);
      const count = next.profiles?.find((p) => p.id === profileId)?.nodes.length ?? next.node_count;
      onToast?.(copy.servers.refreshSuccessTitle, formatServerCountRu(count), "success");
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyRefresh(false); setBusyProfileId(null); }
  };

  const handleDeleteProfile = async (profileId: string) => {
    if (busyDeleteKey) return;
    setBusyDeleteKey(`profile:${profileId}`);
    try {
      const next = await deleteTunnelProfile(profileId);
      if (imported?.id === profileId) setImported(null);
      applyStatus(next);
      onToast?.("Подписка удалена", undefined, "info");
    } catch (err) { onToast?.(copy.title, humanizeTunnelError(err), "error"); }
    finally { setBusyDeleteKey(null); }
  };

  const handleDeleteNode = async (profileId: string, nodeName: string) => {
    if (busyDeleteKey) return;
    setBusyDeleteKey(`node:${profileId}:${nodeName}`);
    try {
      applyStatus(await deleteTunnelNode(profileId, nodeName));
      onToast?.("Сервер удалён", undefined, "info");
    } catch (err) { onToast?.(copy.title, humanizeTunnelError(err), "error"); }
    finally { setBusyDeleteKey(null); }
  };

  const handleModeSelect = async (mode: CoreTunnelMode) => {
    if (busyMode || status.tunnel_mode === mode) return;
    setBusyMode(true);
    try { applyStatus(await setTunnelMode(mode)); }
    catch (err) { onToast?.(copy.title, humanizeTunnelError(err), "error"); }
    finally { setBusyMode(false); }
  };

  const handleTransportChange = async (transport: CoreTunnelTransportMode) => {
    if (busyTransport) return;
    setBusyTransport(true);
    try {
      const wasError = isSingleSurfaceError(status);
      applyStatus(await setTunnelTransportMode(transport));
      if (transport === "pac_compat" && wasError) {
        onToast?.(copy.quarantine.fallbackDoneTitle, copy.quarantine.fallbackDoneBody, "info");
      }
    } catch (err) { onToast?.(copy.title, humanizeTunnelError(err), "error"); }
    finally { setBusyTransport(false); }
  };

  const handleRawInputChange = (val: string) => {
    setRawInput(val);
    if (importError) setImportError(null);
    if (happEncryptedError) setHappEncryptedError(false);
    if (softPrompt) setSoftPrompt(null);
    if (clipboardHint) setClipboardHint(null);
  };

  const handlePasteFromClipboard = async () => {
    setClipboardHint(null);
    setSoftPrompt(null);
    try {
      const readText = typeof navigator !== "undefined" ? navigator.clipboard?.readText?.bind(navigator.clipboard) : undefined;
      const text = readText ? await readText() : "";
      if (!text.trim()) { setClipboardHint(copy.import.clipboardFallbackHint); focusInputSoon(); return; }
      handleRawInputChange(text.trim());
      focusInputSoon();
    } catch { setClipboardHint(copy.import.clipboardFallbackHint); focusInputSoon(); }
  };

  const handleImport = async () => {
    if (importing) return;
    setImporting(true);
    try {
      await executeSmartTunnelImport({
        rawInput, target, hasProfile, onSubmitRouteOrPro, onStateSync, onToast,
        setRawInput, setInputExpanded, setImportError, setHappEncryptedError,
        setSoftPrompt, setClipboardHint, setImported, applyStatus,
        runGuardedStart: (runner, onSuccess) => runGuarded(runner, onSuccess),
        focusInputSoon,
      });
    } catch (err) {
      if (isHappEncryptedError(err)) setHappEncryptedError(true);
      else setImportError(humanizeTunnelImportError(err));
    } finally { setImporting(false); }
  };

  const handleSwitchToUserVpn = async () => {
    if (!onSwitchToUserVpn || switchingToUserVpn) return;
    setSwitchingToUserVpn(true);
    try {
      await onSwitchToUserVpn();
      setRawInput("");
      setHappEncryptedError(false);
      setImportError(null);
      setSoftPrompt(null);
    } finally { setSwitchingToUserVpn(false); }
  };

  const handleResetConnections = async () => {
    if (resetting) return;
    setResetting(true);
    try {
      const closed = await resetAiTunnelConnections();
      onToast?.(copy.transport.resetSuccessTitle, copy.transport.resetSuccessBody(closed), "info");
    } catch { onToast?.(copy.title, copy.import.genericError, "error"); }
    finally { setResetting(false); }
  };

  return {
    status, imported, hasProfile, rawInput, setRawInput: handleRawInputChange,
    target, setTarget, detected, showHappHint, inputExpanded, setInputExpanded,
    importError, setImportError, softPrompt, setSoftPrompt, clipboardHint, actionError, importing,
    switchingToUserVpn, busyLifecycle, busyMode, busyFailover, busyNode, busyPing, busyRefresh,
    busyProfileId, busyDeleteKey, busyTransport, resetting, supportOpen, setSupportOpen,
    pinConflict, busyRepin, confirmStrictRepin, cancelStrictRepin,
    resolvedInputRef, inputId, supportPanelId, focusInputSoon,
    handleToggleLifecycle, handleRetryTunnel, handleFailoverChange, handleSelectNode, handleSelectNodeInProfile,
    handlePingNodes, handlePingProfile, handleRefreshSubscription, handleRefreshProfile,
    handleDeleteProfile, handleDeleteNode, handleModeSelect, handleTransportChange,
    handlePasteFromClipboard, handleImport, handleSwitchToUserVpn, handleResetConnections,
  };
}

export type CoreTunnelController = ReturnType<typeof useCoreTunnelCard>;
