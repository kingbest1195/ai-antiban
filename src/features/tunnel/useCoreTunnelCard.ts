import { type RefObject, useEffect, useId, useState } from "react";
import { tunnel as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import type {
  CoreTunnelMode,
  CoreTunnelTransportMode,
  FailoverPolicy,
  ImportedTunnelProfileDto,
  TunnelStatusDto,
} from "../../types/tunnel";
import { normalizeSetupBundleInput } from "../../utils/api/setupBundle";
import {
  DEFAULT_MOCK_TUNNEL_STATUS,
  getTunnelStatus,
  importTunnelProfile,
  pingTunnelNodes,
  refreshTunnelSubscription,
  resetAiTunnelConnections,
  selectTunnelNode,
  setTunnelFailoverPolicy,
  setTunnelMode,
  setTunnelTransportMode,
  startTunnel,
  stopTunnel,
  subscribeTunnelEvents,
} from "../../utils/api/tunnel";
import { detectTunnelSmartInput, type TunnelSmartTarget } from "../connect/keyInputDetection";
import { requestSetupBundlePreview } from "../supporter/useV33DeepLinks";
import {
  formatServerCountRu,
  humanizeTunnelError,
  humanizeTunnelImportError,
  isHappEncryptedError,
  isSingleSurfaceError,
} from "./tunnelHelpers";

export interface UseCoreTunnelCardOptions {
  initialStatus?: TunnelStatusDto;
  initialImported?: ImportedTunnelProfileDto | null;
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
  const [busyTransport, setBusyTransport] = useState<boolean>(false);
  const [resetting, setResetting] = useState<boolean>(false);
  const [supportOpen, setSupportOpen] = useState<boolean>(false);
  const [fallbackInputRef] = useState<{ current: HTMLInputElement | null }>(() => ({ current: null }));
  const resolvedInputRef = smartInputRef ?? fallbackInputRef;
  const inputId = useId();
  const supportPanelId = useId();

  useEffect(() => {
    if (initialStatus) return;
    let active = true;
    getTunnelStatus()
      .then((next) => {
        if (active) {
          setStatus(next);
          onStatusChange?.(next);
        }
      })
      .catch(() => {});
    return () => { active = false; };
  }, [initialStatus, onStatusChange]);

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
    return () => {
      active = false;
      unlisten?.();
    };
  }, [onStatusChange]);

  const detected = detectTunnelSmartInput(rawInput);
  const showHappHint = detected.kind === "happ_encrypted" || happEncryptedError;
  const hasProfile = Boolean(
    imported?.name ||
      status.profile_id ||
      status.profile_name ||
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

  const handleToggleLifecycle = async () => {
    if (busyLifecycle || status.state === "starting") return;
    const isRunning = status.state === "running";
    if (!isRunning && !hasProfile) {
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
      const next = isRunning ? await stopTunnel() : await startTunnel();
      applyStatus(next);
      onToast?.(isRunning ? copy.controls.stoppedTitle : copy.controls.startedTitle, undefined, "info");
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
      if (status.failover_policy === "auto_fallback" && status.state === "running") {
        await setTunnelFailoverPolicy("manual");
      }
      applyStatus(await selectTunnelNode(trimmed));
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyNode(false); }
  };

  const handlePingNodes = async () => {
    if (busyPing) return;
    setBusyPing(true);
    try {
      const results = await pingTunnelNodes();
      const byName = new Map(results.map((item) => [item.name, item]));
      setStatus((prev) => {
        const baseNodes =
          prev.nodes && prev.nodes.length > 0
            ? prev.nodes
            : (prev.available_nodes ?? []).map((name) => ({
                name,
                protocol: "",
                country_code: null,
                delay_ms: null,
                alive: null,
                is_backup: false,
              }));
        const nextNodes = baseNodes.map((n) => {
          const hit = byName.get(n.name);
          return hit ? { ...n, delay_ms: hit.delay_ms ?? null, alive: hit.alive } : n;
        });
        const next = { ...prev, nodes: nextNodes };
        onStatusChange?.(next);
        return next;
      });
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyPing(false); }
  };

  const handleRefreshSubscription = async () => {
    if (busyRefresh) return;
    setBusyRefresh(true);
    try {
      const next = await refreshTunnelSubscription();
      setImported((prev) =>
        prev
          ? {
              ...prev,
              name: next.profile_name?.trim() || prev.name,
              node_count: next.node_count,
            }
          : null,
      );
      applyStatus(next);
      onToast?.(
        copy.servers.refreshSuccessTitle,
        formatServerCountRu(next.node_count),
        "success",
      );
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setActionError(msg);
      onToast?.(copy.title, msg, "error");
    } finally { setBusyRefresh(false); }
  };

  const handleModeSelect = async (mode: CoreTunnelMode) => {
    if (busyMode || status.tunnel_mode === mode) return;
    setBusyMode(true);
    try { applyStatus(await setTunnelMode(mode)); }
    catch (err) { onToast?.(copy.title, humanizeTunnelImportError(err), "error"); }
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
    } catch (err) {
      onToast?.(copy.title, humanizeTunnelImportError(err), "error");
    } finally {
      setBusyTransport(false);
    }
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
      if (!text.trim()) {
        setClipboardHint(copy.import.clipboardFallbackHint);
        focusInputSoon();
        return;
      }
      handleRawInputChange(text.trim());
      focusInputSoon();
    } catch {
      setClipboardHint(copy.import.clipboardFallbackHint);
      focusInputSoon();
    }
  };

  const handleImport = async () => {
    if (importing) return;
    const trimmed = rawInput.trim();
    if (!trimmed) {
      if (!hasProfile) {
        setImportError(null);
        setSoftPrompt(copy.import.emptyPrompt);
      } else {
        setImportError(copy.import.emptyError);
        setSoftPrompt(null);
      }
      focusInputSoon();
      return;
    }
    const current = detectTunnelSmartInput(trimmed);
    if (current.handler === "happ_encrypted") {
      setImportError(null);
      setSoftPrompt(null);
      setHappEncryptedError(true);
      return;
    }
    setImportError(null);
    setHappEncryptedError(false);
    setSoftPrompt(null);
    setClipboardHint(null);
    setImporting(true);
    try {
      if (current.handler === "route_or_pro") {
        if (onSubmitRouteOrPro) {
          const res = await onSubmitRouteOrPro(current.normalized, target);
          if (!res.ok) {
            if (isHappEncryptedError(res.error)) setHappEncryptedError(true);
            else setImportError(res.error || copy.import.genericError);
            return;
          }
          setRawInput("");
          setInputExpanded(false);
          void onStateSync?.();
          return;
        }
        if (current.kind === "setup_bundle") {
          requestSetupBundlePreview(normalizeSetupBundleInput(current.normalized));
          setRawInput("");
          setInputExpanded(false);
          return;
        }
        if (current.kind !== "zastava_route") {
          setImportError(copy.import.genericError);
          return;
        }
      }
      const profile = await importTunnelProfile(current.normalized);
      if (profile.error_code) {
        if (isHappEncryptedError(profile.error_code)) setHappEncryptedError(true);
        else setImportError(humanizeTunnelImportError(profile.error_code));
        return;
      }
      setImported(profile);
      setRawInput("");
      setInputExpanded(false);
      const nextStatus = await getTunnelStatus();
      const canAutoStart =
        !hasProfile &&
        nextStatus.state !== "running" &&
        nextStatus.state !== "starting" &&
        profile.node_count > 0;
      if (canAutoStart) {
        try {
          const started = await startTunnel();
          applyStatus(started);
          onToast?.(
            copy.controls.startedTitle,
            `${profile.name} (${formatServerCountRu(profile.node_count)})`,
            "success",
          );
          return;
        } catch {
          applyStatus(nextStatus);
          onToast?.(
            copy.import.importedToastTitle,
            `${profile.name} (${formatServerCountRu(profile.node_count)}) — ${copy.import.readyToConnectHint}`,
            "success",
          );
          return;
        }
      }
      applyStatus(nextStatus);
      onToast?.(copy.import.importedToastTitle, `${profile.name} (${formatServerCountRu(profile.node_count)})`, "success");
    } catch (err) {
      if (isHappEncryptedError(err)) setHappEncryptedError(true);
      else setImportError(humanizeTunnelImportError(err));
    } finally {
      setImporting(false);
    }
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
    } finally {
      setSwitchingToUserVpn(false);
    }
  };

  const handleToggleReplaceKey = () => {
    const next = !inputExpanded;
    setInputExpanded(next);
    if (next) focusInputSoon();
  };

  const handleResetConnections = async () => {
    if (resetting) return;
    setResetting(true);
    try {
      const closed = await resetAiTunnelConnections();
      onToast?.(copy.transport.resetSuccessTitle, copy.transport.resetSuccessBody(closed), "info");
    } catch {
      onToast?.(copy.title, copy.import.genericError, "error");
    } finally {
      setResetting(false);
    }
  };

  return {
    status, imported, hasProfile, rawInput, setRawInput: handleRawInputChange,
    target, setTarget, detected, showHappHint, inputExpanded, setInputExpanded,
    importError, setImportError, softPrompt, clipboardHint, actionError, importing,
    switchingToUserVpn, busyLifecycle, busyMode, busyFailover, busyNode, busyPing, busyRefresh, busyTransport,
    resetting, supportOpen, setSupportOpen, resolvedInputRef, inputId, supportPanelId,
    handleToggleLifecycle, handleFailoverChange, handleSelectNode, handlePingNodes, handleRefreshSubscription,
    handleModeSelect, handleTransportChange, handlePasteFromClipboard, handleImport,
    handleSwitchToUserVpn, handleToggleReplaceKey, handleResetConnections,
  };
}
