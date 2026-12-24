import type {
  CoreTunnelMode,
  CoreTunnelTransportMode,
  FailoverPolicy,
  ImportedTunnelProfileDto,
  StrictPinConflict,
  TunnelEventHandlers,
  TunnelNodePingDto,
  TunnelNodeSummaryDto,
  TunnelProfileSummaryDto,
  TunnelStatusDto,
} from "../../types/tunnel";
import { isTauri, tauriInvoke, tauriListen } from "./client";
import {
  DEFAULT_MOCK_TUNNEL_STATUS,
  MOCK_TUNNEL_IMPORTED_EVENT,
  MOCK_TUNNEL_STATUS_EVENT,
  mockDeleteTunnelNode,
  mockDeleteTunnelProfile,
  mockImportTunnelProfile,
  mockPingTunnelNodes,
  mockRefreshTunnelSubscription,
  mockSelectTunnelNode,
  mockSelectTunnelNodeInProfile,
  mockSetProviderTunnelNode,
  mockSetTunnelFailoverPolicy,
  mockSetTunnelMode,
  mockSetTunnelTransportMode,
  mockStartTunnel,
  mockStopTunnel,
  resetMockTunnelState,
  setMockTunnelStatus,
  syncMockScenarioFromUrl,
} from "./mocks/tunnel";

export type { StrictPinConflict, TunnelNodeSummaryDto, TunnelProfileSummaryDto };

export {
  DEFAULT_MOCK_TUNNEL_STATUS,
  MOCK_TUNNEL_IMPORTED_EVENT,
  MOCK_TUNNEL_STATUS_EVENT,
  resetMockTunnelState,
  setMockTunnelStatus,
};

export function parseStrictPinConflict(err: unknown): StrictPinConflict | null {
  const raw =
    typeof err === "string"
      ? err
      : err && typeof err === "object" && "message" in err && typeof (err as { message?: unknown }).message === "string"
        ? (err as { message: string }).message
        : "";
  const marker = "STRICT_PIN_CONFLICT:";
  const idx = raw.indexOf(marker);
  if (idx === -1) return null;
  const jsonPart = raw.slice(idx + marker.length).trim();
  const braceIdx = jsonPart.indexOf("{");
  if (braceIdx === -1) return null;
  try {
    const parsed = JSON.parse(jsonPart.slice(braceIdx)) as Partial<StrictPinConflict>;
    if (typeof parsed.pinned_ip !== "string" || typeof parsed.target_name !== "string") {
      return null;
    }
    return {
      pinned_ip: parsed.pinned_ip,
      pinned_country: typeof parsed.pinned_country === "string" ? parsed.pinned_country : null,
      target_name: parsed.target_name,
      target_exit_ip: typeof parsed.target_exit_ip === "string" ? parsed.target_exit_ip : null,
    };
  } catch {
    return null;
  }
}

export async function importTunnelProfile(raw: string): Promise<ImportedTunnelProfileDto> {
  if (isTauri()) return await tauriInvoke<ImportedTunnelProfileDto>("import_tunnel_profile", { raw });
  return mockImportTunnelProfile(raw);
}

export async function getTunnelStatus(): Promise<TunnelStatusDto> {
  if (isTauri()) return await tauriInvoke<TunnelStatusDto>("get_tunnel_status");
  return { ...syncMockScenarioFromUrl() };
}

export async function setTunnelMode(mode: CoreTunnelMode): Promise<TunnelStatusDto> {
  if (isTauri()) return await tauriInvoke<TunnelStatusDto>("set_tunnel_mode", { mode });
  return mockSetTunnelMode(mode);
}

export async function setTunnelTransportMode(transport: CoreTunnelTransportMode): Promise<TunnelStatusDto> {
  if (isTauri()) return await tauriInvoke<TunnelStatusDto>("set_tunnel_transport_mode", { transport });
  return mockSetTunnelTransportMode(transport);
}

export async function startTunnel(allowRepin?: boolean): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return allowRepin === undefined
      ? await tauriInvoke<TunnelStatusDto>("start_tunnel")
      : await tauriInvoke<TunnelStatusDto>("start_tunnel", { allowRepin });
  }
  return mockStartTunnel(Boolean(allowRepin));
}

export async function stopTunnel(): Promise<TunnelStatusDto> {
  if (isTauri()) return await tauriInvoke<TunnelStatusDto>("stop_tunnel");
  return mockStopTunnel();
}

export async function setTunnelFailoverPolicy(policy: FailoverPolicy): Promise<TunnelStatusDto> {
  if (isTauri()) return await tauriInvoke<TunnelStatusDto>("set_tunnel_failover_policy", { policy });
  return mockSetTunnelFailoverPolicy(policy);
}

export async function selectTunnelNode(node: string, allowRepin?: boolean): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return allowRepin === undefined
      ? await tauriInvoke<TunnelStatusDto>("select_tunnel_node", { node })
      : await tauriInvoke<TunnelStatusDto>("select_tunnel_node", { node, allowRepin });
  }
  return mockSelectTunnelNode(node, Boolean(allowRepin));
}

export async function pingTunnelNodes(): Promise<TunnelNodePingDto[]> {
  if (isTauri()) return await tauriInvoke<TunnelNodePingDto[]>("ping_tunnel_nodes");
  return mockPingTunnelNodes();
}

export async function refreshTunnelSubscription(): Promise<TunnelStatusDto> {
  if (isTauri()) return await tauriInvoke<TunnelStatusDto>("refresh_tunnel_subscription");
  return mockRefreshTunnelSubscription();
}

export async function deleteTunnelProfile(profileId: string): Promise<TunnelStatusDto> {
  if (isTauri()) return await tauriInvoke<TunnelStatusDto>("delete_tunnel_profile", { profileId });
  return mockDeleteTunnelProfile(profileId);
}

export async function deleteTunnelNode(profileId: string, nodeName: string): Promise<TunnelStatusDto> {
  if (isTauri()) return await tauriInvoke<TunnelStatusDto>("delete_tunnel_node", { profileId, nodeName });
  return mockDeleteTunnelNode(profileId, nodeName);
}

export async function refreshTunnelProfile(profileId: string): Promise<TunnelStatusDto> {
  if (isTauri()) return await tauriInvoke<TunnelStatusDto>("refresh_tunnel_profile", { profileId });
  return mockRefreshTunnelSubscription(profileId);
}

export async function pingTunnelProfile(profileId: string): Promise<TunnelNodePingDto[]> {
  if (isTauri()) return await tauriInvoke<TunnelNodePingDto[]>("ping_tunnel_profile", { profileId });
  return mockPingTunnelNodes(profileId);
}

export async function selectTunnelNodeInProfile(
  profileId: string,
  nodeName: string,
  allowRepin?: boolean,
): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<TunnelStatusDto>("select_tunnel_node_in_profile", {
      profileId,
      nodeName,
      ...(allowRepin === undefined ? {} : { allowRepin }),
    });
  }
  return mockSelectTunnelNodeInProfile(profileId, nodeName, Boolean(allowRepin));
}

export async function setProviderTunnelNode(provider: string, node: string | null): Promise<TunnelStatusDto> {
  if (isTauri()) return await tauriInvoke<TunnelStatusDto>("set_provider_tunnel_node", { provider, node });
  return mockSetProviderTunnelNode(provider, node);
}

export async function resetAiTunnelConnections(): Promise<number> {
  if (isTauri()) return await tauriInvoke<number>("reset_ai_tunnel_connections");
  return syncMockScenarioFromUrl().state === "running" ? 2 : 0;
}

export async function subscribeTunnelEvents(handlers: TunnelEventHandlers): Promise<() => void> {
  if (!isTauri()) {
    const cleanups: Array<() => void> = [];
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      if (handlers.onStatusChanged) {
        const onStatus = (e: Event) => {
          const detail = (e as CustomEvent<TunnelStatusDto>).detail;
          if (detail) handlers.onStatusChanged?.(detail);
        };
        window.addEventListener(MOCK_TUNNEL_STATUS_EVENT, onStatus);
        cleanups.push(() => window.removeEventListener(MOCK_TUNNEL_STATUS_EVENT, onStatus));
      }
      if (handlers.onProfileImported) {
        const onImported = (e: Event) => {
          const detail = (e as CustomEvent<ImportedTunnelProfileDto>).detail;
          if (detail) handlers.onProfileImported?.(detail);
        };
        window.addEventListener(MOCK_TUNNEL_IMPORTED_EVENT, onImported);
        cleanups.push(() => window.removeEventListener(MOCK_TUNNEL_IMPORTED_EVENT, onImported));
      }
    }
    return () => {
      for (const fn of cleanups) fn();
    };
  }

  let cancelled = false;
  const unlistenFns: Array<() => void> = [];
  const track = async <T>(eventName: string, callback?: (payload: T) => void) => {
    if (!callback) return;
    const unlisten = await tauriListen<T>(eventName, callback);
    if (cancelled) unlisten();
    else unlistenFns.push(unlisten);
  };

  await Promise.all([
    track<TunnelStatusDto>("tunnel://status-changed", handlers.onStatusChanged),
    track<ImportedTunnelProfileDto>("tunnel://profile-imported", handlers.onProfileImported),
  ]);

  return () => {
    cancelled = true;
    for (const unlisten of unlistenFns) {
      try { unlisten(); } catch { /* ignore */ }
    }
  };
}
