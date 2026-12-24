import type {
  CoreTunnelMode,
  CoreTunnelTransportMode,
  FailoverPolicy,
  ImportedTunnelProfileDto,
  TunnelEventHandlers,
  TunnelNodePingDto,
  TunnelStatusDto,
} from "../../types/tunnel";
import { isTauri, tauriInvoke, tauriListen } from "./client";
import {
  DEFAULT_MOCK_TUNNEL_STATUS,
  MOCK_TUNNEL_IMPORTED_EVENT,
  MOCK_TUNNEL_STATUS_EVENT,
  mockImportTunnelProfile,
  mockPingTunnelNodes,
  mockRefreshTunnelSubscription,
  mockSelectTunnelNode,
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

export {
  DEFAULT_MOCK_TUNNEL_STATUS,
  MOCK_TUNNEL_IMPORTED_EVENT,
  MOCK_TUNNEL_STATUS_EVENT,
  resetMockTunnelState,
  setMockTunnelStatus,
};

export async function importTunnelProfile(
  raw: string,
): Promise<ImportedTunnelProfileDto> {
  if (isTauri()) {
    return await tauriInvoke<ImportedTunnelProfileDto>("import_tunnel_profile", {
      raw,
    });
  }
  return mockImportTunnelProfile(raw);
}

export async function getTunnelStatus(): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<TunnelStatusDto>("get_tunnel_status");
  }
  return { ...syncMockScenarioFromUrl() };
}

export async function setTunnelMode(
  mode: CoreTunnelMode,
): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<TunnelStatusDto>("set_tunnel_mode", { mode });
  }
  return mockSetTunnelMode(mode);
}

export async function setTunnelTransportMode(
  transport: CoreTunnelTransportMode,
): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<TunnelStatusDto>("set_tunnel_transport_mode", {
      transport,
    });
  }
  return mockSetTunnelTransportMode(transport);
}

export async function startTunnel(): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<TunnelStatusDto>("start_tunnel");
  }
  return mockStartTunnel();
}

export async function stopTunnel(): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<TunnelStatusDto>("stop_tunnel");
  }
  return mockStopTunnel();
}

export async function setTunnelFailoverPolicy(
  policy: FailoverPolicy,
): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<TunnelStatusDto>("set_tunnel_failover_policy", {
      policy,
    });
  }
  return mockSetTunnelFailoverPolicy(policy);
}

export async function selectTunnelNode(
  node: string,
): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<TunnelStatusDto>("select_tunnel_node", { node });
  }
  return mockSelectTunnelNode(node);
}

export async function pingTunnelNodes(): Promise<TunnelNodePingDto[]> {
  if (isTauri()) {
    return await tauriInvoke<TunnelNodePingDto[]>("ping_tunnel_nodes");
  }
  return mockPingTunnelNodes();
}

export async function refreshTunnelSubscription(): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<TunnelStatusDto>("refresh_tunnel_subscription");
  }
  return mockRefreshTunnelSubscription();
}

export async function setProviderTunnelNode(
  provider: string,
  node: string | null,
): Promise<TunnelStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<TunnelStatusDto>("set_provider_tunnel_node", {
      provider,
      node,
    });
  }
  return mockSetProviderTunnelNode(provider, node);
}

export async function resetAiTunnelConnections(): Promise<number> {
  if (isTauri()) {
    return await tauriInvoke<number>("reset_ai_tunnel_connections");
  }
  return syncMockScenarioFromUrl().state === "running" ? 2 : 0;
}

export async function subscribeTunnelEvents(
  handlers: TunnelEventHandlers,
): Promise<() => void> {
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
    if (cancelled) {
      unlisten();
    } else {
      unlistenFns.push(unlisten);
    }
  };

  await Promise.all([
    track<TunnelStatusDto>("tunnel://status-changed", handlers.onStatusChanged),
    track<ImportedTunnelProfileDto>("tunnel://profile-imported", handlers.onProfileImported),
  ]);

  return () => {
    cancelled = true;
    for (const unlisten of unlistenFns) {
      try {
        unlisten();
      } catch {
        // Игнорируем ошибку отписки при повторном размонтировании.
      }
    }
  };
}
