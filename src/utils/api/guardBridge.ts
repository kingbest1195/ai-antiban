import { isTauri, tauriInvoke, tauriListen } from "./client";

export interface GuardBridgeStatus {
  enabled: boolean;
  connected: boolean;
  device_label: string;
  endpoint_url: string;
  last_ack_at: number | null;
}

let mockGuardBridgeStatus: GuardBridgeStatus = {
  enabled: false,
  connected: false,
  device_label: "macOS Desktop",
  endpoint_url: "",
  last_ack_at: null,
};

const localGuardListeners = new Set<(status?: GuardBridgeStatus) => void>();

function notifyLocalGuardListeners(status: GuardBridgeStatus): void {
  const snapshot = { ...status };
  for (const listener of localGuardListeners) {
    try {
      listener(snapshot);
    } catch {
      // ignore listener errors
    }
  }
}

export function normalizeGuardPairingCode(raw: string): string {
  return raw.trim().replace(/[\s-]+/g, "").toUpperCase();
}

export function resetMockGuardBridgeStatus(): void {
  mockGuardBridgeStatus = {
    enabled: false,
    connected: false,
    device_label: "macOS Desktop",
    endpoint_url: "",
    last_ack_at: null,
  };
  notifyLocalGuardListeners(mockGuardBridgeStatus);
}

export async function getGuardBridgeStatus(): Promise<GuardBridgeStatus> {
  if (isTauri()) {
    return await tauriInvoke<GuardBridgeStatus>("get_guard_bridge_status");
  }
  return { ...mockGuardBridgeStatus };
}

export async function pairGuardBridge(code: string, deviceLabel?: string): Promise<GuardBridgeStatus> {
  const clean = normalizeGuardPairingCode(code);
  if (isTauri()) {
    const next = await tauriInvoke<GuardBridgeStatus>("pair_guard_bridge", {
      code: clean,
      deviceLabel: deviceLabel?.trim() || undefined,
    });
    notifyLocalGuardListeners(next);
    return next;
  }
  if (!/^[A-Z0-9]{6}$/.test(clean)) {
    throw new Error("Введите 6-значный код подключения из Telegram-бота.");
  }
  mockGuardBridgeStatus = {
    enabled: true,
    connected: true,
    device_label: deviceLabel?.trim() || mockGuardBridgeStatus.device_label || "macOS Desktop",
    endpoint_url: "https://zastava.site",
    last_ack_at: Math.floor(Date.now() / 1000),
  };
  notifyLocalGuardListeners(mockGuardBridgeStatus);
  return { ...mockGuardBridgeStatus };
}

export async function disconnectGuardBridge(): Promise<GuardBridgeStatus> {
  if (isTauri()) {
    const next = await tauriInvoke<GuardBridgeStatus>("disconnect_guard_bridge");
    notifyLocalGuardListeners(next);
    return next;
  }
  mockGuardBridgeStatus = {
    ...mockGuardBridgeStatus,
    enabled: false,
    connected: false,
    last_ack_at: null,
  };
  notifyLocalGuardListeners(mockGuardBridgeStatus);
  return { ...mockGuardBridgeStatus };
}

export async function onGuardBridgeChanged(
  handler: (status?: GuardBridgeStatus) => void,
): Promise<() => void> {
  localGuardListeners.add(handler);
  if (!isTauri()) {
    return () => {
      localGuardListeners.delete(handler);
    };
  }
  const unlisten = await tauriListen<GuardBridgeStatus>("guard-bridge://changed", handler);
  return () => {
    localGuardListeners.delete(handler);
    unlisten();
  };
}
