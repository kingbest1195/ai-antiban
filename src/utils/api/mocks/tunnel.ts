import type {
  CoreTunnelMode,
  CoreTunnelTransportMode,
  FailoverPolicy,
  ImportedTunnelProfileDto,
  TunnelStatusDto,
} from "../../../types/tunnel";
import { mockOption } from "./state";

export const MOCK_TUNNEL_STATUS_EVENT = "zastava://mock-tunnel-status-changed";
export const MOCK_TUNNEL_IMPORTED_EVENT = "zastava://mock-tunnel-profile-imported";

const MOCK_QA_NODES = [
  "Нидерланды · Основной",
  "Германия · Резерв",
  "Финляндия · XHTTP",
];

export const DEFAULT_MOCK_TUNNEL_STATUS: TunnelStatusDto = {
  state: "stopped",
  active_backend: "pac_compat",
  tunnel_mode: "smart_ai_tunnel",
  transport_mode: "auto",
  failover_policy: "auto_fallback",
  channel_status: "inactive",
  tun_available: false,
  signing_gate_reason: "Ожидание цифровой подписи приложения",
  profile_id: null,
  profile_name: null,
  node_count: 0,
  integrity_error: null,
  fail_closed_active: false,
  active_node: null,
  available_nodes: [],
  last_error: null,
  mixed_port: null,
  tun_elevated: false,
};

let mockTunnelStatus: TunnelStatusDto = { ...DEFAULT_MOCK_TUNNEL_STATUS };
let appliedUrlScenario: string | null = null;
let explicitOverrideActive = false;

export function emitMockTunnelEvent<T>(eventName: string, detail: T): void {
  if (
    typeof window !== "undefined" &&
    typeof window.dispatchEvent === "function" &&
    typeof CustomEvent === "function"
  ) {
    window.dispatchEvent(new CustomEvent<T>(eventName, { detail }));
  }
}

function buildMockTunnelScenario(scenario: string): TunnelStatusDto {
  switch (scenario.trim().toLowerCase()) {
    case "quarantined":
      return {
        ...DEFAULT_MOCK_TUNNEL_STATUS,
        state: "quarantined",
        active_backend: "pac_compat",
        channel_status: "inactive",
        integrity_error: "Модуль туннеля удалён или заблокирован защитой системы",
        fail_closed_active: true,
        last_error: "Модуль туннеля заблокирован защитой системы",
      };
    case "backup_stable":
      return {
        ...DEFAULT_MOCK_TUNNEL_STATUS,
        state: "running",
        active_backend: "mixed_port_sidecar",
        channel_status: "backup_stable",
        failover_policy: "auto_fallback",
        profile_id: "tun_qa_backup",
        profile_name: "Профиль QA (резервный)",
        node_count: 3,
        active_node: MOCK_QA_NODES[1],
        available_nodes: [...MOCK_QA_NODES],
        mixed_port: 17890,
      };
    case "wintun":
      return {
        ...DEFAULT_MOCK_TUNNEL_STATUS,
        state: "running",
        active_backend: "tun_gated",
        channel_status: "primary",
        failover_policy: "auto_fallback",
        tun_available: true,
        tun_elevated: true,
        signing_gate_reason: null,
        profile_id: "tun_qa_wintun",
        profile_name: "Системный профиль QA",
        node_count: 3,
        active_node: MOCK_QA_NODES[0],
        available_nodes: [...MOCK_QA_NODES],
        mixed_port: 17890,
      };
    case "running":
    case "primary":
      return {
        ...DEFAULT_MOCK_TUNNEL_STATUS,
        state: "running",
        active_backend: "mixed_port_sidecar",
        channel_status: "primary",
        failover_policy: "auto_fallback",
        profile_id: "tun_qa_primary",
        profile_name: "Профиль QA",
        node_count: 3,
        active_node: MOCK_QA_NODES[0],
        available_nodes: [...MOCK_QA_NODES],
        mixed_port: 17890,
      };
    case "error":
      return {
        ...DEFAULT_MOCK_TUNNEL_STATUS,
        state: "error",
        active_backend: "pac_compat",
        channel_status: "inactive",
        fail_closed_active: true,
        last_error: "Не удалось запустить маршрут: проверьте профиль или настройки сети",
      };
    default:
      return { ...DEFAULT_MOCK_TUNNEL_STATUS };
  }
}

export function syncMockScenarioFromUrl(): TunnelStatusDto {
  if (!explicitOverrideActive) {
    const urlScenario = mockOption("mockTunnel");
    if (urlScenario && urlScenario !== appliedUrlScenario) {
      mockTunnelStatus = buildMockTunnelScenario(urlScenario);
      appliedUrlScenario = urlScenario;
    }
  }
  return mockTunnelStatus;
}

export function setMockTunnelStatus(next: Partial<TunnelStatusDto>): TunnelStatusDto {
  explicitOverrideActive = true;
  mockTunnelStatus = { ...mockTunnelStatus, ...next };
  return { ...mockTunnelStatus };
}

export function resetMockTunnelState(): void {
  explicitOverrideActive = false;
  appliedUrlScenario = null;
  mockTunnelStatus = { ...DEFAULT_MOCK_TUNNEL_STATUS };
}

function unwrapHappAdd(raw: string): string | null {
  const trimmed = raw.trim();
  const prefix = "happ://add/";
  if (!trimmed.toLowerCase().startsWith(prefix)) return null;
  const rest = trimmed.slice(prefix.length).trim();
  if (!rest) throw new Error("INVALID_FORMAT: Пустая ссылка happ://add/.");
  try {
    const decoded = decodeURIComponent(rest);
    if (decoded.includes("://") || !rest.includes("://")) return decoded;
  } catch {
    // Оставляем исходную строку, если percent-decoding невалиден.
  }
  return rest;
}

function validateMockSubscriptionUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("UNSAFE_SUBSCRIPTION_URL: Некорректная ссылка подписки.");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("UNSAFE_SUBSCRIPTION_URL: Ссылка подписки должна использовать https://.");
  }
  if (parsed.username || parsed.password || !parsed.hostname) {
    throw new Error("UNSAFE_SUBSCRIPTION_URL: Небезопасная ссылка подписки.");
  }
  return parsed;
}

function inferMockProfile(raw: string): ImportedTunnelProfileDto {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (!trimmed) throw new Error("EMPTY_INPUT: Вставьте ключ, ссылку или конфигурацию.");
  if (lower.startsWith("happ://crypt")) {
    throw new Error("PROPRIETARY_HAPP: Зашифрованная ссылка Happ не поддерживается напрямую.");
  }
  const happInner = unwrapHappAdd(trimmed);
  const effective = happInner ?? trimmed;
  const effectiveLower = effective.toLowerCase();
  if (effectiveLower.startsWith("happ://crypt")) {
    throw new Error("PROPRIETARY_HAPP: Зашифрованная ссылка Happ не поддерживается напрямую.");
  }
  const isSubscription = effectiveLower.startsWith("https://") || effectiveLower.startsWith("http://");
  if (isSubscription) validateMockSubscriptionUrl(effective);

  const lines = effective.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith("#"));
  const hasOutlinePrefix = effectiveLower.includes("prefix=");
  const isZastava = effectiveLower.startsWith("zastava://");
  const isSingbox = effective.startsWith("{") || effective.startsWith("[");
  const isAmneziaWg = effectiveLower.includes("[interface]") && effectiveLower.includes("[peer]");
  const isClashYaml = effectiveLower.includes("proxies:");
  const nodeCount = isSubscription ? 3 : Math.max(1, lines.length);
  const id = `tun_${Math.abs(trimmed.length * 31 + nodeCount).toString(16)}`;
  const sourceKind = happInner ? "happ_open" : isZastava ? "zastava" : isSubscription ? "subscription_url"
    : isSingbox ? "singbox_json" : isAmneziaWg ? "amnezia_wg" : isClashYaml ? "clash_yaml" : "uri_list";
  const name = happInner ? "Подписка Happ" : isZastava ? "Профиль Заставы"
    : isSubscription ? "Подписка маршрутов" : nodeCount > 1 ? `Список узлов (${nodeCount})` : "Импортированный маршрут";

  return { id, name, source_kind: sourceKind, node_count: nodeCount, has_outline_prefix: hasOutlinePrefix, protocols_summary: isZastava ? "https" : "mixed", error_code: null };
}

export function mockImportTunnelProfile(raw: string): ImportedTunnelProfileDto {
  const current = syncMockScenarioFromUrl();
  const imported = inferMockProfile(raw);
  const isRunning = current.state === "running";
  const effectiveBackend = current.transport_mode === "pac_compat" ? "pac_compat"
    : isRunning ? current.active_backend : current.tun_available ? "mixed_port_sidecar" : "pac_compat";
  const availableNodes = imported.node_count > 1
    ? MOCK_QA_NODES.slice(0, Math.min(MOCK_QA_NODES.length, imported.node_count))
    : [imported.name];
  mockTunnelStatus = {
    ...current,
    active_backend: effectiveBackend,
    channel_status: isRunning ? current.channel_status : "inactive",
    signing_gate_reason: current.signing_gate_reason ?? DEFAULT_MOCK_TUNNEL_STATUS.signing_gate_reason,
    profile_id: imported.id,
    profile_name: imported.name,
    node_count: imported.node_count,
    available_nodes: availableNodes,
    active_node: isRunning ? (current.active_node ?? availableNodes[0] ?? null) : null,
    last_error: null,
  };
  emitMockTunnelEvent(MOCK_TUNNEL_IMPORTED_EVENT, imported);
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return imported;
}

export function mockSetTunnelMode(mode: CoreTunnelMode): TunnelStatusDto {
  mockTunnelStatus = { ...syncMockScenarioFromUrl(), tunnel_mode: mode };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockSetTunnelTransportMode(transport: CoreTunnelTransportMode): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  const isQuarantinedOrError = current.state === "quarantined" || current.state === "error" || Boolean(current.integrity_error);
  if (transport === "pac_compat") {
    mockTunnelStatus = {
      ...current,
      transport_mode: "pac_compat",
      active_backend: "pac_compat",
      state: current.state === "running" || isQuarantinedOrError ? "stopped" : current.state,
      channel_status: "inactive",
      integrity_error: null,
      fail_closed_active: false,
      active_node: null,
      mixed_port: null,
      tun_elevated: false,
      last_error: null,
    };
  } else {
    const isRunning = current.state === "running";
    mockTunnelStatus = {
      ...current,
      transport_mode: transport,
      active_backend: isRunning ? (current.tun_available ? "tun_gated" : "mixed_port_sidecar") : (current.tun_available ? "mixed_port_sidecar" : "pac_compat"),
    };
  }
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockStartTunnel(): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  const nodes = current.available_nodes ?? [];
  if (current.transport_mode !== "pac_compat" && nodes.length === 0 && !current.profile_id) {
    throw new Error("Сначала импортируйте профиль туннеля (ключ или подписку).");
  }
  mockTunnelStatus = {
    ...current,
    state: "running",
    active_backend: current.transport_mode === "pac_compat" ? "pac_compat" : current.tun_available ? "tun_gated" : "mixed_port_sidecar",
    channel_status: current.failover_policy === "manual" ? "manual" : "primary",
    active_node: current.active_node ?? nodes[0] ?? null,
    mixed_port: current.transport_mode === "pac_compat" ? null : (current.mixed_port ?? 17890),
    tun_elevated: current.tun_available && current.transport_mode !== "pac_compat",
    integrity_error: null,
    fail_closed_active: false,
    last_error: null,
  };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockStopTunnel(): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  mockTunnelStatus = {
    ...current,
    state: "stopped",
    active_backend: current.transport_mode === "pac_compat" ? "pac_compat" : current.tun_available ? "mixed_port_sidecar" : "pac_compat",
    channel_status: "inactive",
    active_node: null,
    mixed_port: null,
    tun_elevated: false,
  };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockSetTunnelFailoverPolicy(policy: FailoverPolicy): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  mockTunnelStatus = {
    ...current,
    failover_policy: policy,
    channel_status: current.state === "running"
      ? (policy === "manual" ? "manual" : (current.channel_status === "manual" ? "primary" : current.channel_status))
      : "inactive",
  };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockSelectTunnelNode(node: string): TunnelStatusDto {
  const trimmed = node.trim();
  if (!trimmed) throw new Error("Имя узла не может быть пустым.");
  const current = syncMockScenarioFromUrl();
  if (current.state !== "running") throw new Error("Туннель не запущен.");
  mockTunnelStatus = { ...current, active_node: trimmed, channel_status: "manual" };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}
