import type {
  CoreTunnelMode,
  CoreTunnelTransportMode,
  FailoverPolicy,
  ImportedTunnelProfileDto,
  TunnelNodeDto,
  TunnelNodePingDto,
  TunnelStatusDto,
} from "../../../types/tunnel";
import { mockOption } from "./state";

export const MOCK_TUNNEL_STATUS_EVENT = "zastava://mock-tunnel-status-changed";
export const MOCK_TUNNEL_IMPORTED_EVENT = "zastava://mock-tunnel-profile-imported";

const MOCK_QA_RICH_NODES: TunnelNodeDto[] = [
  {
    name: "Великобритания · Лондон",
    protocol: "VLESS",
    country_code: "GB",
    delay_ms: 42,
    alive: true,
    is_backup: false,
  },
  {
    name: "Нидерланды · Основной",
    protocol: "Hysteria2",
    country_code: "NL",
    delay_ms: 58,
    alive: true,
    is_backup: false,
  },
  {
    name: "Германия · Франкфурт",
    protocol: "Trojan",
    country_code: "DE",
    delay_ms: 71,
    alive: true,
    is_backup: false,
  },
  {
    name: "Финляндия · Резерв",
    protocol: "VLESS",
    country_code: "FI",
    delay_ms: null,
    alive: null,
    is_backup: true,
  },
];

const MOCK_QA_NODES = MOCK_QA_RICH_NODES.map((n) => n.name);

export const DEFAULT_MOCK_TUNNEL_STATUS: TunnelStatusDto = {
  state: "stopped",
  active_backend: "pac_compat",
  tunnel_mode: "smart_ai_tunnel",
  transport_mode: "auto",
  failover_policy: "manual",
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
  nodes: [],
  source_url_present: false,
  provider_nodes: {},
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
  const richNodes = MOCK_QA_RICH_NODES.map((n) => ({ ...n }));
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
        node_count: richNodes.length,
        active_node: MOCK_QA_NODES[1],
        available_nodes: [...MOCK_QA_NODES],
        nodes: richNodes,
        source_url_present: true,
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
        node_count: richNodes.length,
        active_node: MOCK_QA_NODES[0],
        available_nodes: [...MOCK_QA_NODES],
        nodes: richNodes,
        source_url_present: true,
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
        node_count: richNodes.length,
        active_node: MOCK_QA_NODES[0],
        available_nodes: [...MOCK_QA_NODES],
        nodes: richNodes,
        source_url_present: true,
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
  const nodeCount = isSubscription ? MOCK_QA_RICH_NODES.length : Math.max(1, lines.length);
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
  const nodes: TunnelNodeDto[] = imported.node_count > 1
    ? MOCK_QA_RICH_NODES.slice(0, Math.min(MOCK_QA_RICH_NODES.length, imported.node_count)).map((n) => ({ ...n }))
    : [{ name: imported.name, protocol: "VLESS", country_code: "NL", delay_ms: null, alive: null, is_backup: false }];
  const availableNodes = nodes.map((n) => n.name);
  mockTunnelStatus = {
    ...current,
    active_backend: effectiveBackend,
    channel_status: isRunning ? current.channel_status : "inactive",
    signing_gate_reason: current.signing_gate_reason ?? DEFAULT_MOCK_TUNNEL_STATUS.signing_gate_reason,
    profile_id: imported.id,
    profile_name: imported.name,
    node_count: imported.node_count,
    available_nodes: availableNodes,
    nodes,
    source_url_present: imported.source_kind === "subscription_url" || imported.source_kind === "happ_open",
    active_node: isRunning ? (current.active_node ?? availableNodes[0] ?? null) : (availableNodes[0] ?? null),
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
    active_node: current.active_node ?? null,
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
  mockTunnelStatus = {
    ...current,
    active_node: trimmed,
    channel_status: current.state === "running" ? "manual" : current.channel_status,
  };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockPingTunnelNodes(): TunnelNodePingDto[] {
  const current = syncMockScenarioFromUrl();
  const baseNodes = current.nodes && current.nodes.length > 0
    ? current.nodes
    : (current.available_nodes ?? []).map((name) => ({
        name, protocol: "VLESS", country_code: null, delay_ms: null, alive: null, is_backup: false,
      }));
  const sampleLatencies = [42, 58, 71, 89];
  const pings: TunnelNodePingDto[] = baseNodes.map((n, idx) => ({
    name: n.name,
    delay_ms: sampleLatencies[idx % sampleLatencies.length],
    alive: true,
    error: null,
  }));
  const updatedNodes: TunnelNodeDto[] = baseNodes.map((n, idx) => ({
    ...n,
    delay_ms: pings[idx].delay_ms,
    alive: pings[idx].alive,
  }));
  mockTunnelStatus = { ...current, nodes: updatedNodes };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return pings;
}

export function mockRefreshTunnelSubscription(): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  const refreshedNodes = MOCK_QA_RICH_NODES.map((n) => ({ ...n }));
  mockTunnelStatus = {
    ...current,
    nodes: refreshedNodes,
    available_nodes: refreshedNodes.map((n) => n.name),
    node_count: refreshedNodes.length,
    source_url_present: true,
  };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockSetProviderTunnelNode(provider: string, node: string | null): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  const nextProviderNodes = { ...(current.provider_nodes ?? {}) };
  const trimmed = node?.trim() ?? "";
  if (trimmed) {
    nextProviderNodes[provider] = trimmed;
  } else {
    delete nextProviderNodes[provider];
  }
  mockTunnelStatus = { ...current, provider_nodes: nextProviderNodes };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}
