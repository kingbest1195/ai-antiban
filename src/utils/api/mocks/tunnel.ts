import type {
  CoreTunnelMode,
  CoreTunnelTransportMode,
  FailoverPolicy,
  ImportedTunnelProfileDto,
  StrictPinConflict,
  TunnelNodeDto,
  TunnelNodePingDto,
  TunnelProfileSummaryDto,
  TunnelStatusDto,
} from "../../../types/tunnel";
import { mockOption } from "./state";
import {
  MOCK_QA_RICH_NODES,
  buildDefaultMockProfiles,
  findProfileForNode,
  rebuildStatusFromProfiles,
} from "./tunnelLibrary";

export const MOCK_TUNNEL_STATUS_EVENT = "zastava://mock-tunnel-status-changed";
export const MOCK_TUNNEL_IMPORTED_EVENT = "zastava://mock-tunnel-profile-imported";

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
  profiles: [],
  source_url_present: false,
  provider_nodes: {},
};

let mockTunnelStatus: TunnelStatusDto = { ...DEFAULT_MOCK_TUNNEL_STATUS };
let appliedUrlScenario: string | null = null;
let explicitOverrideActive = false;

export function emitMockTunnelEvent<T>(eventName: string, detail: T): void {
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
    window.dispatchEvent(new CustomEvent<T>(eventName, { detail }));
  }
}

function buildMockTunnelScenario(scenario: string): TunnelStatusDto {
  const richNodes = MOCK_QA_RICH_NODES.map((n) => ({ ...n }));
  const key = scenario.trim().toLowerCase();
  if (key === "library" || key === "multi") {
    const profiles = buildDefaultMockProfiles();
    return rebuildStatusFromProfiles(
      {
        ...DEFAULT_MOCK_TUNNEL_STATUS,
        state: "running",
        active_backend: "mixed_port_sidecar",
        channel_status: "primary",
        failover_policy: "manual",
        mixed_port: 17890,
      },
      profiles,
      profiles[0].nodes[0].name,
    );
  }
  switch (key) {
    case "quarantined":
      return {
        ...DEFAULT_MOCK_TUNNEL_STATUS,
        state: "quarantined",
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
  } catch { /* keep raw */ }
  return rest;
}

function validateMockSubscriptionUrl(rawUrl: string): URL {
  let parsed: URL;
  try { parsed = new URL(rawUrl); } catch { throw new Error("UNSAFE_SUBSCRIPTION_URL: Некорректная ссылка подписки."); }
  if (parsed.protocol !== "https:") throw new Error("UNSAFE_SUBSCRIPTION_URL: Ссылка подписки должна использовать https://.");
  if (parsed.username || parsed.password || !parsed.hostname) throw new Error("UNSAFE_SUBSCRIPTION_URL: Небезопасная ссылка подписки.");
  return parsed;
}

function inferMockProfile(raw: string): ImportedTunnelProfileDto {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (!trimmed) throw new Error("EMPTY_INPUT: Вставьте ключ, ссылку или конфигурацию.");
  if (lower.startsWith("happ://crypt")) throw new Error("PROPRIETARY_HAPP: Зашифрованная ссылка Happ не поддерживается напрямую.");
  const happInner = unwrapHappAdd(trimmed);
  const effective = happInner ?? trimmed;
  const effectiveLower = effective.toLowerCase();
  if (effectiveLower.startsWith("happ://crypt")) throw new Error("PROPRIETARY_HAPP: Зашифрованная ссылка Happ не поддерживается напрямую.");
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
  const isSub = imported.source_kind === "subscription_url" || imported.source_kind === "happ_open" || imported.node_count > 1;
  const nodes: TunnelNodeDto[] = imported.node_count > 1
    ? MOCK_QA_RICH_NODES.slice(0, Math.min(MOCK_QA_RICH_NODES.length, imported.node_count)).map((n) => ({ ...n }))
    : [{ name: imported.name, protocol: "VLESS", country_code: "NL", delay_ms: null, alive: null, is_backup: false }];

  const existingProfiles = (current.profiles ?? []).filter((p) => p.id !== imported.id);
  const newProfile: TunnelProfileSummaryDto = {
    id: imported.id,
    name: imported.name,
    kind: isSub ? "subscription" : "standalone",
    has_source_url: imported.source_kind === "subscription_url" || imported.source_kind === "happ_open",
    updated_at: Math.floor(Date.now() / 1000),
    nodes: nodes.map((n) => ({
      name: n.name,
      display_name: n.name,
      protocol: n.protocol || "VLESS",
      country_code: n.country_code ?? null,
      exit_ip: null,
      latency_ms: n.delay_ms ?? null,
      profile_id: imported.id,
    })),
  };
  const nextProfiles = [...existingProfiles, newProfile];
  mockTunnelStatus = rebuildStatusFromProfiles(
    {
      ...current,
      active_backend: current.transport_mode === "pac_compat" ? "pac_compat" : current.state === "running" ? current.active_backend : current.tun_available ? "mixed_port_sidecar" : "pac_compat",
      signing_gate_reason: current.signing_gate_reason ?? DEFAULT_MOCK_TUNNEL_STATUS.signing_gate_reason,
      last_error: null,
    },
    nextProfiles,
    current.active_node ?? newProfile.nodes[0]?.name ?? null,
  );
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
  const isError = current.state === "quarantined" || current.state === "error" || Boolean(current.integrity_error);
  mockTunnelStatus = transport === "pac_compat"
    ? { ...current, transport_mode: "pac_compat", active_backend: "pac_compat", state: current.state === "running" || isError ? "stopped" : current.state, channel_status: "inactive", integrity_error: null, fail_closed_active: false, active_node: null, mixed_port: null, tun_elevated: false, last_error: null }
    : { ...current, transport_mode: transport, active_backend: current.state === "running" ? (current.tun_available ? "tun_gated" : "mixed_port_sidecar") : (current.tun_available ? "mixed_port_sidecar" : "pac_compat") };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockStartTunnel(allowRepin = false): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  const nodes = current.available_nodes ?? [];
  if (current.transport_mode !== "pac_compat" && nodes.length === 0 && !current.profile_id) {
    throw new Error("Сначала импортируйте профиль туннеля (ключ или подписку).");
  }
  if (!allowRepin && mockOption("mockPinConflict") === "1") {
    const payload: StrictPinConflict = {
      pinned_ip: "70.34.208.239",
      pinned_country: "SE",
      target_name: current.active_node ?? nodes[0] ?? "Сервер",
      target_exit_ip: "45.142.212.61",
    };
    throw new Error(`STRICT_PIN_CONFLICT:${JSON.stringify(payload)}`);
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
  mockTunnelStatus = { ...current, state: "stopped", active_backend: current.transport_mode === "pac_compat" ? "pac_compat" : current.tun_available ? "mixed_port_sidecar" : "pac_compat", channel_status: "inactive", mixed_port: null, tun_elevated: false };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockSetTunnelFailoverPolicy(policy: FailoverPolicy): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  mockTunnelStatus = { ...current, failover_policy: policy, channel_status: current.state === "running" ? (policy === "manual" ? "manual" : (current.channel_status === "manual" ? "primary" : current.channel_status)) : "inactive" };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockSelectTunnelNode(node: string, allowRepin = false): TunnelStatusDto {
  const trimmed = node.trim();
  if (!trimmed) throw new Error("Имя узла не может быть пустым.");
  const current = syncMockScenarioFromUrl();
  if (!allowRepin && mockOption("mockPinConflict") === "1" && current.active_node !== trimmed) {
    const payload: StrictPinConflict = {
      pinned_ip: "70.34.208.239",
      pinned_country: "SE",
      target_name: trimmed,
      target_exit_ip: "45.142.212.61",
    };
    throw new Error(`STRICT_PIN_CONFLICT:${JSON.stringify(payload)}`);
  }
  const owner = current.profiles ? findProfileForNode(current.profiles, trimmed)?.profile : null;
  mockTunnelStatus = {
    ...current,
    profile_id: owner?.id ?? current.profile_id,
    profile_name: owner?.name ?? current.profile_name,
    source_url_present: owner ? owner.has_source_url : current.source_url_present,
    active_node: trimmed,
    channel_status: current.state === "running" ? "manual" : current.channel_status,
  };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockPingTunnelNodes(profileId?: string): TunnelNodePingDto[] {
  const current = syncMockScenarioFromUrl();
  const sampleLatencies = [42, 58, 71, 89];
  const baseNodes = current.nodes && current.nodes.length > 0
    ? current.nodes
    : (current.available_nodes ?? []).map((name) => ({ name, protocol: "VLESS", country_code: null, delay_ms: null, alive: null, is_backup: false }));
  const targetNames = profileId && current.profiles
    ? new Set(current.profiles.find((p) => p.id === profileId)?.nodes.map((n) => n.name) ?? [])
    : null;
  const pings: TunnelNodePingDto[] = baseNodes
    .filter((n) => !targetNames || targetNames.has(n.name))
    .map((n, idx) => ({ name: n.name, delay_ms: sampleLatencies[idx % sampleLatencies.length], alive: true, error: null }));
  const byName = new Map(pings.map((p) => [p.name, p]));
  const updatedNodes = baseNodes.map((n) => {
    const hit = byName.get(n.name);
    return hit ? { ...n, delay_ms: hit.delay_ms, alive: hit.alive } : n;
  });
  const updatedProfiles = current.profiles?.map((prof) => ({
    ...prof,
    nodes: prof.nodes.map((n) => {
      const hit = byName.get(n.name);
      return hit ? { ...n, latency_ms: hit.delay_ms ?? null } : n;
    }),
  }));
  mockTunnelStatus = { ...current, nodes: updatedNodes, ...(updatedProfiles ? { profiles: updatedProfiles } : {}) };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return pings;
}

export function mockRefreshTunnelSubscription(profileId?: string): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  if (current.profiles && current.profiles.length > 0) {
    const now = Math.floor(Date.now() / 1000);
    const nextProfiles = current.profiles.map((p) =>
      !profileId || p.id === profileId ? { ...p, updated_at: now } : p,
    );
    mockTunnelStatus = rebuildStatusFromProfiles(current, nextProfiles, current.active_node);
  } else {
    const refreshedNodes = MOCK_QA_RICH_NODES.map((n) => ({ ...n }));
    mockTunnelStatus = { ...current, nodes: refreshedNodes, available_nodes: refreshedNodes.map((n) => n.name), node_count: refreshedNodes.length, source_url_present: true };
  }
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockDeleteTunnelProfile(profileId: string): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  const nextProfiles = (current.profiles ?? []).filter((p) => p.id !== profileId);
  mockTunnelStatus = rebuildStatusFromProfiles(current, nextProfiles);
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockDeleteTunnelNode(profileId: string, nodeName: string): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  const nextProfiles = (current.profiles ?? [])
    .map((p) => p.id === profileId ? { ...p, nodes: p.nodes.filter((n) => n.name !== nodeName && n.display_name !== nodeName) } : p)
    .filter((p) => p.nodes.length > 0);
  mockTunnelStatus = rebuildStatusFromProfiles(current, nextProfiles);
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}

export function mockSelectTunnelNodeInProfile(profileId: string, nodeName: string, allowRepin = false): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  const hit = current.profiles?.find((p) => p.id === profileId)?.nodes.find((n) => n.name === nodeName || n.display_name === nodeName);
  return mockSelectTunnelNode(hit?.name ?? nodeName, allowRepin);
}

export function mockSetProviderTunnelNode(provider: string, node: string | null): TunnelStatusDto {
  const current = syncMockScenarioFromUrl();
  const nextProviderNodes = { ...(current.provider_nodes ?? {}) };
  const trimmed = node?.trim() ?? "";
  if (trimmed) nextProviderNodes[provider] = trimmed;
  else delete nextProviderNodes[provider];
  mockTunnelStatus = { ...current, provider_nodes: nextProviderNodes };
  emitMockTunnelEvent(MOCK_TUNNEL_STATUS_EVENT, { ...mockTunnelStatus });
  return { ...mockTunnelStatus };
}
