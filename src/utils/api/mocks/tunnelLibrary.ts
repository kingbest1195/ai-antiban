import type {
  TunnelNodeDto,
  TunnelNodeSummaryDto,
  TunnelProfileSummaryDto,
  TunnelStatusDto,
} from "../../../types/tunnel";

export const MOCK_QA_RICH_NODES: TunnelNodeDto[] = [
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

export function buildDefaultMockProfiles(): TunnelProfileSummaryDto[] {
  const now = Math.floor(Date.now() / 1000) - 900;
  return [
    {
      id: "sub_zvip",
      name: "zVIP Подписка",
      kind: "subscription",
      has_source_url: true,
      updated_at: now,
      nodes: [
        {
          name: "Нидерланды · Амстердам (zVIP Подписка)",
          display_name: "Нидерланды · Амстердам",
          protocol: "VLESS",
          country_code: "NL",
          exit_ip: "45.142.212.61",
          latency_ms: 54,
          profile_id: "sub_zvip",
        },
        {
          name: "Германия · Франкфурт (zVIP Подписка)",
          display_name: "Германия · Франкфурт",
          protocol: "Trojan",
          country_code: "DE",
          exit_ip: "194.36.88.14",
          latency_ms: 68,
          profile_id: "sub_zvip",
        },
        {
          name: "Великобритания · Лондон (zVIP Подписка)",
          display_name: "Великобритания · Лондон",
          protocol: "VLESS",
          country_code: "GB",
          exit_ip: "185.209.161.19",
          latency_ms: 79,
          profile_id: "sub_zvip",
        },
      ],
    },
    {
      id: "sub_happ",
      name: "Happ Work",
      kind: "subscription",
      has_source_url: true,
      updated_at: now - 3600,
      nodes: [
        {
          name: "Финляндия · Хельсинки (Happ Work)",
          display_name: "Финляндия · Хельсинки",
          protocol: "Hysteria2",
          country_code: "FI",
          exit_ip: "95.217.44.12",
          latency_ms: 39,
          profile_id: "sub_happ",
        },
        {
          name: "США · Нью-Йорк (Happ Work)",
          display_name: "США · Нью-Йорк",
          protocol: "VLESS",
          country_code: "US",
          exit_ip: "198.51.100.77",
          latency_ms: 142,
          profile_id: "sub_happ",
        },
      ],
    },
    {
      id: "solo_us",
      name: "Личный VLESS США",
      kind: "standalone",
      has_source_url: false,
      updated_at: now - 7200,
      nodes: [
        {
          name: "Личный VLESS США",
          display_name: "Личный VLESS США",
          protocol: "VLESS",
          country_code: "US",
          exit_ip: "104.244.72.19",
          latency_ms: 132,
          profile_id: "solo_us",
        },
      ],
    },
  ];
}

export function flattenProfilesToNodes(profiles: TunnelProfileSummaryDto[]): TunnelNodeDto[] {
  const out: TunnelNodeDto[] = [];
  for (const prof of profiles) {
    for (const n of prof.nodes) {
      out.push({
        name: n.name,
        protocol: n.protocol,
        country_code: n.country_code ?? null,
        delay_ms: n.latency_ms ?? null,
        alive: typeof n.latency_ms === "number" ? true : null,
        is_backup: false,
      });
    }
  }
  return out;
}

export function findProfileForNode(
  profiles: TunnelProfileSummaryDto[],
  nodeName: string,
): { profile: TunnelProfileSummaryDto; node: TunnelNodeSummaryDto } | null {
  for (const prof of profiles) {
    const hit = prof.nodes.find((n) => n.name === nodeName || n.display_name === nodeName);
    if (hit) return { profile: prof, node: hit };
  }
  return null;
}

export function rebuildStatusFromProfiles(
  current: TunnelStatusDto,
  profiles: TunnelProfileSummaryDto[],
  preferredActiveNode?: string | null,
): TunnelStatusDto {
  const flatNodes = flattenProfilesToNodes(profiles);
  const available = flatNodes.map((n) => n.name);
  const activeNode =
    preferredActiveNode && available.includes(preferredActiveNode)
      ? preferredActiveNode
      : current.active_node && available.includes(current.active_node)
        ? current.active_node
        : (available[0] ?? null);
  const owner = activeNode ? findProfileForNode(profiles, activeNode)?.profile : profiles[0];
  const running = profiles.length > 0 && current.state === "running";
  return {
    ...current,
    state: profiles.length === 0 ? "stopped" : current.state,
    channel_status: running ? current.channel_status : "inactive",
    profile_id: owner?.id ?? null,
    profile_name: owner?.name ?? null,
    node_count: flatNodes.length,
    available_nodes: available,
    nodes: flatNodes,
    profiles: profiles.map((p) => ({ ...p, nodes: p.nodes.map((n) => ({ ...n })) })),
    source_url_present: Boolean(owner?.has_source_url),
    active_node: activeNode,
    mixed_port: running ? (current.mixed_port ?? 17890) : null,
  };
}
