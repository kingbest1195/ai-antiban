export type TunnelLifecycleState =
  | "stopped"
  | "starting"
  | "running"
  | "quarantined"
  | "error";

export type TunnelActiveBackend =
  | "pac_compat"
  | "mixed_port_sidecar"
  | "tun_gated";

export type CoreTunnelMode = "smart_ai_tunnel" | "full_vpn_except_ru";

export type CoreTunnelTransportMode = "auto" | "pac_compat";

export type FailoverPolicy = "auto_fallback" | "manual";

export type TunnelChannelStatus =
  | "primary"
  | "backup_stable"
  | "manual"
  | "inactive";

export interface ImportedTunnelProfileDto {
  id: string;
  name: string;
  source_kind: string;
  node_count: number;
  has_outline_prefix: boolean;
  protocols_summary: string;
  error_code?: string | null;
}

export interface TunnelNodeDto {
  name: string;
  protocol: string;
  country_code?: string | null;
  delay_ms?: number | null;
  alive?: boolean | null;
  is_backup?: boolean;
}

export interface TunnelNodePingDto {
  name: string;
  delay_ms?: number | null;
  alive: boolean;
  error?: string | null;
}

export interface TunnelNodeSummaryDto {
  name: string;
  display_name: string;
  protocol: string;
  country_code?: string | null;
  exit_ip?: string | null;
  latency_ms?: number | null;
  profile_id: string;
}

export interface TunnelProfileSummaryDto {
  id: string;
  name: string;
  kind: string;
  has_source_url: boolean;
  updated_at: number;
  nodes: TunnelNodeSummaryDto[];
}

export interface StrictPinConflict {
  pinned_ip: string;
  pinned_country: string | null;
  target_name: string;
  target_exit_ip: string | null;
}

export interface TunnelStatusDto {
  state: TunnelLifecycleState;
  active_backend: TunnelActiveBackend;
  tunnel_mode: CoreTunnelMode;
  transport_mode: CoreTunnelTransportMode;
  failover_policy: FailoverPolicy;
  channel_status: TunnelChannelStatus;
  tun_available: boolean;
  signing_gate_reason: string | null;
  profile_id: string | null;
  profile_name: string | null;
  node_count: number;
  integrity_error: string | null;
  fail_closed_active: boolean;
  third_party_vpn_conflict?: string | null;
  active_node?: string | null;
  available_nodes?: string[];
  last_error?: string | null;
  mixed_port?: number | null;
  tun_elevated?: boolean;
  macos_sysext_enabled?: boolean | null;
  nodes?: TunnelNodeDto[];
  profiles?: TunnelProfileSummaryDto[];
  source_url_present?: boolean;
  provider_nodes?: Record<string, string>;
}

export interface TunnelEventHandlers {
  onStatusChanged?: (status: TunnelStatusDto) => void;
  onProfileImported?: (profile: ImportedTunnelProfileDto) => void;
}
