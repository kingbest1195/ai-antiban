import type { VpnConflictInfo } from "../../types";
import { countryName } from "../../shared/lib/country";
import { isTauri, tauriInvoke, tauriListen } from "./client";
import { currentMockVpnScenario } from "./mocks/coverage";
import { mockFlags, mockRoutesSnapshot, mockState } from "./mocks/state";

export interface TrayPopoverState {
  protection_active: boolean;
  manual_killswitch: boolean;
  paused: boolean;
  gate: string;
  gate_reason: string | null;
  tz_synced: boolean;
  home_tz: string | null;
  home_tz_label: string | null;
  synced_target_tz: string | null;
  current_os_tz?: string | null;
  tz_matches_exit?: boolean;
  tz_exit_pending?: boolean;
  real_time: string | null;
  hour: number | null;
  keep_system_tz_on_exit: boolean;
  claude_telemetry_active: boolean;
  protected_requests: number;
  intercepted_leaks: number;
  direct_bypassed_requests: number;
  popover_visible: boolean;
  checks_passed?: number | null;
  checks_total?: number | null;
  primary_provider?: string | null;
  clean_room_profile_id?: string | null;
  clean_room_profile_label?: string | null;
  clean_room_route_label?: string | null;
  clean_room_profile_status?: string | null;
  clean_room_sandbox_running?: boolean;
  ai_exit_label?: string | null;
  ai_exit_country?: string | null;
  ai_exit_tz?: string | null;
  direct_exit_label?: string | null;
  direct_exit_tz?: string | null;
  is_selective_ai_route?: boolean;
  third_party_vpn_conflict?: VpnConflictInfo | null;
  quota_summary?: string | null;
  vpn_connected?: boolean;
  default_route_is_direct?: boolean;
  key_routed_providers?: string[];
}

export function formatTzCity(iana?: string | null): string {
  const raw = iana?.trim();
  if (!raw) return "Пояс выхода";
  const map: Record<string, string> = {
    "Europe/Moscow": "Москва", "Europe/London": "Лондон", "Europe/Stockholm": "Стокгольм",
    "Europe/Amsterdam": "Амстердам", "Europe/Berlin": "Берлин", "Europe/Paris": "Париж",
    "Europe/Warsaw": "Варшава", "Europe/Helsinki": "Хельсинки", "Europe/Kyiv": "Киев",
    "Europe/Istanbul": "Стамбул", "Europe/Minsk": "Минск", "America/New_York": "Нью-Йорк",
    "America/Chicago": "Чикаго", "America/Los_Angeles": "Лос-Анджелес", "Asia/Tokyo": "Токио",
    "Asia/Singapore": "Сингапур", "Asia/Dubai": "Дубай",
  };
  return map[raw] ?? (raw.split("/").pop() ?? raw).replace(/_/g, " ");
}

export interface QuitRequestedPayload {
  source: "close_requested" | "tray_quit" | (string & {});
  tz_synced: boolean;
  home_tz: string | null;
  home_tz_label: string | null;
  keep_system_tz_on_exit: boolean;
}

const mockTrayState: TrayPopoverState = {
  protection_active: true,
  manual_killswitch: false,
  paused: false,
  gate: "open",
  gate_reason: null,
  tz_synced: false,
  home_tz: null,
  home_tz_label: null,
  synced_target_tz: null,
  current_os_tz: null,
  tz_matches_exit: false,
  tz_exit_pending: false,
  real_time: null,
  hour: null,
  keep_system_tz_on_exit: false,
  claude_telemetry_active: false,
  protected_requests: 0,
  intercepted_leaks: 0,
  direct_bypassed_requests: 0,
  popover_visible: false,
  checks_passed: null,
  checks_total: null,
  primary_provider: "anthropic",
  clean_room_profile_id: null,
  clean_room_profile_label: null,
  clean_room_route_label: null,
  clean_room_profile_status: null,
  clean_room_sandbox_running: false,
  ai_exit_label: null,
  ai_exit_country: null,
  ai_exit_tz: null,
  direct_exit_label: null,
  direct_exit_tz: null,
  is_selective_ai_route: false,
  third_party_vpn_conflict: null,
  quota_summary: "Codex: ост. 84% · Claude: активен · AG: готов",
  vpn_connected: false,
  default_route_is_direct: true,
  key_routed_providers: [],
};

export async function toggleTrayPopover(): Promise<boolean> {
  if (isTauri()) {
    return await tauriInvoke<boolean>("toggle_tray_popover");
  }
  mockTrayState.popover_visible = !mockTrayState.popover_visible;
  return mockTrayState.popover_visible;
}

export async function hideTrayPopover(): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("hide_tray_popover");
    return;
  }
  mockTrayState.popover_visible = false;
}

export async function resizeTrayPopover(height: number): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("resize_tray_popover_cmd", { height });
  }
}

export async function getTrayPopoverState(): Promise<TrayPopoverState> {
  if (isTauri()) {
    return await tauriInvoke<TrayPopoverState>("get_tray_popover_state");
  }
  const defaultId = mockRoutesSnapshot.default_route_id;
  const defaultRouteIsDirect = (!defaultId || defaultId === "__direct__") && !mockState.upstream_proxy?.enabled;
  const providerLabels: Record<string, string> = {
    anthropic: "Claude",
    openai: "ChatGPT",
    gemini: "Gemini",
    antigravity: "Antigravity",
  };
  const effectiveEntries = Object.entries(mockRoutesSnapshot.effective ?? {});
  const routedProviders: string[] = [];
  let directCount = 0;
  for (const [prov, rid] of effectiveEntries) {
    if (rid && rid !== "__direct__" && mockRoutesSnapshot.routes.some((r) => r.id === rid && r.enabled)) {
      routedProviders.push(providerLabels[prov] ?? prov);
    } else {
      directCount += 1;
    }
  }
  const keyRoutedProviders = routedProviders.length > 0 && directCount > 0 ? routedProviders : [];
  const activeRouteId = Object.values(mockRoutesSnapshot.effective ?? {}).find(
    (id) => Boolean(id) && id !== "__direct__",
  );
  const activeRoute = activeRouteId
    ? mockRoutesSnapshot.routes.find((r) => r.id === activeRouteId && r.enabled) ?? null
    : null;
  const isSelective = Boolean(activeRoute || mockState.upstream_proxy?.enabled);
  const aiCountry = activeRoute?.country ?? (mockState.upstream_proxy?.enabled ? "NL" : null);
  const aiLabel = aiCountry
    ? (aiCountry.toUpperCase() === "US" ? "США" : countryName(aiCountry))
    : activeRoute?.label ?? (mockState.upstream_proxy?.enabled ? "Ключ Заставы" : "Через ваш VPN");
  const conflictName =
    mockFlags.thirdPartyVpnConflict ||
    (currentMockVpnScenario() === "overrides" ? "V2BOX Pro" : null);
  const vpnConnected = currentMockVpnScenario() !== "none" || Boolean(conflictName);
  return {
    ...mockTrayState,
    protection_active: mockFlags.sysproxyActive,
    manual_killswitch: mockFlags.killswitchStatus,
    is_selective_ai_route: isSelective,
    ai_exit_country: aiCountry,
    ai_exit_label: isSelective ? aiLabel : "Через ваш VPN",
    direct_exit_label: vpnConnected ? "Через ваш VPN" : isSelective ? formatTzCity(mockFlags.osTzCurrent) : null,
    direct_exit_tz: isSelective ? mockFlags.osTzCurrent : null,
    vpn_connected: vpnConnected,
    default_route_is_direct: defaultRouteIsDirect,
    key_routed_providers: keyRoutedProviders,
    third_party_vpn_conflict: isSelective && conflictName
      ? {
          vpn_name: conflictName,
          vpn_names: [conflictName],
          summary: `Сторонний VPN «${conflictName}» перехватывает системный маршрут.`,
          effective_pac_enabled: false,
          effective_url_matches: false,
          browser_pac_policy_active: false,
        }
      : null,
  };
}

export async function showMainWindow(section?: string): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("show_main_window", section ? { section } : undefined);
  }
}

export async function hideMainToTray(): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("hide_main_to_tray");
  }
}

export async function confirmAppShutdown(): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("confirm_app_shutdown");
  }
}

export interface V4SettingsSnapshot {
  home_tz: string | null;
  bunker_disk_limit_mb: number | null;
  editor_tz: boolean;
  split_vpn: boolean;
  keep_system_tz_on_exit: boolean;
  popup_position: string;
}

export interface V4SettingsPatch {
  home_tz?: string | null;
  bunker_disk_limit_mb?: number | null;
  editor_tz?: boolean;
  split_vpn?: boolean;
  keep_system_tz_on_exit?: boolean;
  popup_position?: string;
}

const mockV4Settings: V4SettingsSnapshot = {
  home_tz: null,
  bunker_disk_limit_mb: 500,
  editor_tz: true,
  split_vpn: false,
  keep_system_tz_on_exit: false,
  popup_position: "top_right",
};

export async function getV4Settings(): Promise<V4SettingsSnapshot> {
  if (isTauri()) {
    return await tauriInvoke<V4SettingsSnapshot>("get_v4_settings");
  }
  return { ...mockV4Settings };
}

export async function setV4Settings(patch: V4SettingsPatch): Promise<V4SettingsSnapshot> {
  if (isTauri()) {
    return await tauriInvoke<V4SettingsSnapshot>("set_v4_settings", { patch });
  }
  if (patch.home_tz !== undefined) mockV4Settings.home_tz = patch.home_tz;
  if (patch.bunker_disk_limit_mb !== undefined) {
    mockV4Settings.bunker_disk_limit_mb = patch.bunker_disk_limit_mb === null
      ? null
      : Math.max(50, patch.bunker_disk_limit_mb);
  }
  if (patch.editor_tz !== undefined) mockV4Settings.editor_tz = patch.editor_tz;
  if (patch.split_vpn !== undefined) mockV4Settings.split_vpn = patch.split_vpn;
  if (patch.keep_system_tz_on_exit !== undefined) {
    mockV4Settings.keep_system_tz_on_exit = patch.keep_system_tz_on_exit;
  }
  if (patch.popup_position !== undefined) mockV4Settings.popup_position = patch.popup_position;
  return { ...mockV4Settings };
}

export async function onQuitRequested(
  handler: (payload: QuitRequestedPayload) => void,
): Promise<() => void> {
  if (!isTauri()) {
    return () => {};
  }
  return await tauriListen<QuitRequestedPayload>("app://quit-requested", handler);
}
