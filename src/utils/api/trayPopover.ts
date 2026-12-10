import { isTauri, tauriInvoke, tauriListen } from "./client";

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
  return { ...mockTrayState };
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
