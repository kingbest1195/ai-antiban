import { bunkerCopy } from "../../shared/copy/ru/bunker";
import { findTunnelNodeDetails, isTunnelStatusActive } from "../../app/shellV4RouteGroups";
import { formatCountryWithCode } from "../../shared/lib/country";
import type {
  AppCoverageItem,
  AppStateData,
  CleanRoomProfile,
  CleanRoomState,
  ClaudeProfileListResponse,
  CoverageSnapshot,
  OsTzSyncStatus,
  ProviderId,
  RoutesSnapshot,
} from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import type { ClaudeTelemetryStatus } from "../../utils/api/claudeTelemetry";

export type AiEcosystemId = "claude" | "openai" | "gemini_antigravity" | "codex_cursor";
export type AiEcosystemStatus = "protected" | "attention" | "unconfigured";
export type AiEcosystemActionKind =
  | "open_clean_room"
  | "open_connect"
  | "open_claude"
  | "sync_os_tz"
  | "clean_antigravity_cache";

export interface AccountsHealthInput {
  state: AppStateData | null;
  routesSnapshot: RoutesSnapshot | null;
  coverage: CoverageSnapshot | null;
  cleanRooms: CleanRoomState | null;
  claudeProfiles: ClaudeProfileListResponse | null;
  osTz: OsTzSyncStatus | null;
  claudeTelemetry: ClaudeTelemetryStatus | null;
  tunnelStatus?: TunnelStatusDto | null;
}

export interface AiEcosystemHealthRow {
  id: AiEcosystemId;
  name: string;
  status: AiEcosystemStatus;
  summary: string;
  actionLabel: string;
  actionKind: AiEcosystemActionKind;
}

const RU_BY_TZ_RE =
  /^(Europe\/(Moscow|Minsk|Kaliningrad|Kirov|Volgograd|Astrakhan|Saratov|Ulyanovsk|Samara)|Asia\/(Yekaterinburg|Omsk|Novosibirsk|Barnaul|Tomsk|Novokuznetsk|Krasnoyarsk|Irkutsk|Chita|Yakutsk|Vladivostok|Magadan|Sakhalin|Srednekolymsk|Kamchatka|Anadyr))$/i;

function makeRow(
  id: AiEcosystemId,
  name: string,
  status: AiEcosystemStatus,
  summary: string,
  actionKind: AiEcosystemActionKind,
): AiEcosystemHealthRow {
  return { id, name, status, summary, actionKind, actionLabel: bunkerCopy.accounts.health.actions[actionKind] };
}

function resolveRoute(provider: ProviderId, input: AccountsHealthInput) {
  const disabled = Boolean(input.state?.disabled_providers?.includes(provider));
  const tunnelActive = isTunnelStatusActive(input.tunnelStatus);
  const sysproxyOn = (input.coverage?.sysproxy_enabled ?? true) || tunnelActive;
  if (disabled) return { label: "Отключён", broken: false, disabled: true, sysproxyOn };

  if (tunnelActive) {
    const nodeOverride = input.tunnelStatus?.provider_nodes?.[provider]?.trim() || null;
    if (nodeOverride) {
      const node = findTunnelNodeDetails(input.tunnelStatus, nodeOverride);
      const text = node?.countryCode
        ? formatCountryWithCode(node.countryCode)
        : node?.displayName || nodeOverride;
      return { label: text, broken: false, disabled: false, sysproxyOn: true };
    }
    const explicitLegacy = input.routesSnapshot?.provider_routes?.[provider];
    if (explicitLegacy === "__direct__" || explicitLegacy === "direct") {
      return { label: "Ваш VPN", broken: false, disabled: false, sysproxyOn: true };
    }
    if (explicitLegacy) {
      const legacyRoute = input.routesSnapshot?.routes.find((r) => r.id === explicitLegacy);
      if (legacyRoute) {
        const broken = !legacyRoute.enabled || legacyRoute.status !== "active";
        const cc = legacyRoute.health?.observed_country ?? legacyRoute.country;
        const text = cc ? formatCountryWithCode(cc) : legacyRoute.label;
        return { label: broken ? `${text} (сбой)` : text, broken, disabled: false, sysproxyOn: true };
      }
    }
    const activeNode = findTunnelNodeDetails(input.tunnelStatus);
    if (activeNode) {
      const text = activeNode.countryCode
        ? formatCountryWithCode(activeNode.countryCode)
        : activeNode.displayName;
      return { label: text, broken: false, disabled: false, sysproxyOn: true };
    }
  }

  const effectiveId = input.routesSnapshot?.effective?.[provider];
  const route = effectiveId ? input.routesSnapshot?.routes.find((r) => r.id === effectiveId) : undefined;
  if (route) {
    const broken = !route.enabled || route.status !== "active";
    const cc = route.health?.observed_country ?? route.country;
    const text = cc ? formatCountryWithCode(cc) : route.label;
    return { label: broken ? `${text} (сбой)` : text, broken, disabled: false, sysproxyOn };
  }
  const profiles = input.cleanRooms?.profiles ?? input.state?.clean_room?.profiles ?? [];
  const cc = profiles.find((p) => p.provider === provider && p.status !== "tainted" && p.last_exit_country)?.last_exit_country;
  return { label: cc ? formatCountryWithCode(cc) : sysproxyOn ? "Ваш VPN" : "Защита выкл", broken: false, disabled: false, sysproxyOn };
}

function readyRooms(providers: ProviderId[], input: AccountsHealthInput): CleanRoomProfile[] {
  const all = input.cleanRooms?.profiles ?? input.state?.clean_room?.profiles ?? [];
  return all.filter((p) => providers.includes(p.provider as ProviderId) && p.status !== "tainted");
}

function taintedRooms(providers: ProviderId[], input: AccountsHealthInput): CleanRoomProfile[] {
  const all = input.cleanRooms?.profiles ?? input.state?.clean_room?.profiles ?? [];
  return all.filter((p) => providers.includes(p.provider as ProviderId) && p.status === "tainted");
}

function hasActiveCooldown(input: AccountsHealthInput): boolean {
  const until = input.state?.ip_change_cooldown_until;
  return typeof until === "number" && until > Math.floor(Date.now() / 1000);
}

function findApps(coverage: CoverageSnapshot | null, ids: string[]): AppCoverageItem[] {
  return (coverage?.apps ?? []).filter((a) => ids.includes(a.id));
}

function isTzAlert(input: AccountsHealthInput): boolean {
  if (!input.osTz || input.osTz.synced || input.osTz.already_matches_target) return false;
  return Boolean(input.osTz.current_os_tz && RU_BY_TZ_RE.test(input.osTz.current_os_tz));
}

function tzLabel(input: AccountsHealthInput): string {
  if (input.osTz?.synced || input.osTz?.already_matches_target) return "Пояс согласован";
  if (isTzAlert(input)) return "Пояс ОС РФ/РБ";
  if (input.state?.sync_ai_tz_enabled && input.state?.synced_ai_timezone) {
    return `Пояс: ${input.state.synced_ai_timezone}`;
  }
  return "Пояс не синхр.";
}

function buildClaudeRow(input: AccountsHealthInput): AiEcosystemHealthRow {
  const route = resolveRoute("anthropic", input);
  const rooms = readyRooms(["anthropic"], input);
  const tainted = taintedRooms(["anthropic"], input);
  const profilesCount = input.claudeProfiles?.profiles.length ?? 0;
  const silence = input.claudeTelemetry?.profile;
  const stale = (input.claudeTelemetry?.stale_processes_count ?? 0) > 0;
  const claudeApp = findApps(input.coverage, ["claude-desktop"])[0];
  const claudeBypass = Boolean(claudeApp?.installed && (claudeApp.status === "off" || claudeApp.bypass_suspected));
  const summary = [
    route.label,
    `Профилей: ${profilesCount}`,
    rooms.length > 0 ? `Комната: ${rooms[0].label}` : tainted.length > 0 ? "Комната: после бана" : null,
    silence ? (silence === "off" ? "Тишина: выкл" : "Тишина: вкл") : null,
    claudeBypass ? "Claude Desktop: обход защиты" : null,
  ].filter(Boolean).join(" · ");

  if (!route.sysproxyOn || route.disabled) return makeRow("claude", "Claude", "unconfigured", summary, "open_connect");
  if (route.broken || hasActiveCooldown(input)) return makeRow("claude", "Claude", "attention", summary, "open_connect");
  if (tainted.length > 0) return makeRow("claude", "Claude", "attention", summary, "open_clean_room");
  if (silence === "off" || stale || claudeBypass) return makeRow("claude", "Claude", "attention", summary, "open_claude");
  if (isTzAlert(input)) return makeRow("claude", "Claude", "attention", summary, "sync_os_tz");
  return makeRow("claude", "Claude", "protected", summary, "open_claude");
}

function buildOpenAiRow(input: AccountsHealthInput): AiEcosystemHealthRow {
  const route = resolveRoute("openai", input);
  const rooms = readyRooms(["openai"], input);
  const tainted = taintedRooms(["openai"], input);
  const apps = findApps(input.coverage, ["chatgpt-desktop", "browsers"]);
  const desktop = apps.find((a) => a.id === "chatgpt-desktop");
  const browsers = apps.find((a) => a.id === "browsers");
  const desktopGap = Boolean(desktop?.installed && (desktop.status === "off" || desktop.bypass_suspected));
  const browserBypass = Boolean(browsers?.installed && (browsers.status === "off" || browsers.bypass_suspected));
  const coverageText = desktopGap
    ? "ChatGPT Desktop без защиты"
    : browserBypass
      ? "Браузер: обход защиты"
      : browsers?.status === "confirmed" || browsers?.status === "configured"
        ? "Браузер под защитой"
        : "Покрытие не подтверждено";
  const summary = [
    route.label,
    rooms.length > 0 ? `Комната: ${rooms[0].label}` : tainted.length > 0 ? "Комната: после бана" : null,
    coverageText,
  ].filter(Boolean).join(" · ");

  if (!route.sysproxyOn || route.disabled) return makeRow("openai", "ChatGPT / OpenAI", "unconfigured", summary, "open_connect");
  if (route.broken || hasActiveCooldown(input)) return makeRow("openai", "ChatGPT / OpenAI", "attention", summary, "open_connect");
  if (tainted.length > 0) return makeRow("openai", "ChatGPT / OpenAI", "attention", summary, "open_clean_room");
  if (desktopGap || browserBypass) return makeRow("openai", "ChatGPT / OpenAI", "attention", summary, "open_connect");
  if (isTzAlert(input)) return makeRow("openai", "ChatGPT / OpenAI", "attention", summary, "sync_os_tz");
  return makeRow("openai", "ChatGPT / OpenAI", "protected", summary, "open_clean_room");
}

function buildGeminiRow(input: AccountsHealthInput): AiEcosystemHealthRow {
  const route = resolveRoute("antigravity", input);
  const rooms = readyRooms(["gemini", "antigravity"], input);
  const tainted = taintedRooms(["gemini", "antigravity"], input);
  const agApp = findApps(input.coverage, ["antigravity"])[0];
  const agBypass = Boolean(agApp?.installed && (agApp.status === "off" || agApp.bypass_suspected));
  const summary = [
    route.label,
    rooms.length > 0 ? `Комната: ${rooms[0].label}` : tainted.length > 0 ? "Комната: после бана" : null,
    agBypass ? "Antigravity: обход защиты" : tzLabel(input),
  ].filter(Boolean).join(" · ");

  if (!route.sysproxyOn || route.disabled) return makeRow("gemini_antigravity", "Gemini / Antigravity", "unconfigured", summary, "open_connect");
  if (route.broken || hasActiveCooldown(input)) return makeRow("gemini_antigravity", "Gemini / Antigravity", "attention", summary, "open_connect");
  if (tainted.length > 0) return makeRow("gemini_antigravity", "Gemini / Antigravity", "attention", summary, "open_clean_room");
  if (isTzAlert(input)) return makeRow("gemini_antigravity", "Gemini / Antigravity", "attention", summary, "sync_os_tz");
  if (agBypass) return makeRow("gemini_antigravity", "Gemini / Antigravity", "attention", summary, "clean_antigravity_cache");
  return makeRow("gemini_antigravity", "Gemini / Antigravity", "protected", summary, "clean_antigravity_cache");
}

function buildCodexCursorRow(input: AccountsHealthInput): AiEcosystemHealthRow {
  const route = resolveRoute("openai", input);
  const installed = findApps(input.coverage, ["codex-cli", "codex-desktop", "cursor", "vscode"]).filter((a) => a.installed);
  const uncovered = installed.filter((a) => a.status === "off" || a.bypass_suspected);
  const cliOn = input.coverage?.cli_protection_enabled ?? true;
  const tzAlert = isTzAlert(input) && !(input.state?.sync_ai_tz_enabled && input.state?.synced_ai_timezone);
  const editorNote = uncovered.length > 0
    ? `Без защиты: ${uncovered.map((a) => a.name).join(", ")}`
    : installed.length > 0
      ? `Защищены: ${installed.map((a) => a.name).slice(0, 2).join(", ")}`
      : cliOn ? "Защита терминала и редакторов вкл" : "Редакторы не настроены";
  const summary = [route.label, editorNote, tzLabel(input)].join(" · ");

  if (!route.sysproxyOn || (!cliOn && installed.length === 0)) {
    return makeRow("codex_cursor", "Codex / Cursor", "unconfigured", summary, "open_connect");
  }
  if (uncovered.length > 0 || !cliOn || route.broken || hasActiveCooldown(input)) {
    return makeRow("codex_cursor", "Codex / Cursor", "attention", summary, "open_connect");
  }
  if (tzAlert) return makeRow("codex_cursor", "Codex / Cursor", "attention", summary, "sync_os_tz");
  return makeRow("codex_cursor", "Codex / Cursor", "protected", summary, "sync_os_tz");
}

/** Собирает живую матрицу здоровья по 4 экосистемам ИИ без сетевых вызовов. */
export function buildAccountsHealthMatrix(input: AccountsHealthInput): AiEcosystemHealthRow[] {
  return [
    buildClaudeRow(input),
    buildOpenAiRow(input),
    buildGeminiRow(input),
    buildCodexCursorRow(input),
  ];
}
