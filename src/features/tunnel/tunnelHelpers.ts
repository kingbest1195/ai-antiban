import { tunnel as copy } from "../../shared/copy/ru";
import type {
  ImportedTunnelProfileDto,
  TunnelChannelStatus,
  TunnelStatusDto,
} from "../../types/tunnel";
import type { BadgeTone, IconName } from "../../ui";
import type { TunnelOsPlatform } from "./TunnelModeSelector";

export interface ChannelBadgeMeta {
  label: string;
  tone: BadgeTone;
  icon: IconName;
}

export function isQuarantineOrIntegrityIssue(status: TunnelStatusDto): boolean {
  return (
    status.state === "quarantined" ||
    Boolean(status.integrity_error && status.integrity_error.trim().length > 0)
  );
}

export function isSingleSurfaceError(status: TunnelStatusDto): boolean {
  return isQuarantineOrIntegrityIssue(status) || status.state === "error";
}

const APPROVAL_REQUIRED_RE =
  /approval_required|ApprovalRequired|System Extension approval required|needsApproval|требует одобрения|Разрешите.*расширение|Privacy & Security|Системные настройки/i;
const UAC_ELEVATION_RE =
  /UAC elevation declined|отклонил запрос UAC|ElevationDeclined|ShellExecuteExW|ERROR_CANCELLED|\b(?:elevation|elevate)\b.*\b(?:declined|cancel|failed|required)\b/i;
const WINTUN_HELPER_RE =
  /wintun|TUN-адаптер|elevated (?:tunnel )?helper|WinTun.*unavailable/i;
const THIRD_PARTY_BLOCKING_RE = /THIRD_PARTY_VPN_BLOCKING:([^\r\n]+)/;
const PACKET_TUNNEL_STATUS1_RE = /Packet tunnel failed to reach connected state\s*\(status=1\)/i;

export function isTunnelApprovalRequired(
  rawOrStatus: TunnelStatusDto | string | null | undefined,
): boolean {
  const raw =
    typeof rawOrStatus === "string"
      ? rawOrStatus
      : rawOrStatus && typeof rawOrStatus === "object"
        ? rawOrStatus.last_error
        : null;
  return typeof raw === "string" && APPROVAL_REQUIRED_RE.test(raw);
}

export function isWaitingForSysextApproval(
  status: TunnelStatusDto | null | undefined,
): boolean {
  return Boolean(
    status &&
      isTunnelSystemDegraded(status) &&
      isTunnelApprovalRequired(status.last_error) &&
      status.macos_sysext_enabled === false,
  );
}

export function parseThirdPartyVpnBlockingError(
  raw: string | null | undefined,
): string | null {
  if (!raw) return null;
  const match = THIRD_PARTY_BLOCKING_RE.exec(raw);
  if (!match) return null;
  return match[1].trim() || "сторонний VPN";
}

export function isPacketTunnelStatus1Error(raw: string | null | undefined): boolean {
  return typeof raw === "string" && PACKET_TUNNEL_STATUS1_RE.test(raw);
}

export function formatThirdPartyVpnBlockingMessage(
  vpnName?: string | null,
  platform: TunnelOsPlatform = detectTunnelPlatform(),
): string {
  const target = vpnName?.trim() || "сторонний VPN";
  const osLabel =
    platform === "macos" ? "macOS" : platform === "windows" ? "Windows" : "система";
  return `Сначала отключите ${target} (и его kill-switch / постоянный туннель), иначе ${osLabel} не даст поднять системный туннель Заставы.`;
}

export function isTunnelSystemDegraded(status: TunnelStatusDto | null | undefined): boolean {
  return Boolean(
    status &&
      status.state === "running" &&
      status.tunnel_mode === "full_vpn_except_ru" &&
      (!status.tun_elevated || status.active_backend !== "tun_gated"),
  );
}

export function resolveChannelBadge(
  channel: TunnelChannelStatus,
): ChannelBadgeMeta {
  switch (channel) {
    case "primary":
      return { label: copy.channels.primary, tone: "ok", icon: "check" };
    case "backup_stable":
      return { label: copy.channels.backup_stable, tone: "warn", icon: "radio" };
    case "manual":
      return { label: copy.channels.manual, tone: "info", icon: "globe" };
    case "inactive":
    default:
      return { label: copy.channels.inactive, tone: "neutral", icon: "info" };
  }
}

export function formatServerCountRu(count: number): string {
  const abs = Math.abs(count);
  const mod100 = abs % 100;
  const mod10 = abs % 10;
  if (mod100 >= 11 && mod100 <= 14) return `${abs} серверов`;
  if (mod10 === 1) return `${abs} сервер`;
  if (mod10 >= 2 && mod10 <= 4) return `${abs} сервера`;
  return `${abs} серверов`;
}

export function formatNodeCountRu(count: number): string {
  return formatServerCountRu(count);
}

export function detectTunnelPlatform(): "macos" | "windows" {
  if (typeof navigator === "undefined") return "macos";
  const uaData = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData;
  const raw = `${uaData?.platform ?? ""} ${navigator.platform ?? ""} ${navigator.userAgent ?? ""}`;
  return /win/i.test(raw) ? "windows" : "macos";
}

export function extractRawErrorText(err: unknown): string {
  if (typeof err === "string") return err;
  if (err && typeof err === "object" && "message" in err) {
    const msg = (err as { message?: unknown }).message;
    if (typeof msg === "string") return msg;
  }
  return "";
}

export function isHappEncryptedError(err: unknown): boolean {
  return extractRawErrorText(err).includes("PROPRIETARY_HAPP:");
}

export function humanizeTunnelImportError(err: unknown): string {
  const raw = extractRawErrorText(err);
  if (raw.includes("PROPRIETARY_HAPP:")) {
    return copy.import.proprietaryHappError;
  }
  if (raw.includes("EMPTY_INPUT:")) {
    return copy.import.emptyError;
  }
  return copy.import.genericError;
}

export function humanizeTunnelError(
  err: unknown,
  fallbackOrPlatform: string | TunnelOsPlatform = copy.controls.actionError,
  platform?: TunnelOsPlatform,
): string {
  const isExplicitPlatform =
    fallbackOrPlatform === "macos" ||
    fallbackOrPlatform === "windows" ||
    fallbackOrPlatform === "other";
  const fallback = isExplicitPlatform ? copy.controls.actionError : fallbackOrPlatform;
  const resolvedPlatform: TunnelOsPlatform =
    platform ?? (isExplicitPlatform ? fallbackOrPlatform : detectTunnelPlatform());

  const raw = extractRawErrorText(err).trim();
  if (!raw) return fallback;
  if (raw.includes("STRICT_PIN_CONFLICT:") || /fail-closed guard active/i.test(raw)) {
    return "Сработало строгое закрепление адреса. Подтвердите обновление закреплённого IP или смените сервер.";
  }
  if (/ip-change cooldown or network guard block is active/i.test(raw)) {
    return "Активна пауза безопасности после смены сети. Повторите подключение или снимите паузу на Обзоре.";
  }
  if (/strict IP pinning excluded all available tunnel nodes/i.test(raw)) {
    return "Строгое закрепление IP исключило все доступные серверы. Смените сервер или снимите закрепление адреса.";
  }
  if (/strict IP pinning constraint blocks tunnel activation/i.test(raw)) {
    return "Строгое закрепление IP заблокировало запуск. Выберите закреплённый сервер или подтвердите смену IP.";
  }
  if (raw.includes("PROPRIETARY_HAPP:")) {
    return copy.import.proprietaryHappError;
  }
  if (raw.includes("EMPTY_INPUT:")) {
    return copy.import.emptyError;
  }
  if (raw.includes("Сначала импортируйте профиль")) {
    return copy.controls.startMissingProfile;
  }
  const blockingVpn = parseThirdPartyVpnBlockingError(raw);
  if (blockingVpn) {
    return formatThirdPartyVpnBlockingMessage(blockingVpn, resolvedPlatform);
  }
  if (isPacketTunnelStatus1Error(raw)) {
    return formatThirdPartyVpnBlockingMessage(null, resolvedPlatform);
  }
  if (UAC_ELEVATION_RE.test(raw)) {
    return "Нужно подтвердить запрос прав администратора (UAC), чтобы включить системный туннель WinTun.";
  }
  if (WINTUN_HELPER_RE.test(raw)) {
    return "Системный туннель WinTun не запустился. Защита ИИ продолжает работать через локальный шлюз; нажмите «Повторить (с правами)».";
  }
  if (APPROVAL_REQUIRED_RE.test(raw)) {
    if (resolvedPlatform === "windows") {
      return "Нужно подтвердить запрос прав администратора (UAC), чтобы включить системный туннель WinTun.";
    }
    if (resolvedPlatform === "macos") {
      return "Требуется разовое одобрение системного туннеля в Системных настройках macOS → Конфиденциальность и безопасность.";
    }
    return "Требуется разовое одобрение системного туннеля в настройках системы.";
  }
  if (/extension category returned error|sysext_activation_failed|NetworkExtensionErrorDomain|NEMachServiceName|extension.*failed to validate/i.test(raw)) {
    if (resolvedPlatform === "windows") {
      return "Системный туннель WinTun не запустился. Защита ИИ продолжает работать через локальный шлюз; нажмите «Повторить (с правами)».";
    }
    if (resolvedPlatform === "macos") {
      return "Системное расширение macOS ещё не одобрено или не прошло проверку. Откройте Настройки macOS → Вход и расширения и разрешите Заставу.";
    }
    return "Системный туннель ещё не одобрен или не прошёл проверку. Проверьте разрешения в настройках системы.";
  }
  if (/code signature|signature invalid/i.test(raw)) {
    return "Системное расширение macOS не прошло проверку подписи — используется локальный шлюз для ИИ. Переустановите приложение из официального релиза или перезагрузите Mac.";
  }
  if (/(?:^|\D)-413\b|\bprovisioning\b/i.test(raw)) {
    return "Системный компонент ещё не подписан или не одобрен системой. Сейчас работает защита только для ИИ.";
  }
  if (/zastava-ne-host|SIGKILL|exit signal:\s*9\b/i.test(raw)) {
    return "Системный туннель не запустился или был остановлен системой. Защита ИИ продолжает работать через локальный шлюз.";
  }
  if (/Защита\s+fail-closed\s+заблокировала/iu.test(raw)) {
    return raw
      .replace(/Защита\s+fail-closed\s+заблокировала/giu, "Защита сети приостановила")
      .replace(/\bfail-closed\b/giu, "безопасности");
  }
  if (/timed out|\bETIMEDOUT\b/i.test(raw)) {
    return "Не удалось дождаться ответа системного туннеля. Проверьте разрешения системы или повторите запуск.";
  }
  if (/\bfail-closed\b/iu.test(raw)) {
    return raw.replace(/\bfail-closed\b/giu, "безопасности");
  }
  return raw;
}

export function collectSupportDetails(
  status: TunnelStatusDto,
  imported: ImportedTunnelProfileDto | null,
): Array<{ label: string; value: string }> {
  const rows: Array<{ label: string; value: string }> = [
    { label: copy.support.backendLabel, value: status.active_backend },
  ];
  if (imported?.source_kind) {
    rows.push({ label: copy.support.sourceLabel, value: imported.source_kind });
  }
  if (imported?.protocols_summary) {
    rows.push({
      label: copy.support.protocolsLabel,
      value: imported.protocols_summary,
    });
  }
  if (status.active_node) {
    rows.push({
      label: copy.support.activeNodeLabel,
      value: status.active_node,
    });
  }
  if (typeof status.mixed_port === "number" && status.mixed_port > 0) {
    rows.push({
      label: copy.support.portLabel,
      value: String(status.mixed_port),
    });
  }
  if (status.signing_gate_reason) {
    rows.push({
      label: copy.support.gateLabel,
      value: status.signing_gate_reason,
    });
  }
  if (status.integrity_error) {
    rows.push({
      label: copy.support.errorLabel,
      value: status.integrity_error,
    });
  } else if (status.last_error) {
    rows.push({
      label: copy.support.errorLabel,
      value: status.last_error,
    });
  }
  return rows;
}
