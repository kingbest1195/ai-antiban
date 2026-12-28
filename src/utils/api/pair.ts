import { isTauri, tauriInvoke } from "./client";

export interface PairExportOptions {
  include_api_keys?: boolean;
  include_guard_pairing_code?: boolean;
}

export interface PairQrPayloadDto {
  mode: "static" | "animated";
  payload_bytes: number;
  fits_static_qr: boolean;
  uri: string;
  qr_svg: string;
  frames: string[];
  frame_svgs: string[];
}

export type PairLanSessionStatus =
  | "idle"
  | "waiting"
  | "completed"
  | "expired"
  | "exhausted"
  | "cancelled";

export interface PairLanSessionDto {
  uri: string;
  qr_svg: string;
  pin: string;
  lan_ip: string;
  port: number;
  expires_at_utc: number;
  ttl_seconds: number;
}

export interface PairLanStatusDto {
  active: boolean;
  status: PairLanSessionStatus;
  expires_at_utc: number | null;
  attempts_left: number;
}

export interface PairBackupExportDto {
  path: string;
  bytes_written: number;
  routes_count: number;
  clean_room_count: number;
  includes_api_keys: boolean;
}

export interface PairBackupPreviewDto {
  schema_version: number;
  created_at_utc: string;
  routes_count: number;
  route_names: string[];
  clean_room_count: number;
  has_api_keys: boolean;
  has_guard_pairing_code: boolean;
  strict_pinning_enabled: boolean;
}

function normalizeOptions(options?: PairExportOptions): Required<PairExportOptions> {
  return {
    include_api_keys: Boolean(options?.include_api_keys),
    include_guard_pairing_code: Boolean(options?.include_guard_pairing_code),
  };
}

let mockLanStatus: PairLanStatusDto = {
  active: false,
  status: "idle",
  expires_at_utc: null,
  attempts_left: 0,
};

function buildMockQrSvg(label: string): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120" role="img" aria-label="${label}"><rect width="120" height="120" rx="8" fill="#ffffff"/><rect x="12" y="12" width="32" height="32" fill="#111111"/><rect x="76" y="12" width="32" height="32" fill="#111111"/><rect x="12" y="76" width="32" height="32" fill="#111111"/><rect x="52" y="52" width="16" height="16" fill="#111111"/></svg>`;
}

export async function preparePairQr(options?: PairExportOptions): Promise<PairQrPayloadDto> {
  const opts = normalizeOptions(options);
  if (isTauri()) {
    return await tauriInvoke<PairQrPayloadDto>("prepare_pair_qr", { options: opts });
  }
  const svg = buildMockQrSvg("Zastava Pair QR mock");
  const frame = "ZSTV2:1/1:00000000:MOCK";
  return {
    mode: "static",
    payload_bytes: 512,
    fits_static_qr: true,
    uri: frame,
    qr_svg: svg,
    frames: [frame],
    frame_svgs: [svg],
  };
}

export async function startPairLanSession(
  options?: PairExportOptions,
): Promise<PairLanSessionDto> {
  const opts = normalizeOptions(options);
  if (isTauri()) {
    return await tauriInvoke<PairLanSessionDto>("start_pair_lan_session", { options: opts });
  }
  const expiresAt = Math.floor(Date.now() / 1000) + 120;
  mockLanStatus = {
    active: true,
    status: "waiting",
    expires_at_utc: expiresAt,
    attempts_left: 3,
  };
  return {
    uri: `zastava://pair?v=2&ip=192.168.1.42&port=48120&pk=MOCKPK&nonce=MOCKNONCE&exp=${expiresAt}`,
    qr_svg: buildMockQrSvg("Zastava LAN Pair QR mock"),
    pin: "482910",
    lan_ip: "192.168.1.42",
    port: 48120,
    expires_at_utc: expiresAt,
    ttl_seconds: 120,
  };
}

export async function getPairLanStatus(): Promise<PairLanStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<PairLanStatusDto>("get_pair_lan_status");
  }
  if (
    mockLanStatus.active &&
    mockLanStatus.expires_at_utc !== null &&
    Math.floor(Date.now() / 1000) >= mockLanStatus.expires_at_utc
  ) {
    mockLanStatus = {
      active: false,
      status: "expired",
      expires_at_utc: mockLanStatus.expires_at_utc,
      attempts_left: 0,
    };
  }
  return { ...mockLanStatus };
}

export async function stopPairLanSession(): Promise<PairLanStatusDto> {
  if (isTauri()) {
    return await tauriInvoke<PairLanStatusDto>("stop_pair_lan_session");
  }
  mockLanStatus = {
    active: false,
    status: "cancelled",
    expires_at_utc: mockLanStatus.expires_at_utc,
    attempts_left: 0,
  };
  return { ...mockLanStatus };
}

export async function exportPairBackupFile(
  path: string,
  passphrase: string,
  options?: PairExportOptions,
): Promise<PairBackupExportDto> {
  const opts = normalizeOptions(options);
  if (isTauri()) {
    return await tauriInvoke<PairBackupExportDto>("export_pair_backup_file", {
      path,
      passphrase,
      options: opts,
    });
  }
  if (passphrase.trim().length < 8) {
    throw new Error("Парольная фраза должна содержать не менее 8 символов.");
  }
  return {
    path,
    bytes_written: 1024,
    routes_count: 1,
    clean_room_count: 1,
    includes_api_keys: opts.include_api_keys,
  };
}

export async function previewPairBackupFile(
  path: string,
  passphrase: string,
): Promise<PairBackupPreviewDto> {
  if (isTauri()) {
    return await tauriInvoke<PairBackupPreviewDto>("preview_pair_backup_file", {
      path,
      passphrase,
    });
  }
  if (passphrase.trim().length < 8) {
    throw new Error("Парольная фраза должна содержать не менее 8 символов.");
  }
  return {
    schema_version: 2,
    created_at_utc: new Date().toISOString(),
    routes_count: 1,
    route_names: ["EU-HY2"],
    clean_room_count: 1,
    has_api_keys: false,
    has_guard_pairing_code: false,
    strict_pinning_enabled: true,
  };
}
