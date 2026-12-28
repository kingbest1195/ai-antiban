import { isTauri, tauriInvoke } from "./client";

export const CLIENT_SIGNALS_UPDATED_EVENT = "signals://updated";

export interface IosAppSignal {
  enabled: boolean;
  app_store_url: string;
  bundle_id: string;
  app_store_id: string;
  min_ios_version: string;
  badge_ru: string;
}

export interface ResetWaveNotice {
  id: string;
  provider: string;
  window: string;
  detected_at_utc: string;
  expires_at_utc: string;
  title_ru: string;
  note_ru: string;
}

export interface ClientSignalsV1 {
  schema_version: number;
  generated_at_utc: string;
  ttl_seconds: number;
  ios_app: IosAppSignal;
  reset_waves: ResetWaveNotice[];
}

export interface ClientSignalsResponse {
  signals: ClientSignalsV1;
  ios_pair_forced: boolean;
  ios_launch_notice_dismissed: boolean;
  active_reset_waves: ResetWaveNotice[];
}

let mockIosLaunchNoticeDismissed = false;

function buildMockSignals(): ClientSignalsV1 {
  return {
    schema_version: 1,
    generated_at_utc: "2026-12-01T00:00:00Z",
    ttl_seconds: 21600,
    ios_app: {
      enabled: false,
      app_store_url: "",
      bundle_id: "",
      app_store_id: "",
      min_ios_version: "17.0",
      badge_ru: "",
    },
    reset_waves: [],
  };
}

function buildMockResponse(): ClientSignalsResponse {
  return {
    signals: buildMockSignals(),
    ios_pair_forced: false,
    ios_launch_notice_dismissed: mockIosLaunchNoticeDismissed,
    active_reset_waves: [],
  };
}

export async function getClientSignals(): Promise<ClientSignalsResponse> {
  if (isTauri()) {
    return await tauriInvoke<ClientSignalsResponse>("get_client_signals");
  }
  return buildMockResponse();
}

export async function refreshClientSignals(): Promise<ClientSignalsResponse> {
  if (isTauri()) {
    return await tauriInvoke<ClientSignalsResponse>("refresh_client_signals");
  }
  return buildMockResponse();
}

export async function dismissIosLaunchNotice(): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("dismiss_ios_launch_notice");
    return;
  }
  mockIosLaunchNoticeDismissed = true;
}
