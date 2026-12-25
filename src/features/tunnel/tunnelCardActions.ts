import { tunnel as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import type {
  ImportedTunnelProfileDto,
  StrictPinConflict,
  TunnelNodeDto,
  TunnelNodePingDto,
  TunnelStatusDto,
} from "../../types/tunnel";
import { normalizeSetupBundleInput } from "../../utils/api/setupBundle";
import {
  getTunnelStatus,
  importTunnelProfile,
  parseStrictPinConflict,
  startTunnel,
} from "../../utils/api/tunnel";
import { detectTunnelSmartInput } from "../connect/keyInputDetection";
import { requestSetupBundlePreview } from "../supporter/useV33DeepLinks";
import {
  formatServerCountRu,
  humanizeTunnelError,
  humanizeTunnelImportError,
  isHappEncryptedError,
} from "./tunnelHelpers";

export function mergeNodePingResults(
  prev: TunnelStatusDto,
  results: TunnelNodePingDto[],
): TunnelStatusDto {
  const byName = new Map(results.map((item) => [item.name, item]));
  const baseNodes: TunnelNodeDto[] =
    prev.nodes && prev.nodes.length > 0
      ? prev.nodes
      : (prev.available_nodes ?? []).map((name) => ({
          name,
          protocol: "",
          country_code: null,
          delay_ms: null,
          alive: null,
          is_backup: false,
        }));
  const nextNodes = baseNodes.map((n) => {
    const hit = byName.get(n.name);
    return hit ? { ...n, delay_ms: hit.delay_ms ?? null, alive: hit.alive } : n;
  });
  const nextProfiles = prev.profiles?.map((prof) => ({
    ...prof,
    nodes: prof.nodes.map((n) => {
      const hit = byName.get(n.name);
      return hit ? { ...n, latency_ms: hit.delay_ms ?? null } : n;
    }),
  }));
  return {
    ...prev,
    nodes: nextNodes,
    ...(nextProfiles ? { profiles: nextProfiles } : {}),
  };
}

export async function runSysextAutoConnect(opts: {
  applyStatus: (next: TunnelStatusDto) => void;
  onConflict: (conflict: StrictPinConflict, retry: () => Promise<void>) => void;
  onError: (message: string) => void;
  onSuccess: () => void;
  setBusy: (busy: boolean) => void;
  clearUiErrors: () => void;
}): Promise<void> {
  opts.setBusy(true);
  opts.clearUiErrors();
  try {
    const next = await startTunnel();
    opts.applyStatus(next);
    opts.onSuccess();
  } catch (err) {
    const conflict = parseStrictPinConflict(err);
    if (conflict) {
      opts.onConflict(conflict, async () => {
        opts.applyStatus(await startTunnel(true));
      });
      return;
    }
    opts.onError(humanizeTunnelError(err));
  } finally {
    opts.setBusy(false);
  }
}

export async function runWithStrictPinConflictGuard(opts: {
  runner: (allowRepin: boolean) => Promise<TunnelStatusDto>;
  applyStatus: (next: TunnelStatusDto) => void;
  onSuccess?: (next: TunnelStatusDto) => void;
  onConflict: (conflict: StrictPinConflict, retry: () => Promise<void>) => void;
  onError: (message: string) => void;
}): Promise<boolean> {
  try {
    const next = await opts.runner(false);
    opts.applyStatus(next);
    opts.onSuccess?.(next);
    return true;
  } catch (err) {
    const conflict = parseStrictPinConflict(err);
    if (conflict) {
      opts.onConflict(conflict, async () => {
        const next = await opts.runner(true);
        opts.applyStatus(next);
        opts.onSuccess?.(next);
      });
      return false;
    }
    opts.onError(humanizeTunnelError(err));
    return false;
  }
}

export interface ExecuteSmartImportParams {
  rawInput: string;
  target: string;
  hasProfile: boolean;
  onSubmitRouteOrPro?: (raw: string, target: string) => Promise<{ ok: boolean; error?: string }>;
  onStateSync?: () => Promise<unknown> | void;
  onToast?: ShowToast;
  setRawInput: (v: string) => void;
  setInputExpanded: (v: boolean) => void;
  setImportError: (v: string | null) => void;
  setHappEncryptedError: (v: boolean) => void;
  setSoftPrompt: (v: string | null) => void;
  setClipboardHint: (v: string | null) => void;
  setImported: (p: ImportedTunnelProfileDto) => void;
  applyStatus: (next: TunnelStatusDto) => void;
  runGuardedStart: (
    runner: (allowRepin: boolean) => Promise<TunnelStatusDto>,
    onSuccess: () => void,
  ) => Promise<boolean>;
  focusInputSoon: () => void;
}

export async function executeSmartTunnelImport(p: ExecuteSmartImportParams): Promise<void> {
  const trimmed = p.rawInput.trim();
  if (!trimmed) {
    if (!p.hasProfile) {
      p.setImportError(null);
      p.setSoftPrompt(copy.import.emptyPrompt);
    } else {
      p.setImportError(copy.import.emptyError);
      p.setSoftPrompt(null);
    }
    p.focusInputSoon();
    return;
  }

  const current = detectTunnelSmartInput(trimmed);
  if (current.handler === "happ_encrypted") {
    p.setImportError(null);
    p.setSoftPrompt(null);
    p.setHappEncryptedError(true);
    return;
  }

  p.setImportError(null);
  p.setHappEncryptedError(false);
  p.setSoftPrompt(null);
  p.setClipboardHint(null);

  if (current.handler === "route_or_pro") {
    if (p.onSubmitRouteOrPro) {
      const res = await p.onSubmitRouteOrPro(current.normalized, p.target);
      if (!res.ok) {
        if (isHappEncryptedError(res.error)) p.setHappEncryptedError(true);
        else p.setImportError(res.error || copy.import.genericError);
        return;
      }
      p.setRawInput("");
      p.setInputExpanded(false);
      void p.onStateSync?.();
      return;
    }
    if (current.kind === "setup_bundle") {
      requestSetupBundlePreview(normalizeSetupBundleInput(current.normalized));
      p.setRawInput("");
      p.setInputExpanded(false);
      return;
    }
    if (current.kind !== "zastava_route") {
      p.setImportError(copy.import.genericError);
      return;
    }
  }

  const profile = await importTunnelProfile(current.normalized);
  if (profile.error_code) {
    if (isHappEncryptedError(profile.error_code)) p.setHappEncryptedError(true);
    else p.setImportError(humanizeTunnelImportError(profile.error_code));
    return;
  }
  p.setImported(profile);
  p.setRawInput("");
  p.setInputExpanded(false);
  const nextStatus = await getTunnelStatus();
  const canAutoStart =
    !p.hasProfile &&
    nextStatus.state !== "running" &&
    nextStatus.state !== "starting" &&
    profile.node_count > 0;

  if (canAutoStart) {
    const started = await p.runGuardedStart(
      (allowRepin) => startTunnel(allowRepin),
      () =>
        p.onToast?.(
          copy.controls.startedTitle,
          `${profile.name} (${formatServerCountRu(profile.node_count)})`,
          "success",
        ),
    );
    if (!started) p.applyStatus(nextStatus);
    return;
  }

  p.applyStatus(nextStatus);
  p.onToast?.(
    copy.import.importedToastTitle,
    `${profile.name} (${formatServerCountRu(profile.node_count)})`,
    "success",
  );
}
