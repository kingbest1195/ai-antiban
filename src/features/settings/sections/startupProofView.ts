import { settings as copy } from "../../../shared/copy/ru";
import type { StartupProof, StartupVerdict } from "../../../utils/api/startupProof";

const t = copy.startupProof;

export type StartupSummaryTone = "ok" | "warn" | "info";

const APP_DISPLAY_LABELS: Record<string, string> = {
  VSCode: "VS Code",
};

/** Читаемое название ИИ-приложения в UI блока «Порядок запуска». */
export function startupAppDisplayName(name: string): string {
  return APP_DISPLAY_LABELS[name] ?? name;
}

export interface StartupAppView {
  key: string;
  name: string;
  label: string;
  verdict: StartupVerdict;
  text: string;
  badge: string;
  tone: "ok" | "warn" | "neutral";
}

export interface StartupProofView {
  tone: StartupSummaryTone;
  title: string;
  lead: string;
  apps: StartupAppView[];
  canOpenLog: boolean;
}

/** «1,4 с», «12 с»: в интерфейсе без дробей после десяти секунд. */
export function formatDelaySeconds(ms: number): string {
  const seconds = Math.max(0, ms) / 1000;
  const text = seconds < 10 ? seconds.toFixed(1).replace(".", ",") : String(Math.round(seconds));
  return `${text} ${t.secondsShort}`;
}

function describeApp(name: string, verdict: StartupVerdict, index: number): StartupAppView {
  const label = startupAppDisplayName(name);
  if (verdict === "after_protection") {
    return { key: `${name}:${index}`, name, label, verdict, text: t.appAfter(), badge: t.badgeAfter, tone: "ok" };
  }
  if (verdict === "before_protection") {
    return { key: `${name}:${index}`, name, label, verdict, text: t.appBefore(), badge: t.badgeBefore, tone: "warn" };
  }
  return { key: `${name}:${index}`, name, label, verdict: "unknown", text: t.appUnknown(), badge: t.badgeUnknown, tone: "neutral" };
}

/** Переводит ответ `get_startup_proof` в человеческие формулировки без жаргона и красных тонов. */
export function describeStartupProof(proof: StartupProof): StartupProofView {
  const apps = proof.apps.map((app, i) => describeApp(app.name, app.verdict, i));
  const protectionOn = proof.protection_on_ms != null;
  const lead = !protectionOn
    ? t.notProtectedYet
    : proof.protection_delay_ms != null
      ? t.protectionOnAfter(formatDelaySeconds(proof.protection_delay_ms))
      : t.protectionOn;
  const hasBefore = apps.some((a) => a.verdict === "before_protection");
  const allAfter = apps.length > 0 && apps.every((a) => a.verdict === "after_protection");
  return {
    tone: hasBefore ? "warn" : allAfter ? "ok" : "info",
    title: hasBefore ? t.summaryWarn : allAfter ? t.summaryOk : t.summaryInfo,
    lead,
    apps,
    canOpenLog: proof.log_path != null,
  };
}

export type StartupProofResult = { ok: true; proof: StartupProof } | { ok: false };

/** Загружает данные; сбой команды превращается в состояние ошибки, а не в исключение. */
export async function loadStartupProof(fetcher: () => Promise<StartupProof>): Promise<StartupProofResult> {
  try {
    return { ok: true, proof: await fetcher() };
  } catch {
    return { ok: false };
  }
}

export type RestartAndRefreshResult =
  | { ok: true; refreshed: StartupProofResult }
  | { ok: false; error: string };

export const RESTART_REFRESH_DELAY_MS = 1600;

/** Перезапускает ИИ-приложение, ждёт ~1,6 с и обновляет данные порядка запуска. */
export async function restartAndRefreshStartupProof(params: {
  appName: string;
  restart: (appName: string) => Promise<void>;
  refresh: () => Promise<StartupProof>;
  wait?: (ms: number) => Promise<void>;
  delayMs?: number;
}): Promise<RestartAndRefreshResult> {
  const { appName, restart, refresh, delayMs = RESTART_REFRESH_DELAY_MS } = params;
  const wait = params.wait ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  try {
    await restart(appName);
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  await wait(delayMs);
  return { ok: true, refreshed: await loadStartupProof(refresh) };
}
