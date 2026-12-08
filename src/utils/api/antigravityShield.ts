import type {
  BidirectionalTeleportResult,
  ContextDirection,
  ProjectRestoreBackupResult,
} from "../../types/bunker";
import { isTauri, tauriInvoke } from "./client";

export type AntigravityVectorStatus = "ok" | "warning" | "critical" | "unknown";

export interface AntigravityVectorReport {
  id: string;
  title: string;
  status: AntigravityVectorStatus;
  summary: string;
  actionHint?: string | null;
}

export interface AntigravityShieldReport {
  checkedAt: number;
  overallOk: boolean;
  antigravityFullActive: boolean;
  routeId?: string | null;
  exitIp?: string | null;
  exitCountry?: string | null;
  exitTimezone?: string | null;
  osTzSynced: boolean;
  currentOsTz?: string | null;
  ruBanksDirect: boolean;
  vectors: AntigravityVectorReport[];
  billing400Hint: string;
}

export interface AntigravityBillingDiagnosis {
  networkClean: boolean;
  likelyBillingRegionMismatch: boolean;
  httpStatus?: number | null;
  exitCountry?: string | null;
  title: string;
  explanation: string;
  recommendedSteps: string[];
}

export interface DiscoveredProject {
  path: string;
  name: string;
  hasClaudeMd: boolean;
  hasAgentsMd: boolean;
  hasGeminiMd: boolean;
}

function buildMockShieldReport(presetActive = true): AntigravityShieldReport {
  return {
    checkedAt: Math.floor(Date.now() / 1000),
    overallOk: presetActive,
    antigravityFullActive: presetActive,
    routeId: presetActive ? "mock-us-route" : null,
    exitIp: "198.51.100.10",
    exitCountry: "US",
    exitTimezone: "America/New_York",
    osTzSynced: true,
    currentOsTz: "America/New_York",
    ruBanksDirect: true,
    vectors: [
      {
        id: "route_google_oauth",
        title: "Маршрут Google AI + OAuth",
        status: presetActive ? "ok" : "critical",
        summary: presetActive
          ? "Antigravity, Gemini и вход Google идут по одному маршруту; банки РФ остаются напрямую."
          : "Antigravity и Gemini не сведены на один маршрут.",
        actionHint: presetActive ? null : "Нажмите «Настроить защиту», чтобы свести сервисы в один маршрут.",
      },
      {
        id: "dns_doh",
        title: "DNS / DoH для *.googleapis.com",
        status: "ok",
        summary: "Домены *.googleapis.com и *.google не утекают на провайдерский DNS.",
      },
      {
        id: "webrtc_stun",
        title: "WebRTC / STUN (UDP)",
        status: "ok",
        summary: "Утечки реального IP по UDP не обнаружено.",
      },
      {
        id: "os_tz_locale",
        title: "Часовой пояс и локаль ОС",
        status: "ok",
        summary: "Часовой пояс ОС (America/New_York) согласован с регионом выхода.",
      },
      {
        id: "google_billing_400",
        title: "Регион платёжного профиля Google (400)",
        status: "ok",
        summary: "Зависит от страны платёжного профиля Google.",
      },
    ],
    billing400Hint:
      "Выход (US), DNS и время ОС в порядке, но при ошибке 400 Google ориентируется на страну платёжного профиля Google.",
  };
}

/** Получить статус 5-векторного Антигравити-щита. */
export async function getAntigravityShieldStatus(): Promise<AntigravityShieldReport> {
  if (isTauri()) {
    return await tauriInvoke<AntigravityShieldReport>("get_antigravity_shield_status");
  }
  return buildMockShieldReport(true);
}

/** Включить композитный пресет `antigravity_full` (`antigravity` + `gemini` + Google OAuth). */
export async function applyAntigravityFullPreset(
  routeId?: string | null,
): Promise<AntigravityShieldReport> {
  if (isTauri()) {
    return await tauriInvoke<AntigravityShieldReport>("apply_antigravity_full_preset_cmd", {
      routeId: routeId ?? null,
    });
  }
  return buildMockShieldReport(true);
}

/** Честная диагностика ошибки 400 региона платёжного профиля Google. */
export async function diagnoseAntigravity400(
  httpStatus?: number | null,
): Promise<AntigravityBillingDiagnosis> {
  if (isTauri()) {
    return await tauriInvoke<AntigravityBillingDiagnosis>("diagnose_antigravity_400_cmd", {
      httpStatus: httpStatus ?? null,
    });
  }
  return {
    networkClean: true,
    likelyBillingRegionMismatch: true,
    httpStatus: httpStatus ?? 400,
    exitCountry: "US",
    title: "Сеть чистая — регион зависит от платёжного профиля Google",
    explanation:
      "Выход (US), DNS и время ОС в порядке, но при ошибке 400 Google ориентируется на страну платёжного профиля (Google Payments / Play и номер +7).",
    recommendedSteps: [
      "Проверьте страну профиля в payments.google.com или используйте чистый аккаунт с регионом выхода.",
    ],
  };
}

/** Двусторонний перенос контекста `CLAUDE.md <-> AGENTS.md / .gemini/GEMINI.md` в папку проекта или буфер. */
export async function teleportProjectContext(
  direction: ContextDirection,
  projectDir?: string | null,
  writeToProject = false,
  copyOnly = !writeToProject,
): Promise<BidirectionalTeleportResult> {
  if (isTauri()) {
    return await tauriInvoke<BidirectionalTeleportResult>("teleport_project_context", {
      direction,
      projectDir: projectDir ?? null,
      writeToProject,
      copyOnly,
    });
  }
  return {
    direction,
    primaryMarkdown:
      direction === "claude_to_agents"
        ? "# GEMINI.md — Google Antigravity & Gemini Context\n\nRules migrated safely ([REDACTED]).\n"
        : "# CLAUDE.md — Claude Code Context\n\nRules migrated safely ([REDACTED]).\n",
    secretsRedactedCount: 1,
    sourcesUsed: direction === "claude_to_agents" ? ["CLAUDE.md"] : ["AGENTS.md", ".gemini/GEMINI.md"],
    filesWritten: writeToProject && projectDir ? [`${projectDir}/AGENTS.md`] : [],
    backupFiles: [],
    projectDir: projectDir ?? null,
  };
}

/** Откатить файлы проекта из `.zastava-backup` после двустороннего переноса. */
export async function restoreProjectContextBackup(
  projectDir: string,
): Promise<ProjectRestoreBackupResult> {
  if (isTauri()) {
    return await tauriInvoke<ProjectRestoreBackupResult>("restore_project_context_backup", {
      projectDir,
    });
  }
  return {
    projectDir,
    restoredFiles: [`${projectDir}/AGENTS.md`],
  };
}

/** Локальный поиск реальных проектов с `CLAUDE.md`, `AGENTS.md` или `.gemini/GEMINI.md`. */
export async function discoverTeleportProjects(): Promise<DiscoveredProject[]> {
  if (isTauri()) {
    return await tauriInvoke<DiscoveredProject[]>("discover_teleport_projects_cmd");
  }
  return [];
}

/** Открыть нативный диалог выбора папки проекта ОС. */
export async function pickProjectFolder(): Promise<string | null> {
  if (isTauri()) {
    return await tauriInvoke<string | null>("pick_project_folder_cmd");
  }
  return null;
}
