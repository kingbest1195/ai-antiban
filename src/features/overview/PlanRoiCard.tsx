import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { AiMark, Badge, cx, type AiMarkId, type BadgeTone } from "../../ui";
import type { ResetWaveNotice } from "../../utils/api/clientSignals";
import type { PlanRoiSummary, PlanRoiVerdict, ResetRadarEvent } from "../../utils/api/quotaCockpitTypes";
import type { ExplainTargetProps } from "../mascot";
import "./resetRadarUi.css";

const KNOWN_AI_MARKS = new Set<AiMarkId>([
  "claude",
  "chatgpt",
  "gemini",
  "antigravity",
  "codex",
  "cursor",
]);

const PROVIDER_LABELS: Record<string, string> = {
  claude: "Claude",
  anthropic: "Claude",
  chatgpt: "ChatGPT",
  openai: "ChatGPT",
  codex: "Codex",
  gemini: "Gemini",
  antigravity: "Antigravity",
  cursor: "Cursor",
};

function canonicalProviderKey(provider: string): string {
  const key = provider.trim().toLowerCase();
  if (key === "anthropic") return "claude";
  if (key === "openai") return "chatgpt";
  return key;
}

function toAiMarkId(provider: string): AiMarkId {
  const key = canonicalProviderKey(provider);
  if (KNOWN_AI_MARKS.has(key as AiMarkId)) return key as AiMarkId;
  return "claude";
}

function providerDisplayName(provider: string): string {
  const raw = provider.trim().toLowerCase();
  return PROVIDER_LABELS[raw] ?? PROVIDER_LABELS[canonicalProviderKey(raw)] ?? provider;
}

const RESET_WAVE_BADGE = "Можно на всю котлету";
const RESET_WAVE_GUIDANCE = "Зафиксирован сброс лимитов — смело запускайте тяжёлые задачи";

interface VerdictMeta {
  tone: BadgeTone;
  badge: string;
  guidance: string;
  metrics: (s: PlanRoiSummary) => string;
}

const VERDICT_META: Record<PlanRoiVerdict, VerdictMeta> = {
  overpaying_reserve: {
    tone: "ok",
    badge: "Можно на всю котлету",
    guidance: "Запас большой, до сброса не успеете сжечь",
    metrics: (s) => `Свободно ~${Math.round(s.avgUnusedPct)}% окна · ${Math.round(s.idleSharePct)}% спокойных окон`,
  },
  hitting_ceiling: {
    tone: "warn",
    badge: "Притормозите с тратами",
    guidance: "Лимит тает быстро — сбавьте темп до сброса",
    metrics: (s) => `Потолок достигнут ${s.ceilingHits} раз · ср. пик ${Math.round(s.avgPeakUsedPct)}%`,
  },
  optimal: {
    tone: "ok",
    badge: "Ровный темп",
    guidance: "Расход идёт спокойно, до сброса хватит",
    metrics: (s) => `Ср. пик ${Math.round(s.avgPeakUsedPct)}% за ${s.completedWindows} заверш. окон`,
  },
  collecting_data: {
    tone: "neutral",
    badge: "Следим за темпом",
    guidance: "Собираем ритм локально, без перехвата трафика",
    metrics: (s) => `Наблюдаем ${s.observedDays} из 5 дн. (${s.completedWindows} заверш. окон)`,
  },
};

function explainAttr(
  getExplainProps: ((key: ExplainKey) => ExplainTargetProps) | undefined,
  key: ExplainKey,
): ExplainTargetProps | { "data-explain": ExplainKey } {
  return getExplainProps ? getExplainProps(key) : { "data-explain": key };
}

export interface PlanRoiCardProps {
  summaries?: PlanRoiSummary[] | null;
  activeResetWaves?: ResetWaveNotice[] | null;
  resetRadarEvents?: ResetRadarEvent[] | null;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

interface PaceRowItem {
  key: string;
  provider: string;
  displayName: string;
  verdictAttr: string;
  tone: BadgeTone;
  badge: string;
  guidance: string;
  detail: string | null;
  isResetActive: boolean;
}

function buildRows(
  summaries: PlanRoiSummary[],
  activeResetWaves: ResetWaveNotice[],
  resetRadarEvents: ResetRadarEvent[],
): PaceRowItem[] {
  const waveByKey = new Map<string, ResetWaveNotice>();
  for (const wave of activeResetWaves) {
    const key = canonicalProviderKey(wave.provider);
    if (key && !waveByKey.has(key)) waveByKey.set(key, wave);
  }

  const localResetByKey = new Map<string, ResetRadarEvent>();
  for (const ev of resetRadarEvents) {
    const key = canonicalProviderKey(ev.provider);
    if (key && !localResetByKey.has(key)) localResetByKey.set(key, ev);
  }

  const seenKeys = new Set<string>();
  const rows: PaceRowItem[] = [];

  for (const item of summaries) {
    const key = canonicalProviderKey(item.provider);
    seenKeys.add(key);
    const wave = waveByKey.get(key);
    const localReset = localResetByKey.get(key);
    const hasReset = Boolean(wave || localReset);
    const meta = VERDICT_META[item.verdict] ?? VERDICT_META.collecting_data;

    const guidance = hasReset ? RESET_WAVE_GUIDANCE : meta.guidance;
    const rawDetail = wave
      ? [wave.title_ru?.trim(), wave.note_ru?.trim()].filter(Boolean).join(" — ")
      : localReset
        ? `Ранний сброс ${localReset.windowKind}: было ${Math.round(localReset.prevUsedPct)}% → стало ${Math.round(localReset.currUsedPct)}%`
        : meta.metrics(item);

    const detail = rawDetail && rawDetail !== guidance ? rawDetail : null;

    rows.push({
      key: `summary:${item.provider}`,
      provider: item.provider,
      displayName: providerDisplayName(item.provider),
      verdictAttr: hasReset ? "reset_wave" : item.verdict,
      tone: hasReset ? "ok" : meta.tone,
      badge: hasReset ? RESET_WAVE_BADGE : meta.badge,
      guidance,
      detail,
      isResetActive: hasReset,
    });
  }

  for (const [key, wave] of waveByKey.entries()) {
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    const note = [wave.title_ru?.trim(), wave.note_ru?.trim()].filter(Boolean).join(" — ");
    rows.push({
      key: `wave:${wave.id}`,
      provider: wave.provider,
      displayName: providerDisplayName(wave.provider),
      verdictAttr: "reset_wave",
      tone: "ok",
      badge: RESET_WAVE_BADGE,
      guidance: RESET_WAVE_GUIDANCE,
      detail: note && note !== RESET_WAVE_GUIDANCE ? note : null,
      isResetActive: true,
    });
  }

  for (const [key, ev] of localResetByKey.entries()) {
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    const detail = `Ранний сброс ${ev.windowKind}: было ${Math.round(ev.prevUsedPct)}% → стало ${Math.round(ev.currUsedPct)}%`;
    rows.push({
      key: `reset:${ev.id}`,
      provider: ev.provider,
      displayName: providerDisplayName(ev.provider),
      verdictAttr: "reset_wave",
      tone: "ok",
      badge: RESET_WAVE_BADGE,
      guidance: RESET_WAVE_GUIDANCE,
      detail: detail !== RESET_WAVE_GUIDANCE ? detail : null,
      isResetActive: true,
    });
  }

  return rows;
}

/**
 * Карточка «Темп и сбросы лимитов»: локальный ритм расхода квот
 * и активные волны сбросов без перехвата трафика (MITM).
 */
export function PlanRoiCard({
  summaries,
  activeResetWaves,
  resetRadarEvents,
  getExplainProps,
}: PlanRoiCardProps) {
  const safeSummaries = summaries ?? [];
  const safeWaves = activeResetWaves ?? [];
  const safeEvents = resetRadarEvents ?? [];

  if (safeSummaries.length === 0 && safeWaves.length === 0 && safeEvents.length === 0) {
    return null;
  }

  const rows = buildRows(safeSummaries, safeWaves, safeEvents);
  if (rows.length === 0) return null;

  return (
    <section
      className="zs-card za-roi"
      aria-label="Темп и сбросы лимитов"
      data-testid="plan-roi-card"
      {...explainAttr(getExplainProps, "paceAndResets")}
    >
      <div className="zs-card__head">
        <h3 className="zs-card__title">Темп и сбросы лимитов</h3>
        <span className="zs-card__aside">Локально · без MITM</span>
      </div>

      <ul className="za-roi__list">
        {rows.map((row) => (
          <li
            key={row.key}
            className={cx("za-roi__row", row.isResetActive && "za-roi__row--reset")}
            data-roi-provider={row.provider}
            data-roi-verdict={row.verdictAttr}
          >
            <AiMark provider={toAiMarkId(row.provider)} size="sm" />
            <div className="za-roi__body">
              <div className="za-roi__top">
                <span className="za-roi__name">{row.displayName}</span>
                <Badge tone={row.tone}>{row.badge}</Badge>
              </div>
              <p className="za-roi__guidance">{row.guidance}</p>
              {row.detail && <p className="za-roi__detail">{row.detail}</p>}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
