import { useEffect, useState } from "react";
import { X } from "lucide-react";
import { AiMark, Badge, cx, type AiMarkId } from "../../ui";
import { getClientSignals, type ResetWaveNotice } from "../../utils/api/clientSignals";
import type { ResetRadarEvent } from "../../utils/api/quotaCockpitTypes";
import "./resetRadarUi.css";

export const RESET_RADAR_DISMISSED_KEY = "zastava:reset-radar-dismissed";

const KNOWN_AI_MARKS = new Set<AiMarkId>(["claude", "chatgpt", "gemini", "antigravity", "codex", "cursor"]);
const PROVIDER_LABELS: Record<string, string> = {
  claude: "Claude", chatgpt: "ChatGPT", openai: "ChatGPT", codex: "Codex",
  gemini: "Gemini", antigravity: "Antigravity", cursor: "Cursor",
};

function toAiMarkId(provider: string): AiMarkId {
  const key = provider.toLowerCase();
  if (key === "openai") return "chatgpt";
  if (KNOWN_AI_MARKS.has(key as AiMarkId)) return key as AiMarkId;
  return "claude";
}

function readDismissedIds(): string[] {
  try {
    if (typeof localStorage === "undefined" || typeof localStorage.getItem !== "function") return [];
    const raw = localStorage.getItem(RESET_RADAR_DISMISSED_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function writeDismissedIds(ids: string[]): void {
  try {
    if (typeof localStorage === "undefined" || typeof localStorage.setItem !== "function") return;
    localStorage.setItem(RESET_RADAR_DISMISSED_KEY, JSON.stringify(ids.slice(-100)));
  } catch {
    // ignore storage errors
  }
}

export interface ResetRadarBannerProps {
  events?: ResetRadarEvent[];
  initialGlobalWaves?: ResetWaveNotice[];
  initialDismissedIds?: string[];
  onDismiss?: (id: string) => void;
}

/** Баннер Reset Radar: локальные ранние сбросы лимитов + глобальные reset_waves. */
export function ResetRadarBanner({
  events = [],
  initialGlobalWaves,
  initialDismissedIds,
  onDismiss,
}: ResetRadarBannerProps) {
  const [globalWaves, setGlobalWaves] = useState<ResetWaveNotice[]>(initialGlobalWaves ?? []);
  const [dismissedIds, setDismissedIds] = useState<string[]>(
    () => initialDismissedIds ?? readDismissedIds(),
  );

  useEffect(() => {
    if (initialGlobalWaves !== undefined) return;
    let active = true;
    getClientSignals()
      .then((res) => {
        if (!active) return;
        const waves = res.active_reset_waves?.length ? res.active_reset_waves : res.signals?.reset_waves ?? [];
        setGlobalWaves(waves);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [initialGlobalWaves]);

  const dismissedSet = new Set(dismissedIds);
  const visibleLocal = events.filter((ev) => !dismissedSet.has(ev.id));
  const visibleGlobal = globalWaves.filter((wave) => !dismissedSet.has(wave.id));

  if (visibleLocal.length === 0 && visibleGlobal.length === 0) return null;

  const dismiss = (id: string) => {
    setDismissedIds((prev) => {
      if (prev.includes(id)) return prev;
      const next = [...prev, id];
      writeDismissedIds(next);
      return next;
    });
    onDismiss?.(id);
  };

  return (
    <section className="za-radar" aria-label="Сбросы лимитов" data-testid="reset-radar-banner">
      {visibleLocal.map((ev) => {
        const providerName = PROVIDER_LABELS[ev.provider.toLowerCase()] ?? ev.provider;
        return (
          <article key={ev.id} className={cx("za-radar__item", "za-radar__item--local")} data-reset-id={ev.id}>
            <AiMark provider={toAiMarkId(ev.provider)} size="sm" />
            <div className="za-radar__body">
              <div className="za-radar__title-row">
                <p className="za-radar__title">Лимит {providerName} сбросился раньше срока</p>
                <Badge tone="ok">{ev.windowKind}</Badge>
              </div>
              <p className="za-radar__sub">
                Было {Math.round(ev.prevUsedPct)}% → стало {Math.round(ev.currUsedPct)}%. Можно продолжать работу.
              </p>
            </div>
            <button
              type="button"
              className="za-radar__close"
              aria-label="Скрыть уведомление о сбросе"
              onClick={() => dismiss(ev.id)}
            >
              <X size={16} strokeWidth={1.9} aria-hidden="true" />
            </button>
          </article>
        );
      })}

      {visibleGlobal.map((wave) => (
        <article key={wave.id} className="za-radar__item" data-reset-id={wave.id}>
          <AiMark provider={toAiMarkId(wave.provider)} size="sm" />
          <div className="za-radar__body">
            <div className="za-radar__title-row">
              <p className="za-radar__title">{wave.title_ru}</p>
              <Badge tone="info">{wave.window}</Badge>
            </div>
            {wave.note_ru && <p className="za-radar__sub">{wave.note_ru}</p>}
          </div>
          <button
            type="button"
            className="za-radar__close"
            aria-label="Скрыть уведомление о волне сброса"
            onClick={() => dismiss(wave.id)}
          >
            <X size={16} strokeWidth={1.9} aria-hidden="true" />
          </button>
        </article>
      ))}
    </section>
  );
}
