import { useState, type CSSProperties } from "react";
import { Bell } from "lucide-react";
import { AiMark } from "../../ui/AiMark";
import { cx } from "../../ui";
import type { RoutesSnapshot } from "../../types";
import type { ShowToast } from "../../shared/hooks";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ClaudeHiddenRadarReport, ClaudeTelemetryStatus } from "../../utils/api/claudeTelemetry";
import { ProfilesSection } from "../backup/ProfilesSection";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Explain } from "../shell-v4";
import { ClaudeHiddenRadarCard } from "./ClaudeHiddenRadarCard";
import { ClaudePrivacyV4Card } from "./ClaudePrivacyV4Card";
import "../../styles/za-v51-sections.css";

export interface ClaudeV4ScreenProps {
  currentIp?: string;
  currentCountry?: string;
  hideIpMode?: boolean;
  routesSnapshot?: RoutesSnapshot | null;
  refreshTrigger?: number;
  visible?: boolean;
  initialTelemetryStatus?: ClaudeTelemetryStatus | null;
  initialHiddenRadarReport?: ClaudeHiddenRadarReport | null;
  onRoutesUpdated?: () => Promise<unknown> | void;
  onProfileSwitched?: (profileName: string, pinnedIp?: string | null) => Promise<unknown> | void;
  onToast?: ShowToast;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

const NOOP = () => {};
const WAVE_HEIGHTS = [18, 30, 52, 34, 68, 92, 46, 84, 110, 62, 102, 74, 48, 88, 118, 66, 94, 52, 76, 40, 60, 28, 36, 20];
const WAVE_BARS: ReadonlyArray<CSSProperties> = WAVE_HEIGHTS.map((h, i) => ({
  ["--h" as string]: `${h}px`,
  ["--dl" as string]: `${-((i * 0.11) % 1.1).toFixed(2)}s`,
}));

/**
 * Экран «Claude» DS v5.1 (1:1 к source/claude.html):
 * - Тёмный верх `.za5-hero.za5-ton.is-nite` со звуковой волной `.za5-wv` (`.is-quiet` при тишине)
 * - `<AiMark provider="claude" size="lg" />` + кнопка-тумблер «Сделать тихо» / «Тихо»
 * - Лист `.za5-sheet` с карточками `20px`: «Тишина Claude» и профили.
 */
export function ClaudeV4Screen({
  currentIp = "--",
  currentCountry = "--",
  hideIpMode = false,
  routesSnapshot = null,
  refreshTrigger = 0,
  visible = true,
  initialTelemetryStatus = null,
  initialHiddenRadarReport = null,
  onRoutesUpdated,
  onProfileSwitched = NOOP,
  onToast = NOOP,
  getExplainProps,
}: ClaudeV4ScreenProps) {
  const shellExplain = useShellV4Explain();
  const resolvedExplainProps = getExplainProps ?? shellExplain?.getExplainProps;
  const [heroStatus, setHeroStatus] = useState<ClaudeTelemetryStatus | null>(initialTelemetryStatus);
  const [toggleRequest, setToggleRequest] = useState(0);
  const [userToggled, setUserToggled] = useState(false);
  const quiet = (heroStatus?.profile ?? "off") !== "off";

  return (
    <div className="za5-sec-root" data-testid="claude-v4-screen">
      <section className="za5-hero za5-ton is-nite za5-sec-hero za5-sec-hero--tall">
        <div className={cx("za5-wv", quiet && "is-quiet")} aria-hidden="true">
          {WAVE_BARS.map((style, idx) => (
            <i key={idx} style={style} />
          ))}
        </div>

        <div className="za5-sec-hero-in">
          <div className="za5-sec-head">
            <AiMark provider="claude" size="lg" />
            <div className="za5-sec-head-body">
              <h1 className="za5-sec-title">
                {quiet ? "Claude работает\nмолча" : "Claude шлёт\nотчёты"}
              </h1>
              <p className="za5-sec-sub">
                {quiet
                  ? "Отчёты и статистика отключены"
                  : "Ошибки, опросы и статистика уходят в фоне"}
              </p>
            </div>
          </div>

          <div className="za5-sec-acts">
            <button
              type="button"
              role="switch"
              aria-checked={quiet}
              aria-label="Тишина Claude"
              className={cx("za5-bsw za5-sec-bsw za5-ton", quiet ? "is-ok is-r" : "is-nite", userToggled && "is-anim")}
              onClick={() => { setUserToggled(true); setToggleRequest((n) => n + 1); }}
            >
              <b><Bell size={20} strokeWidth={2.2} aria-hidden="true" /></b>
              <span>{quiet ? "Тихо" : "Сделать тихо"}</span>
            </button>
          </div>
        </div>
      </section>

      <div className="za5-sheet za5-sec-sheet">
        <div data-tour="claude-privacy">
          <ClaudePrivacyV4Card
            initialStatus={initialTelemetryStatus}
            onStatusChange={setHeroStatus}
            toggleRequest={toggleRequest}
            onToast={onToast}
            getExplainProps={resolvedExplainProps}
          />
        </div>

        <ClaudeHiddenRadarCard initialReport={initialHiddenRadarReport} />

        <div data-tour="claude-profiles">
          <ProfilesSection
            currentIp={currentIp}
            currentCountry={currentCountry}
            hideIpMode={hideIpMode}
            routesSnapshot={routesSnapshot}
            refreshTrigger={refreshTrigger}
            visible={visible}
            onRoutesUpdated={onRoutesUpdated}
            onProfileSwitched={onProfileSwitched}
            onToast={onToast}
            getExplainProps={resolvedExplainProps}
          />
        </div>
      </div>
    </div>
  );
}
