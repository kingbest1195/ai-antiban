import { useEffect, useRef, useState } from "react";
import { Power } from "lucide-react";
import "../../styles/za-v51-overview.css";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { formatCountryWithCode } from "../../shared/lib/country";
import type { TunnelStatusDto } from "../../types/tunnel";
import { cx } from "../../ui";
import { WatchdogMascot } from "../mascot";
import type { ExplainTargetProps, GuardianCloak, MascotMoodV51, MascotState } from "../mascot";
import type { FloodTone, OverviewHeroState } from "../shell-v4/types";
import { countryInPrepositionalRu } from "./countryGrammar";
import type { UnifiedVerdict } from "./overviewHeroModel";
import { useOffConfirm } from "./useOffConfirm";

export interface OverviewHeroSelectiveRoute {
  mode?: "user_vpn" | "hybrid" | "full_key";
  countryLabel?: string;
  ip?: string;
  routeLabel?: string | null;
  primaryTargetLabel?: string;
  primaryExitLabel?: string;
  note?: string | null;
  secondaryTargetLabel?: string;
  secondaryExitLabel?: string;
}

export interface OverviewHeroV4Props {
  protectionOn: boolean;
  startupPending?: boolean;
  toggling?: boolean;
  stopped: boolean;
  alert: boolean;
  vpnConnected?: boolean;
  currentIp: string;
  countryCode?: string | null;
  countryName?: string | null;
  trustScore: number;
  riskLabel?: string;
  riskTone?: "ok" | "warn" | "danger" | "neutral" | "info";
  dnsExemptNote?: string | null;
  selectiveRoute?: OverviewHeroSelectiveRoute | null;
  tunnelStatus?: TunnelStatusDto | null;
  pinned: boolean;
  strictPin: boolean;
  hideIpMode: boolean;
  onToggleHideIp: () => void;
  onCopyIp: () => void;
  onTogglePin: () => void;
  onToggleStrictPin: () => void;
  onEnableProtection: () => void;
  onDisableProtection: () => void;
  onFirstOffClick?: () => void;
  onStopTraffic: () => void;
  onResumeTraffic: () => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
  heroStateOverride?: OverviewHeroState;
  verdict?: UnifiedVerdict;
  forceOverrideActive?: boolean;
  forceResetting?: boolean;
  onResetForceOverride?: () => void;
  cooldownActive?: boolean;
  cooldownText?: string;
  cooldownCountry?: string;
  cooldownDismissing?: boolean;
  onCooldownReturn?: () => void;
  onCooldownDismiss?: () => void;
  onSwitchServer?: () => void;
  onRetry?: () => void;
  onPetMascot?: () => void;
  isTalking?: boolean;
  petMood?: "m-happy" | null;
  guardian?: boolean;
  cloak?: GuardianCloak;
  compact?: boolean;
}

const explainAttrs = (key: ExplainKey, fn?: (k: ExplainKey) => ExplainTargetProps): Partial<ExplainTargetProps> =>
  fn ? fn(key) : { "data-explain": key };
const toneCls = (t: FloodTone) => (t === "ok" ? "is-ok" : t === "warn" ? "is-wrn" : t === "danger" ? "is-bad" : t === "room" ? "is-pap" : "");
const stripCode = (s?: string | null) => (s ?? "").replace(/\s*\([A-Z]{2}\)\s*$/i, "").trim();

interface HeroCopySpec { tone: FloodTone; mood: MascotMoodV51; mascotState: MascotState; title: string; sub: string; titleCls: string; }

function resolveHeroSpec(heroState: OverviewHeroState, countryCode: string | null | undefined, countryLabel: string, trustScore: number, vpnConnected: boolean, offLeft: number, riskLabel: string, verdict?: UnifiedVerdict, cooldownText?: string): HeroCopySpec {
  const inCountry = countryInPrepositionalRu(countryCode, countryLabel);
  const coolSub = cooldownText?.trim()
    ? "ИИ видят вас в другой стране. Осталось подождать:"
    : "ИИ видят вас в другой стране. Подождите немного";
  if (verdict && heroState !== "ask") {
    const titleCls = verdict.kind === "drop" || verdict.kind === "sanctioned" || verdict.kind === "blocked" || verdict.kind === "cool" || verdict.kind === "force"
      ? "za5-d2"
      : "za5-d1";
    let sub: string;
    switch (verdict.kind) {
      case "on":
        sub = inCountry
          ? `ИИ видят вас ${inCountry}. Доверие к адресу ${trustScore} из 100 · ${riskLabel}`
          : `Доверие к адресу ${trustScore} из 100 · ${riskLabel}`;
        break;
      case "wait":
        sub = "Проверяем сервер, это пара секунд";
        break;
      case "drop":
        sub = "Ваш настоящий IP остался скрыт";
        break;
      case "sanctioned":
        sub = inCountry
          ? `ИИ видят вас ${inCountry} — доступ запрещён. Смените сервер`
          : "Эта страна не поддерживается ИИ. Смените сервер";
        break;
      case "blocked":
        sub = `Доверие к адресу ${trustScore} из 100 · смените сервер или проверьте снова`;
        break;
      case "paused":
        sub = inCountry
          ? `ИИ видят вас ${inCountry}. Доверие к адресу ${trustScore} из 100 · ${riskLabel}`
          : `Доверие к адресу ${trustScore} из 100 · ${riskLabel}`;
        break;
      case "cool":
        sub = coolSub;
        break;
      case "force":
        sub = "Вы разрешили это сами. ИИ видят ваш настоящий IP";
        break;
      case "partial":
        sub = inCountry
          ? `ИИ видят вас ${inCountry}. Доверие к адресу ${trustScore} из 100 · ${riskLabel}`
          : `Доверие к адресу ${trustScore} из 100 · ${riskLabel}`;
        break;
      case "off":
        sub = vpnConnected ? "Защита выключена · трафик идёт через ваш VPN" : "ИИ видят ваш настоящий IP";
        break;
      case "stopped":
        sub = "Трафик к ИИ остановлен вручную. Обычные сайты работают";
        break;
    }
    return {
      tone: verdict.tone,
      mood: verdict.mood,
      mascotState: verdict.mascotState,
      title: verdict.title,
      sub,
      titleCls,
    };
  }
  switch (heroState) {
    case "on": return { tone: "ok", mood: "m-on", mascotState: "protected", title: "Можно\nработать", sub: inCountry ? `ИИ видят вас ${inCountry}. Доверие к адресу ${trustScore} из 100 · ${riskLabel}` : `Доверие к адресу ${trustScore} из 100 · ${riskLabel}`, titleCls: "za5-d1" };
    case "wait": return { tone: "quiet", mood: "m-scan", mascotState: "scanning", title: "Включаем\nзащиту", sub: "Проверяем сервер, это пара секунд", titleCls: "za5-d1" };
    case "ask": return { tone: "warn", mood: "m-ask", mascotState: "warmup", title: "Точно\nвыключить?", sub: `Нажмите ещё раз · отмена через ${offLeft} с`, titleCls: "za5-d1" };
    case "drop": return { tone: "danger", mood: "m-bad", mascotState: "alert", title: "Связь упала.\nИИ на паузе", sub: "Ваш настоящий IP остался скрыт", titleCls: "za5-d2" };
    case "cool": return { tone: "warn", mood: "m-cool", mascotState: "warmup", title: "Пока не входите\nи не платите", sub: coolSub, titleCls: "za5-d2" };
    case "force": return { tone: "warn", mood: "m-bad", mascotState: "alert", title: "ИИ работают\nбез защиты", sub: "Вы разрешили это сами. ИИ видят ваш настоящий IP", titleCls: "za5-d2" };
    case "off": return { tone: "quiet", mood: "m-off", mascotState: "sleep", title: "Защита\nвыключена", sub: vpnConnected ? "Защита выключена · трафик идёт через ваш VPN" : "ИИ видят ваш настоящий IP", titleCls: "za5-d1" };
    case "stopped": return { tone: "quiet", mood: "m-off", mascotState: "sleep", title: "ИИ\nна паузе", sub: "Трафик к ИИ остановлен вручную. Обычные сайты работают", titleCls: "za5-d1" };
  }
}

/**
 * Sticky-герой «Обзора» DS v5.1 (`.za5-hero.za5-ton`): 8 состояний, круговая заливка `.za5-fld`,
 * 2-клик выключение (4 с из `useOffConfirm`) и страж `.za5-hdog` (`<WatchdogMascot variant="v51" />`).
 */
export function OverviewHeroV4(props: OverviewHeroV4Props) {
  const {
    protectionOn, startupPending = false, toggling = false, stopped, alert, vpnConnected = false,
    countryCode, countryName, trustScore, riskLabel = "Риск блокировки: низкий",
    onEnableProtection, onDisableProtection, onFirstOffClick, onStopTraffic, onResumeTraffic,
    getExplainProps, heroStateOverride, verdict, forceOverrideActive = false, forceResetting = false,
    onResetForceOverride, cooldownActive = false, cooldownText, cooldownDismissing = false, onCooldownDismiss, onSwitchServer, onRetry,
    onPetMascot, isTalking = false, petMood = null, guardian = false, cloak, compact = false,
  } = props;

  const locked = Boolean(startupPending || toggling);
  const { offConfirm, offLeft, handleToggle } = useOffConfirm({
    on: protectionOn, locked, onEnable: onEnableProtection, onDisable: onDisableProtection, onFirstClick: onFirstOffClick,
  });

  const baseState: OverviewHeroState = verdict?.heroState ?? heroStateOverride ?? (
    stopped ? "stopped" : alert ? "drop" : !protectionOn ? "off" : startupPending ? "wait"
      : forceOverrideActive ? "force" : cooldownActive ? "cool" : "on"
  );
  const isDangerVerdict = verdict?.kind === "sanctioned" || verdict?.kind === "blocked";
  const heroState: OverviewHeroState = offConfirm && protectionOn && !stopped && !alert && !isDangerVerdict ? "ask" : baseState;
  const effectiveKind = heroState === "ask" ? "ask" : (verdict?.kind ?? heroState);
  const countryLabel = stripCode(countryName) || (countryCode ? stripCode(formatCountryWithCode(countryCode)) : "");
  const spec = resolveHeroSpec(heroState, countryCode, countryLabel, trustScore, vpnConnected, offLeft, riskLabel, verdict, cooldownText);

  const hydratedRef = useRef(false);
  const prevToneRef = useRef<FloodTone>(spec.tone);
  const [prevTone, setPrevTone] = useState<FloodTone>(spec.tone);
  const [floodSeq, setFloodSeq] = useState(0);
  const [flooding, setFlooding] = useState(false);
  const [userToggled, setUserToggled] = useState(false);

  useEffect(() => {
    if (prevToneRef.current !== spec.tone) {
      if (!hydratedRef.current) {
        prevToneRef.current = spec.tone;
        setPrevTone(spec.tone);
        setFlooding(false);
      } else {
        setPrevTone(prevToneRef.current);
        prevToneRef.current = spec.tone;
        setFloodSeq((seq) => seq + 1);
        setFlooding(true);
      }
    }
    if (!startupPending) {
      hydratedRef.current = true;
    }
  }, [spec.tone, startupPending]);

  useEffect(() => {
    if (!flooding) return;
    const timer = window.setTimeout(() => {
      setPrevTone(spec.tone);
      setFlooding(false);
    }, 800);
    return () => window.clearTimeout(timer);
  }, [flooding, floodSeq, spec.tone]);

  const handleFloodAnimationEnd = () => {
    setPrevTone(spec.tone);
    setFlooding(false);
  };

  const curToneCls = toneCls(spec.tone);
  const cloakCls = guardian && cloak === "gold" ? "is-gold" : guardian && cloak === "obsidian" ? "is-obsidian" : "";
  const isRiskStop = effectiveKind === "sanctioned" || effectiveKind === "blocked";
  const isPausedKind = effectiveKind === "paused";
  const showPowerSwitch = !isRiskStop && (heroState === "on" || heroState === "ask" || heroState === "cool" || heroState === "off");
  const showStopBtn = !compact && !isRiskStop && (heroState === "on" || heroState === "force");
  const showCooldownDismiss = effectiveKind === "cool" && Boolean(onCooldownDismiss);
  const showMultiActs =
    (showStopBtn && heroState === "force") ||
    (isRiskStop && Boolean(onSwitchServer) && Boolean(onRetry)) ||
    (isPausedKind && Boolean(onSwitchServer) && showPowerSwitch) ||
    (showCooldownDismiss && showPowerSwitch) ||
    (effectiveKind === "drop" && Boolean(onSwitchServer));
  const switchLabel = heroState === "ask" ? `Выключить · ${offLeft} с` : heroState === "off" ? "Включить" : "Включена";

  const effectiveMood: MascotMoodV51 =
    petMood ?? (isTalking && heroState !== "off" && heroState !== "stopped" ? "m-talk" : spec.mood);

  return (
    <section
      className={cx("za5-hero za5-hero--overview za5-ton", !flooding || floodSeq === 0 ? curToneCls : toneCls(prevTone))}
      aria-label="Состояние защиты"
      data-tour="overview-hero"
      data-hero-state={heroState}
      data-verdict-kind={effectiveKind}
    >
      <i
        key={floodSeq}
        className={cx("za5-fld za5-ton", curToneCls, flooding && floodSeq > 0 && (floodSeq % 2 === 1 ? "is-a" : "is-b"))}
        onAnimationEnd={handleFloodAnimationEnd}
        aria-hidden="true"
      />
      <div className={cx("za5-hero-in za5-ton", curToneCls)}>
        <h2 className={spec.titleCls}>{spec.title}</h2>
        <p className="za5-sub" role={heroState === "ask" ? "status" : undefined} aria-live={heroState === "ask" ? "polite" : undefined}>{spec.sub}</p>
        {effectiveKind === "cool" && cooldownText && <div className="za5-num za5-hero-cool-num">{cooldownText}</div>}
      </div>

      {heroState !== "wait" && (
        <div className={cx("za5-acts za5-ton", curToneCls, showMultiActs && "is-multi")}>
          {showPowerSwitch && (
            <button type="button" className={cx("za5-bsw", heroState !== "off" && "is-r", heroState === "ask" && "is-ask", userToggled && "is-anim")} role="switch" aria-checked={protectionOn} aria-label="Защита" disabled={locked} onClick={() => { setUserToggled(true); handleToggle(); }} {...explainAttrs("protection", getExplainProps)}>
              <b><Power size={23} strokeWidth={2.4} aria-hidden="true" /></b>
              <span>{switchLabel}</span>
            </button>
          )}
          {isRiskStop && (
            <>
              {onSwitchServer ? (
                <button type="button" className="za5-b is-dk is-lg" onClick={onSwitchServer}>Сменить сервер</button>
              ) : (
                <button type="button" className="za5-b is-dk is-lg" onClick={onRetry ?? onEnableProtection}>Проверить снова</button>
              )}
              {onSwitchServer && onRetry && <button type="button" className="za5-b is-fk is-lg" onClick={onRetry}>Проверить снова</button>}
            </>
          )}
          {effectiveKind === "drop" && (
            <>
              <button type="button" className="za5-b is-dk is-lg" onClick={onRetry ?? onEnableProtection}>Вернуть связь</button>
              {onSwitchServer && <button type="button" className="za5-b is-fk is-lg" onClick={onSwitchServer}>Сменить сервер</button>}
            </>
          )}
          {isPausedKind && onSwitchServer && (
            <button type="button" className="za5-b is-fk is-lg" onClick={onSwitchServer}>Сменить сервер</button>
          )}
          {showCooldownDismiss && (
            <button
              type="button"
              className="za5-b is-fk is-lg"
              data-testid="overview-cooldown-dismiss-btn"
              disabled={cooldownDismissing}
              onClick={onCooldownDismiss}
            >
              {cooldownDismissing ? "Снимаем…" : "Снять паузу"}
            </button>
          )}
          {heroState === "force" && (
            <button type="button" className="za5-b is-dk is-lg" disabled={forceResetting} onClick={onResetForceOverride} {...explainAttrs("forceAllow", getExplainProps)}>
              {forceResetting ? "Сбрасываем…" : "Снова проверять"}
            </button>
          )}
          {heroState === "stopped" && (
            <button type="button" className="za5-b is-dk is-lg" onClick={onResumeTraffic} {...explainAttrs("resume", getExplainProps)}>Возобновить</button>
          )}
          {showStopBtn && (
            <button type="button" className="za5-b is-fk is-lg" onClick={onStopTraffic} {...explainAttrs("stop", getExplainProps)}><span>Остановить ИИ</span></button>
          )}
        </div>
      )}

      <button type="button" className={cx("za5-hdog za5-ton", curToneCls, cloakCls)} aria-label="Спросить стража" onClick={onPetMascot}>
        <WatchdogMascot variant="v51" state={spec.mascotState} mood={effectiveMood} guardian={guardian} cloak={cloak} decorative />
      </button>
    </section>
  );
}
