import { Check, Eye, EyeOff, KeyRound, Laptop, Lock, ShieldAlert, ShieldCheck } from "lucide-react";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { formatCountryWithCode } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import type { CoverageSnapshot } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import { AiMark, Flag, Menu, Tip, cx } from "../../ui";
import type { AiMarkId } from "../../ui";
import { getActiveAppExplainProps } from "../mascot";
import type { ExplainTargetProps } from "../mascot";
import type { FloodTone, OverviewHeroState } from "../shell-v4/types";
import { TunnelChannelPill } from "../tunnel";
import { buildActiveAppsStripModel } from "./activeAppsModel";
import { stripLeadingCountryFlag } from "./countryGrammar";
import type { UnifiedVerdictKind } from "./overviewHeroModel";
import type { OverviewHeroSelectiveRoute } from "./OverviewHeroV4";
import type { buildOverviewIpMenuItems } from "./overviewIpMenu";

const AI_NODES: ReadonlyArray<{ id: AiMarkId; label: string }> = [
  { id: "claude", label: "Claude" },
  { id: "chatgpt", label: "ChatGPT" },
  { id: "gemini", label: "Gemini" },
  { id: "antigravity", label: "Antigravity" },
];

const stripCode = (s?: string | null) => (s ?? "").replace(/\s*\([A-Z]{2}\)\s*$/i, "").trim();
const detectIsMac = () => typeof navigator === "undefined" || /Mac|iPhone|iPad|iPod/i.test(navigator.userAgent || navigator.platform || "");

export interface OverviewRouteDiagramProps {
  heroState: OverviewHeroState;
  verdictKind?: UnifiedVerdictKind;
  verdictTone?: FloodTone;
  currentIp: string;
  countryCode?: string | null;
  countryName?: string | null;
  trustScore: number;
  pinned: boolean;
  strictPin: boolean;
  hideIpMode: boolean;
  checksPassed?: number;
  checksTotal?: number;
  coverageSnapshot?: CoverageSnapshot | null;
  tunnelStatus?: TunnelStatusDto | null;
  selectiveRoute?: OverviewHeroSelectiveRoute | null;
  dnsExemptNote?: string | null;
  compact?: boolean;
  menuItems: ReturnType<typeof buildOverviewIpMenuItems>;
  onToggleHideIp: () => void;
  onOpenApps?: () => void;
  onOpenChecks?: () => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

/**
 * Карточка маршрута DS v5.1 (`.za5-pn` + 5-колоночная `.za5-pth`):
 * Компьютер -> f1 -> Сервер с флагом -> f2 -> AiMark-ряд;
 * нижняя ветка f3 (1.6s) -> обычные сайты («напрямую»).
 */
export function OverviewRouteDiagram({
  heroState, verdictKind, verdictTone, currentIp, countryCode, countryName, pinned, strictPin, hideIpMode,
  checksPassed, checksTotal, coverageSnapshot, tunnelStatus = null, selectiveRoute = null,
  dnsExemptNote = null, compact = false, menuItems, onToggleHideIp, onOpenApps, onOpenChecks, getExplainProps,
}: OverviewRouteDiagramProps) {
  const effectiveKind: UnifiedVerdictKind | "ask" = verdictKind ?? heroState;
  const isDirectBypass = effectiveKind === "force" || effectiveKind === "off";
  const isDangerGate = effectiveKind === "drop" || effectiveKind === "sanctioned" || effectiveKind === "blocked" || verdictTone === "danger";
  const isWarnGate = !isDangerGate && (effectiveKind === "paused" || effectiveKind === "partial" || effectiveKind === "cool" || verdictTone === "warn");
  const isPausedOrBlocked = isDangerGate || effectiveKind === "paused";
  const isWaiting = effectiveKind === "drop" || effectiveKind === "wait" || effectiveKind === "stopped" || isDangerGate || effectiveKind === "paused";
  const isMutedGate = effectiveKind === "wait" || isDirectBypass || effectiveKind === "stopped";
  const shortCountry = stripCode(countryName) || (countryCode ? stripCode(formatCountryWithCode(countryCode)) : "");
  const gateLabel =
    effectiveKind === "drop" ? "Упал"
      : effectiveKind === "sanctioned" ? (shortCountry || "Запрещено")
        : effectiveKind === "blocked" ? "Опасен"
          : effectiveKind === "paused" ? "На паузе"
            : effectiveKind === "wait" ? "Включаем"
              : effectiveKind === "force" ? "Мимо"
                : effectiveKind === "off" ? "Выключен"
                  : effectiveKind === "stopped" ? "На паузе"
                    : effectiveKind === "partial" ? (shortCountry || "Частично")
                      : shortCountry || "Сервер";
  const ipCaption =
    effectiveKind === "drop" ? "Ваш IP для ИИ, когда связь вернётся"
      : effectiveKind === "sanctioned" ? "Запрещённый адрес · смените сервер"
        : effectiveKind === "blocked" ? "Опасный адрес · смените сервер"
          : effectiveKind === "wait" || effectiveKind === "stopped" || effectiveKind === "paused" ? "Ваш IP для ИИ"
            : isDirectBypass ? "ИИ видят ваш настоящий IP" : "ИИ видят этот IP";
  const pinText = !pinned ? "IP не закреплён" : strictPin ? "IP закреплён, строго" : "IP закреплён";
  const hasChecks = typeof checksTotal === "number" && checksTotal > 0;
  const passed = checksPassed ?? 0;
  const directBadge = selectiveRoute?.secondaryExitLabel === "Ваш VPN" ? "ваш VPN" : "напрямую";
  const directText = directBadge === "ваш VPN" ? "Банки, Госуслуги и остальные сайты" : "Банки, Госуслуги и обычные сайты";
  const appsModel = buildActiveAppsStripModel({ coverageSnapshot, protectionOn: effectiveKind !== "off", compact });

  const cleanRouteLabel = stripLeadingCountryFlag(selectiveRoute?.routeLabel) || "VPN Заставы";
  return (
    <section
      className="za5-pn"
      aria-label="Схема маршрута"
      data-testid="overview-route-diagram"
      data-route-tone={isDangerGate ? "danger" : isWarnGate ? "warn" : isMutedGate ? "muted" : "ok"}
    >
      <div className="za5-pth">
        <div className="za5-nd za5-me">
          <span><Laptop size={21} strokeWidth={1.9} aria-hidden="true" /></span>
          <span>{detectIsMac() ? "Этот Mac" : "Этот ПК"}</span>
        </div>
        <svg className={cx("za5-l za5-f1", isWaiting && "is-st", (isDirectBypass || isDangerGate) && "is-bd", isWarnGate && "is-wrn")} aria-hidden="true">
          <path d="M0 51C20 51 14 23 36 23H900" />
        </svg>
        <div className={cx("za5-nd is-gt", isDangerGate && "is-bad", isWarnGate && "is-wrn", isMutedGate && "is-zz")}>
          <span>
            {isDangerGate || isWarnGate
              ? <ShieldAlert size={21} strokeWidth={1.9} aria-hidden="true" />
              : <ShieldCheck size={21} strokeWidth={1.9} aria-hidden="true" />}
            {Boolean(countryCode) && !isMutedGate && !isDangerGate && <i className="za5-gfl"><Flag code={countryCode} size={22} /></i>}
          </span>
          <span>{gateLabel}</span>
        </div>
        <svg className={cx("za5-l za5-f2", isWaiting && "is-no", (isDirectBypass || isDangerGate) && "is-bd", isWarnGate && !isPausedOrBlocked && "is-wrn")} aria-hidden="true">
          <path d="M0 23H900" />
        </svg>
        <div className={cx("za5-ais", isWaiting && "is-dm")}>
          {AI_NODES.map((node) => (
            <div key={node.id} className="za5-nd">
              <AiMark provider={node.id} size="lg" paused={isWaiting} mono={isWaiting} />
              <span>{node.label}</span>
            </div>
          ))}
        </div>
        <svg className="za5-l is-dr za5-f3" aria-hidden="true">
          <path d="M0 11C20 11 14 39 36 39H900" />
        </svg>
        <div className="za5-drt">
          <span className="za5-s">{directText}</span>
          <span className="za5-tg">{directBadge}</span>
        </div>
      </div>

      <div className="za5-ipr">
        <span className="za5-ipmeta">
          <span className="za5-x">{ipCaption}</span>
          <span className="za5-ipl">
            <Flag code={isDirectBypass ? null : countryCode} size="md" />
            <span className="za5-mono za5-ipval">{formatIp(currentIp, hideIpMode) || "—"}</span>
          </span>
        </span>
        <button className="za5-ib" type="button" aria-label={hideIpMode ? "Показать IP" : "Скрыть IP для скриншотов"} aria-pressed={hideIpMode} onClick={onToggleHideIp}>
          {hideIpMode ? <EyeOff size={16} strokeWidth={1.9} /> : <Eye size={16} strokeWidth={1.9} />}
        </button>
        <Menu items={menuItems} label="Действия с адресом" align="end" getExplainProps={getExplainProps} />
        <div className="za5-tags">
          {!pinned ? (
            <Tip title="IP не закреплён" text="Закрепите IP, если он постоянный — без этого Застава ставит ИИ на паузу при любой смене IP" toggleOnClick>
              <span className="za5-tg is-wrn" tabIndex={0}><KeyRound size={13} strokeWidth={2} aria-hidden="true" />{pinText}</span>
            </Tip>
          ) : (
            <span className="za5-tg"><Lock size={13} strokeWidth={2} aria-hidden="true" />{pinText}</span>
          )}
          {hasChecks && (
            <button type="button" className={cx("za5-tg", passed >= checksTotal ? "is-ok" : "is-wrn")} onClick={onOpenChecks}>
              <Check size={13} strokeWidth={2.2} aria-hidden="true" />{passed} из {checksTotal} проверок
            </button>
          )}
          <TunnelChannelPill status={tunnelStatus} testId="overview-tunnel-channel-pill" />
        </div>
      </div>

      {(selectiveRoute || dnsExemptNote) && heroState !== "stopped" && (
        <div className="za5-split-box" data-testid="hero-selective-split">
          {selectiveRoute && (
            <div className="za5-x">
              <span>{selectiveRoute.primaryTargetLabel || "ИИ-трафик"}</span><span aria-hidden="true"> → </span>
              {selectiveRoute.primaryExitLabel
                ? <strong style={{ color: "var(--ink)" }}>{selectiveRoute.primaryExitLabel}</strong>
                : <><strong style={{ color: "var(--ink)" }}>{selectiveRoute.countryLabel}{selectiveRoute.ip ? ` · ${selectiveRoute.ip}` : ""}</strong><span> ({cleanRouteLabel})</span></>}
              {selectiveRoute.secondaryTargetLabel && selectiveRoute.secondaryExitLabel && (
                <><span aria-hidden="true"> · </span><span>{selectiveRoute.secondaryTargetLabel}</span><span aria-hidden="true"> → </span><strong style={{ color: "var(--ink)" }}>{selectiveRoute.secondaryExitLabel}</strong></>
              )}
            </div>
          )}
          {selectiveRoute?.note && <div className="za5-x">{selectiveRoute.note}</div>}
          {dnsExemptNote && <div className="za5-x" data-testid="hero-dns-exempt-note">{dnsExemptNote}</div>}
        </div>
      )}

      <div className="za5-tags za5-run-row" data-testid="active-apps-strip">
        <span className="za5-x">Сейчас запущены</span>
        {appsModel.totalRunning === 0 ? (
          <>
            <span className="za5-x">Нет запущенных ИИ-программ</span>
            {onOpenApps && <button type="button" className="za5-tg" onClick={onOpenApps}>Программы</button>}
          </>
        ) : (
          <>
            {appsModel.visible.map((item) => {
              const t = isDirectBypass ? "" : item.tone === "ok" ? "is-ok" : item.tone === "danger" ? "is-bad" : item.tone === "warn" ? "is-wrn" : "";
              const d = isDirectBypass ? "is-nn" : item.tone === "ok" ? "" : item.tone === "danger" ? "is-bd" : item.tone === "warn" ? "is-w" : "is-nn";
              return (
                <button key={item.app.id} type="button" className={cx("za5-tg", t)} onClick={onOpenApps} title={item.title} aria-label={`${item.app.name} — ${item.statusLabel}`} {...getActiveAppExplainProps(item.pillStatus, getExplainProps)}>
                  <i className={cx("za5-dot", d)} aria-hidden="true" />{item.app.name}
                </button>
              );
            })}
            {appsModel.overflowCount > 0 && (
              <button type="button" className="za5-tg" onClick={onOpenApps} data-testid="active-apps-overflow">+{appsModel.overflowCount}</button>
            )}
          </>
        )}
      </div>
    </section>
  );
}
