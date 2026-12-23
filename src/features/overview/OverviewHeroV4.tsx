import { Badge, Button, Icon, Menu, Switch, Tip, cx } from "../../ui";
import type { ExplainTargetProps } from "../mascot";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { TunnelStatusDto } from "../../types/tunnel";
import { TunnelChannelPill } from "../tunnel";
import { formatCountryWithCode } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import { buildOverviewIpMenuItems, formatHeroPinBadge } from "./overviewIpMenu";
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
}

function explainAttrs(
  key: ExplainKey,
  getExplainProps?: (k: ExplainKey) => ExplainTargetProps,
): Partial<ExplainTargetProps> {
  return getExplainProps ? getExplainProps(key) : { "data-explain": key };
}

/**
 * Герой «Обзора» DS v4 (`.za-hero`):
 * - 2-клик fool-proofing выключения (1-й клик: янтарный `.za-hero--confirm`, отсчёт 4 → 1 с; 2-й клик: выкл)
 * - Включение в 1 клик
 * - Меню адреса `⋯` (строгий режим строго при `pinned`) + глаз (`hideIpMode`) + бейдж статуса пина
 * - Кнопка «Остановить ИИ» (`StopNetwork`) / «Возобновить трафик к ИИ»
 */
export function OverviewHeroV4(props: OverviewHeroV4Props) {
  const {
    protectionOn,
    startupPending = false,
    toggling = false,
    stopped,
    alert,
    vpnConnected = false,
    currentIp,
    countryCode,
    countryName,
    trustScore,
    riskLabel = "Риск блокировки: низкий",
    riskTone = "ok",
    dnsExemptNote = null,
    selectiveRoute = null,
    tunnelStatus = null,
    pinned,
    strictPin,
    hideIpMode,
    onToggleHideIp,
    onCopyIp,
    onTogglePin,
    onToggleStrictPin,
    onEnableProtection,
    onDisableProtection,
    onFirstOffClick,
    onStopTraffic,
    onResumeTraffic,
    getExplainProps,
  } = props;

  const locked = Boolean(startupPending || toggling);
  const { offConfirm, offLeft, handleToggle } = useOffConfirm({
    on: protectionOn,
    locked,
    onEnable: onEnableProtection,
    onDisable: onDisableProtection,
    onFirstClick: onFirstOffClick,
  });

  const pinBadge = formatHeroPinBadge(pinned, strictPin);
  const canStop = protectionOn && !stopped && !alert;
  const heroFacts = protectionOn && !stopped;
  const showStoppedAction = stopped;

  const countryLabel =
    countryName?.trim() ||
    (countryCode ? formatCountryWithCode(countryCode) : "") ||
    "Адрес выхода";

  const heroCls = cx(
    "za-hero",
    offConfirm && protectionOn && !stopped && "za-hero--confirm za-hero--warn",
    (!protectionOn || alert || stopped) && (!offConfirm || stopped) && "za-hero--danger",
  );

  const heroTitle = stopped
    ? "Трафик к ИИ остановлен вручную"
    : startupPending
      ? "Запуск защиты…"
      : !protectionOn
        ? "Защита выключена"
        : alert
          ? "Запросы к ИИ остановлены"
          : "Вы защищены";

  const heroMetaCountry = stopped
    ? "Запросы ждут"
    : !protectionOn
      ? vpnConnected
        ? "Защита выключена · трафик идёт через ваш VPN"
        : "Запросы к ИИ идут напрямую"
      : countryLabel;

  const displayIp = formatIp(currentIp, hideIpMode);
  const menuItems = buildOverviewIpMenuItems({
    pinned,
    strictPin,
    canPin: Boolean(currentIp && currentIp !== "--" && currentIp !== "—"),
    onCopyIp,
    onTogglePin,
    onToggleStrictPin,
  });

  const switchLabel = offConfirm && protectionOn ? "Точно выключить?" : "Защита";

  return (
    <section className={heroCls} aria-label="Состояние защиты" data-tour="overview-hero">
      <div className="za-hero__body">
        <h2 className="za-hero__title">{heroTitle}</h2>
        <div className="za-hero__meta">
          <span className="za-hero__ip">
            <span>{heroMetaCountry}</span>
            {currentIp && (
              <>
                <span aria-hidden="true"> · </span>
                <span className="zs-mono">{displayIp}</span>
              </>
            )}
            <button
              className="za-iconbtn"
              type="button"
              aria-label={hideIpMode ? "Показать адрес" : "Скрыть адрес для скриншотов"}
              aria-pressed={hideIpMode}
              onClick={onToggleHideIp}
            >
              <Icon name={hideIpMode ? "eyeOff" : "eye"} size={14} />
            </button>
            <Menu items={menuItems} label="Действия с адресом" align="end" getExplainProps={getExplainProps} />
          </span>
        </div>

        {heroFacts && (
          <div className="za-hero__facts">
            <Badge tone={trustScore >= 70 ? "ok" : trustScore >= 40 ? "warn" : "danger"} icon="shield">
              Доверие к адресу {trustScore} из 100
            </Badge>
            {pinBadge.tooltip ? (
              <Tip title="Адрес не закреплён" text={pinBadge.tooltip} toggleOnClick>
                <Badge tone={pinBadge.tone} icon={pinBadge.icon} tabIndex={0}>
                  {pinBadge.label}
                </Badge>
              </Tip>
            ) : (
              <Badge tone={pinBadge.tone} icon={pinBadge.icon}>
                {pinBadge.label}
              </Badge>
            )}
            <Badge
              tone={riskTone}
              icon={riskTone === "ok" ? undefined : riskTone === "neutral" || riskTone === "info" ? "shield" : "alert"}
            >
              {riskLabel}
            </Badge>
            <TunnelChannelPill status={tunnelStatus} testId="overview-tunnel-channel-pill" />
            {dnsExemptNote && (
              <span className="za-hero__note" data-testid="hero-dns-exempt-note">
                {dnsExemptNote}
              </span>
            )}
            {selectiveRoute && (
              <div className="za-hero__split" data-testid="hero-selective-split">
                <div className="za-hero__split-row">
                  <span className="za-hero__split-k">
                    {selectiveRoute.primaryTargetLabel || "ИИ-трафик"}
                  </span>
                  <span aria-hidden="true"> → </span>
                  {selectiveRoute.primaryExitLabel ? (
                    <strong className="za-hero__split-direct">{selectiveRoute.primaryExitLabel}</strong>
                  ) : (
                    <>
                      <strong className="za-hero__split-v">
                        {selectiveRoute.countryLabel}
                        {selectiveRoute.ip ? ` · ${selectiveRoute.ip}` : ""}
                      </strong>
                      <span className="za-hero__split-meta">
                        {" "}({selectiveRoute.routeLabel || "ключ Заставы"})
                      </span>
                    </>
                  )}
                </div>
                {selectiveRoute.note && (
                  <div className="za-hero__split-row">
                    <span className="za-hero__split-meta">{selectiveRoute.note}</span>
                  </div>
                )}
                {selectiveRoute.secondaryTargetLabel && selectiveRoute.secondaryExitLabel && (
                  <div className="za-hero__split-row">
                    <span className="za-hero__split-k">{selectiveRoute.secondaryTargetLabel}</span>
                    <span aria-hidden="true"> → </span>
                    <strong className="za-hero__split-direct">{selectiveRoute.secondaryExitLabel}</strong>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {!protectionOn && !startupPending && !stopped && (
          <div className="za-hero__facts">
            <Button
              variant="primary"
              icon="shield"
              disabled={locked}
              onClick={onEnableProtection}
              {...explainAttrs("protection", getExplainProps)}
            >
              Включить защиту
            </Button>
            <span className="zs-row__sub" style={{ alignSelf: "center" }}>
              {vpnConnected
                ? "Включите Заставу, чтобы страховать ИИ-приложения поверх вашего VPN"
                : "Обычные сайты работают как прежде"}
            </span>
          </div>
        )}

        {showStoppedAction && (
          <div className="za-hero__facts">
            <Button
              variant="primary"
              icon="power"
              onClick={onResumeTraffic}
              {...explainAttrs("resume", getExplainProps)}
            >
              Возобновить трафик к ИИ
            </Button>
            <span className="zs-row__sub" style={{ alignSelf: "center" }}>
              Обычные сайты работают
            </span>
          </div>
        )}
      </div>

      <div className="za-hero__side">
        <label
          className={cx("za-hero__switch", offConfirm && protectionOn && "za-hero__switch--confirm")}
          {...explainAttrs("protection", getExplainProps)}
        >
          <span>{switchLabel}</span>
          <Switch
            checked={protectionOn}
            disabled={locked}
            aria-label="Защита"
            onChange={handleToggle}
          />
        </label>

        {offConfirm && protectionOn && (
          <p className="za-hero__confirm" role="status" aria-live="polite">
            Нажмите ещё раз · отмена через {offLeft} с
          </p>
        )}

        {canStop && (
          <Button
            variant="danger"
            size="sm"
            icon="power"
            onClick={onStopTraffic}
            {...explainAttrs("stop", getExplainProps)}
          >
            <span>Остановить ИИ</span>
          </Button>
        )}
      </div>
    </section>
  );
}
