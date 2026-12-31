import { useCallback, useEffect, useState } from "react";
import { Badge, Banner, Button, Card, Icon, Segmented, Spinner, cx } from "../../ui";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import { settings as settingsCopy } from "../../shared/copy/ru";
import { dismissClaudeAutostart, isClaudeAutostartDismissed } from "../../shared/lib/claudeAutostartDismiss";
import {
  disableClaudeAutostart,
  getClaudeAutostartStatus,
  openOsLoginItemsSettings,
  type ClaudeAutostartStatus,
} from "../../utils/api/autostart";
import {
  getPreflightRollbackAvailable,
  rollbackLastPreflight,
  runPreflightGuard,
  type PreflightReport,
  type PreflightStepResult,
  type PreflightStepStatus,
  type PreflightTargetAi,
} from "../../utils/api/preflight";
import type { RiskReport } from "../../types";
import { normalizeCountryCode } from "../../shared/lib/country";
import { isSanctionedOrBlockedCountry } from "../overview/overviewVerdictHelpers";
import { PreFlightClaudeAutostartBanner } from "./PreFlightClaudeAutostartBanner";

export interface PreFlightHeroCardProps {
  onToast?: ShowToast;
  onPreflightDone?: (report: PreflightReport) => void;
  onPreflightReport?: (report: PreflightReport) => void;
  initialReport?: PreflightReport | null;
  initialClaudeAutostart?: ClaudeAutostartStatus | null;
  liveAuditReport?: RiskReport | null;
  liveCountryCode?: string | null;
  liveOsTzSynced?: boolean;
  liveOsTzLabel?: string | null;
}

/**
 * Синхронизирует шаги Pre-Flight («Зелёный свет») с живым результатом текущего аудита,
 * чтобы кэшированный отчёт (напр. `BE` / `DNS защищён`) никогда не противоречил красным
 * провалам `IR` / утечке IPv6 прямо под ним.
 */
export function reconcilePreflightSteps(
  steps: ReadonlyArray<PreflightStepResult>,
  live: {
    auditReport?: RiskReport | null;
    countryCode?: string | null;
    osTzSynced?: boolean;
    osTzLabel?: string | null;
  },
): PreflightStepResult[] {
  const { auditReport, countryCode, osTzSynced, osTzLabel } = live;
  if (!auditReport && !countryCode && osTzSynced === undefined) {
    return [...steps];
  }
  const liveCc = normalizeCountryCode(countryCode ?? auditReport?.telemetry?.country_code) || null;
  const sanctioned = isSanctionedOrBlockedCountry(liveCc);
  const geoFailed = auditReport?.geo_result?.status === "critical" || auditReport?.geo_result?.status === "red";
  const checks = auditReport?.checks ?? [];
  const dnsFailed = checks.find(
    (c) =>
      (c.status === "critical" || c.status === "red" || c.status === "warning" || c.status === "yellow") &&
      /dns|ipv6|webrtc|stun/i.test(`${c.code ?? ""} ${c.message ?? ""}`),
  );
  const isDnsCrit = dnsFailed?.status === "critical" || dnsFailed?.status === "red";

  return steps.map((step) => {
    if (step.id === "connection_exit") {
      if (sanctioned || geoFailed) {
        return {
          ...step,
          status: "blocked" as const,
          summary: liveCc
            ? `Страна выхода ${liveCc} не поддерживается — смените сервер.`
            : "Текущая страна выхода не поддерживается — смените сервер.",
        };
      }
      if (auditReport?.overall_status === "red") {
        return {
          ...step,
          status: "blocked" as const,
          summary: liveCc
            ? `Опасный адрес выхода (${liveCc}) — проверьте детали ниже.`
            : "Обнаружен опасный адрес выхода — проверьте детали ниже.",
        };
      }
      if (liveCc && (step.status === "ok" || step.status === "fixed")) {
        const match = step.summary.match(/:\s*([A-Z]{2})\b/);
        if (match && match[1] !== liveCc) {
          return {
            ...step,
            summary: step.summary.replace(/:\s*[A-Z]{2}\b/, `: ${liveCc}`),
          };
        }
      }
    }
    if (step.id === "dns_webrtc" && dnsFailed) {
      return {
        ...step,
        status: isDnsCrit ? ("blocked" as const) : ("warning" as const),
        summary: dnsFailed.message?.trim() || "Обнаружена утечка DNS, IPv6 или WebRTC — проверьте детали ниже.",
      };
    }
    if (step.id === "os_tz_locale" && osTzSynced === false && (step.status === "ok" || step.status === "fixed")) {
      return {
        ...step,
        status: "warning" as const,
        summary: osTzLabel
          ? `Часовой пояс ОС (${osTzLabel}) не совпадает с регионом выхода.`
          : "Синхронизируйте часовой пояс с регионом выхода.",
      };
    }
    return step;
  });
}

const TARGET_OPTIONS: ReadonlyArray<{ id: PreflightTargetAi; label: string }> = [
  { id: "claude", label: "Claude" },
  { id: "antigravity", label: "Antigravity" },
  { id: "codex", label: "Codex" },
];

const DEFAULT_STEPS: ReadonlyArray<PreflightStepResult> = [
  {
    step: 1,
    id: "connection_exit",
    title: "Подключение и страна выхода",
    status: "ok",
    summary: "Синхронизация и выбор чистого маршрута выхода",
    action_hint: null,
    auto_fixed: false,
  },
  {
    step: 2,
    id: "dns_webrtc",
    title: "Скрытие DNS и звонков браузера",
    status: "ok",
    summary: "Защита DNS, IPv6 и WebRTC/STUN от утечек",
    action_hint: null,
    auto_fixed: false,
  },
  {
    step: 3,
    id: "os_tz_locale",
    title: "Время и язык системы",
    status: "ok",
    summary: "Согласование часового пояса и локали со страной выхода",
    action_hint: null,
    auto_fixed: false,
  },
  {
    step: 4,
    id: "vpn_conflict",
    title: "Конфликт других VPN / прокси",
    status: "ok",
    summary: "Проверка сторонних TUN-интерфейсов и прокси-хвостов",
    action_hint: null,
    auto_fixed: false,
  },
  {
    step: 5,
    id: "client_privacy",
    title: "Приватность клиента",
    status: "ok",
    summary: "Безопасная тишина в настройках без поломки Remote Control",
    action_hint: null,
    auto_fixed: false,
  },
];

function stepTone(
  status: PreflightStepStatus,
  running: boolean,
  hasReport: boolean,
): "neutral" | "ok" | "warn" | "danger" {
  if (running || !hasReport) return "neutral";
  if (status === "ok" || status === "fixed") return "ok";
  if (status === "blocked") return "danger";
  return "warn";
}

function stepBadge(status: PreflightStepStatus, hasReport: boolean): string | null {
  if (!hasReport) return null;
  if (status === "fixed") return "Исправлено";
  if (status === "needs_user_action") return "Нужно действие";
  if (status === "blocked") return "Заблокировано";
  if (status === "warning") return "Внимание";
  return null;
}

/** Киллер-фича #3 (§10.2): «Зелёный свет перед запуском AI» — 1-клик Pre-Flight Guard & Auto-Fix. */
export function PreFlightHeroCard({
  onToast,
  onPreflightDone,
  onPreflightReport,
  initialReport = null,
  initialClaudeAutostart,
  liveAuditReport = null,
  liveCountryCode = null,
  liveOsTzSynced,
  liveOsTzLabel = null,
}: PreFlightHeroCardProps) {
  const [target, setTarget] = useState<PreflightTargetAi>(initialReport?.target ?? "claude");
  const [checking, setChecking] = useState(!initialReport);
  const [fixing, setFixing] = useState(false);
  const [rollingBack, setRollingBack] = useState(false);
  const [report, setReport] = useState<PreflightReport | null>(initialReport);
  const [canRollback, setCanRollback] = useState(Boolean(initialReport?.can_rollback));
  const [claudeAutostart, setClaudeAutostart] = useState<ClaudeAutostartStatus | null>(
    initialClaudeAutostart ?? null,
  );
  const [claudeDismissed, setClaudeDismissed] = useState(() =>
    isClaudeAutostartDismissed(initialClaudeAutostart),
  );
  const [claudeBusy, setClaudeBusy] = useState(false);

  const busy = checking || fixing;

  useEffect(() => {
    let active = true;
    getPreflightRollbackAvailable()
      .then((available) => {
        if (active) setCanRollback(available);
      })
      .catch(() => {});
    if (initialClaudeAutostart === undefined) {
      getClaudeAutostartStatus()
        .then((next) => {
          if (!active) return;
          setClaudeAutostart(next);
          setClaudeDismissed(isClaudeAutostartDismissed(next));
        })
        .catch(() => {});
    }
    return () => {
      active = false;
    };
  }, [initialClaudeAutostart]);

  const runReadOnlyCheck = useCallback(
    async (nextTarget: PreflightTargetAi) => {
      setChecking(true);
      try {
        const next = await runPreflightGuard(nextTarget, false, false);
        setReport(next);
        setCanRollback(next.can_rollback);
        onPreflightReport?.(next);
      } catch {
        // Фоновая автопроверка не мешает экрану при старте.
      } finally {
        setChecking(false);
      }
    },
    [onPreflightReport],
  );

  useEffect(() => {
    if (initialReport && initialReport.target === target) {
      setReport((prev) => prev ?? initialReport);
      setCanRollback((prev) => prev || Boolean(initialReport.can_rollback));
      setChecking(false);
      return;
    }
    let active = true;
    setChecking(true);
    runPreflightGuard(target, false, false)
      .then((next) => {
        if (!active) return;
        setReport(next);
        setCanRollback(next.can_rollback);
        onPreflightReport?.(next);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setChecking(false);
      });
    return () => {
      active = false;
    };
  }, [initialReport, onPreflightReport, target]);

  const targetLabel = TARGET_OPTIONS.find((item) => item.id === target)?.label ?? "Claude";
  const rawSteps = report?.steps ?? DEFAULT_STEPS;
  const steps = reconcilePreflightSteps(rawSteps, {
    auditReport: liveAuditReport,
    countryCode: liveCountryCode,
    osTzSynced: liveOsTzSynced,
    osTzLabel: liveOsTzLabel,
  });
  const userActionSteps = steps.filter(
    (s) => s.status === "needs_user_action" || s.status === "blocked",
  );
  const hasIssues = Boolean(
    report && (!report.green_light || steps.some((s) => s.status !== "ok" && s.status !== "fixed")),
  );
  const allGreen = Boolean(report && report.green_light && !hasIssues);

  const handlePrepare = useCallback(async () => {
    if (busy) return;
    setFixing(true);
    try {
      const next = await runPreflightGuard(target, true, true);
      setReport(next);
      setCanRollback(next.can_rollback);
      onPreflightReport?.(next);
      onPreflightDone?.(next);
      if (next.green_light) {
        onToast?.(
          `Зелёный свет для ${targetLabel}`,
          next.auto_fix_applied ? "Проблемы исправлены, окружение проверено." : "Все 5 шагов пройдены.",
          "success",
        );
      } else {
        onToast?.(
          "Требуется действие пользователя",
          "Обнаружен конфликт стороннего VPN или прокси — посмотрите подсказку ниже.",
          "warning",
        );
      }
    } catch (err) {
      onToast?.("Не удалось выполнить подготовку", humanizeErrorText(err), "error");
    } finally {
      setFixing(false);
    }
  }, [busy, target, targetLabel, onPreflightDone, onPreflightReport, onToast]);

  const handleRollback = useCallback(async () => {
    if (rollingBack) return;
    setRollingBack(true);
    try {
      const res = await rollbackLastPreflight();
      setCanRollback(false);
      if (res.restored) {
        await runReadOnlyCheck(target);
        onToast?.("Изменения откачены", res.summary, "success");
      } else {
        onToast?.("Откат не потребовался", res.summary, "info");
      }
    } catch (err) {
      onToast?.("Ошибка отката", humanizeErrorText(err), "error");
    } finally {
      setRollingBack(false);
    }
  }, [rollingBack, runReadOnlyCheck, target, onToast]);

  const handleDisableClaudeAutostart = useCallback(async () => {
    if (claudeBusy) return;
    setClaudeBusy(true);
    try {
      const next = await disableClaudeAutostart();
      setClaudeAutostart(next);
      setClaudeDismissed(false);
      onToast?.(
        settingsCopy.claudeAutostart.toastDisabledTitle,
        settingsCopy.claudeAutostart.toastDisabledText,
        "success",
      );
    } catch (err) {
      onToast?.(settingsCopy.claudeAutostart.toastErrTitle, humanizeErrorText(err), "error");
    } finally {
      setClaudeBusy(false);
    }
  }, [claudeBusy, onToast]);

  const handleOpenOsLoginItems = useCallback(async () => {
    try {
      await openOsLoginItemsSettings();
    } catch (err) {
      onToast?.(settingsCopy.claudeAutostart.toastOpenOsErrTitle, humanizeErrorText(err), "error");
    }
  }, [onToast]);

  const handleDismissClaudeAutostart = useCallback(() => {
    if (!claudeAutostart) return;
    dismissClaudeAutostart(claudeAutostart);
    setClaudeDismissed(true);
  }, [claudeAutostart]);

  return (
    <Card className={cx(busy && "za-shimmer")} data-testid="preflight-hero-card" data-tour="checks-preflight">
      <div className="zs-card__head">
        <h2 className="za-hero__title zs-preflight__title">Зелёный свет перед запуском {targetLabel}</h2>
        {allGreen && !checking && (
          <Badge tone="ok" icon="check" data-testid="preflight-green-badge">
            Готово к работе
          </Badge>
        )}
      </div>

      <p className="zs-row__sub">
        Сеть проверяется автоматически в фоне. Здесь можно за 1 клик сразу исправить найденные проблемы перед важной сессией — и откатить обратно.
      </p>

      <div className="zs-preflight__controls">
        <Segmented
          aria-label="Целевой ИИ"
          className="zs-preflight__seg"
          value={target}
          onChange={setTarget}
          options={TARGET_OPTIONS.map((opt) => ({
            value: opt.id,
            label: opt.label,
            disabled: fixing,
          }))}
        />
        {((!allGreen && !checking) || canRollback) && (
          <div className="zs-preflight__cta">
            {!allGreen && !checking && (
              <Button variant="primary" icon="zap" onClick={handlePrepare} disabled={busy}>
                {fixing ? "Исправляем…" : "Исправить всё в 1 клик"}
              </Button>
            )}
            {canRollback && (
              <div className="zs-preflight__cta-secondary">
                <Button size="sm" variant="quiet" onClick={handleRollback} disabled={rollingBack}>
                  {rollingBack ? "Откатываем…" : "Откатить изменения"}
                </Button>
              </div>
            )}
          </div>
        )}
      </div>

      {userActionSteps.length > 0 && (
        <div className="zs-preflight__banner">
          <Banner tone="warn" title="Нужно ваше действие (сторонний VPN не останавливаем)">
            {userActionSteps.map((step) => (
              <p key={step.id} className="zs-preflight__hint">
                <strong>{step.title}:</strong> {step.action_hint || step.summary}
              </p>
            ))}
          </Banner>
        </div>
      )}

      {target === "claude" && (
        <PreFlightClaudeAutostartBanner
          status={claudeAutostart}
          dismissed={claudeDismissed}
          busy={claudeBusy}
          onDisable={() => void handleDisableClaudeAutostart()}
          onOpenOsSettings={() => void handleOpenOsLoginItems()}
          onDismiss={handleDismissClaudeAutostart}
        />
      )}

      <ul className="zs-rows zs-preflight__steps">
        {steps.map((step, idx) => {
          const badge = stepBadge(step.status, Boolean(report));
          const tone = stepTone(step.status, busy, Boolean(report));
          const isOk = Boolean(report) && (step.status === "ok" || step.status === "fixed");
          const isBlocked = Boolean(report) && step.status === "blocked";
          const isWarn = Boolean(report) && !isOk;
          return (
            <li
              key={step.id}
              className={cx("zs-row", "zs-preflight__step", busy && "zs-preflight__step--stagger")}
              style={busy ? { animationDelay: `${idx * 70}ms` } : undefined}
            >
              <span className={cx("zs-row__icon", tone !== "neutral" && `zs-row__icon--${tone}`)}>
                {busy ? (
                  <Spinner size={14} />
                ) : isOk ? (
                  <Icon name="check" />
                ) : isWarn ? (
                  <Icon name="alert" />
                ) : (
                  <span className="zs-mono">{step.step}</span>
                )}
              </span>
              <div className="zs-row__body">
                <p className="zs-row__title">{step.title}</p>
                <p className="zs-row__sub">
                  {busy ? "Проверяем…" : step.action_hint && isWarn ? step.action_hint : step.summary}
                </p>
              </div>
              {badge && !busy && (
                <div className="zs-row__trail">
                  <Badge tone={isOk ? "ok" : isBlocked ? "danger" : "warn"} icon={isOk ? "check" : "alert"}>
                    {badge}
                  </Badge>
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
