import { useCallback, useEffect, useState } from "react";
import { Badge, Banner, Button, Card, Icon, cx } from "../../ui";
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
import { PreFlightClaudeAutostartBanner } from "./PreFlightClaudeAutostartBanner";

export interface PreFlightHeroCardProps {
  onToast?: ShowToast;
  onPreflightDone?: (report: PreflightReport) => void;
  initialReport?: PreflightReport | null;
  initialClaudeAutostart?: ClaudeAutostartStatus | null;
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

function stepClass(status: PreflightStepStatus, running: boolean, hasReport: boolean): string {
  if (running) return "za-step--run";
  if (!hasReport) return "za-step--todo";
  if (status === "ok" || status === "fixed") return "za-step--ok";
  return "za-step--warn";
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
  initialReport = null,
  initialClaudeAutostart,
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
      } catch {
        // Фоновая автопроверка не мешает экрану при старте.
      } finally {
        setChecking(false);
      }
    },
    [],
  );

  useEffect(() => {
    if (initialReport && target === initialReport.target) return;
    let active = true;
    setChecking(true);
    runPreflightGuard(target, false, false)
      .then((next) => {
        if (!active) return;
        setReport(next);
        setCanRollback(next.can_rollback);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setChecking(false);
      });
    return () => {
      active = false;
    };
  }, [initialReport, target]);

  const targetLabel = TARGET_OPTIONS.find((item) => item.id === target)?.label ?? "Claude";
  const steps = report?.steps ?? DEFAULT_STEPS;
  const userActionSteps = report?.steps.filter(
    (s) => s.status === "needs_user_action" || s.status === "blocked",
  ) ?? [];
  const hasIssues = Boolean(
    report && (!report.green_light || report.steps.some((s) => s.status !== "ok" && s.status !== "fixed")),
  );
  const allGreen = Boolean(report && report.green_light && !hasIssues);

  const handlePrepare = useCallback(async () => {
    if (busy) return;
    setFixing(true);
    try {
      const next = await runPreflightGuard(target, true, true);
      setReport(next);
      setCanRollback(next.can_rollback);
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
  }, [busy, target, targetLabel, onPreflightDone, onToast]);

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
        <div className="za-svc" role="group" aria-label="Целевой ИИ">
          {TARGET_OPTIONS.map((opt) => (
            <button
              key={opt.id}
              type="button"
              className="za-tag"
              aria-pressed={target === opt.id}
              onClick={() => setTarget(opt.id)}
              disabled={fixing}
            >
              {opt.label}
            </button>
          ))}
        </div>
        {report && !checking && (
          <Badge
            tone={allGreen ? "ok" : report.green_light ? "warn" : "danger"}
            icon={allGreen ? "check" : "alert"}
          >
            {allGreen
              ? "Зелёный свет"
              : report.green_light
                ? "Можно запускать · есть замечания"
                : "Нужна настройка"}
          </Badge>
        )}
      </div>

      <div className="zs-preflight__head">
        <div className="zs-preflight__title-wrap">
          <h2 className="za-hero__title">Зелёный свет перед запуском {targetLabel}</h2>
          <p className="zs-row__sub">
            Сеть проверяется автоматически в фоне. Здесь можно за 1 клик сразу исправить найденные проблемы перед важной сессией — и откатить обратно.
          </p>
        </div>
        <div className="zs-preflight__cta">
          {allGreen ? (
            <Button
              variant="secondary"
              icon="refresh"
              onClick={() => void runReadOnlyCheck(target)}
              disabled={busy}
            >
              {checking ? "Проверяем…" : "Проверить снова"}
            </Button>
          ) : (
            <Button variant="primary" icon="zap" onClick={handlePrepare} disabled={busy}>
              {fixing ? "Исправляем…" : checking ? "Проверяем…" : "Исправить всё в 1 клик"}
            </Button>
          )}
          {canRollback && (
            <Button size="sm" variant="quiet" onClick={handleRollback} disabled={rollingBack}>
              {rollingBack ? "Откатываем…" : "Откатить изменения"}
            </Button>
          )}
        </div>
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

      <ul className="za-steps zs-preflight__steps">
        {steps.map((step, idx) => {
          const badge = stepBadge(step.status, Boolean(report));
          const cls = stepClass(step.status, busy, Boolean(report));
          const isOk = Boolean(report) && (step.status === "ok" || step.status === "fixed");
          const isWarn = Boolean(report) && !isOk;
          return (
            <li
              key={step.id}
              className={cx("za-step", cls, busy && "zs-preflight__step--stagger")}
              style={busy ? { animationDelay: `${idx * 70}ms` } : undefined}
            >
              <span className="za-step__mark">
                {busy ? null : isOk ? (
                  <Icon name="check" size={13} />
                ) : isWarn ? (
                  <Icon name="alert" size={13} />
                ) : (
                  step.step
                )}
              </span>
              <div className="za-step__body">
                <p className="za-step__title">{step.title}</p>
                <p className="za-step__sub">
                  {busy ? "Проверяем…" : step.action_hint && isWarn ? step.action_hint : step.summary}
                </p>
              </div>
              {badge && !busy && <Badge tone={isOk ? "ok" : "warn"}>{badge}</Badge>}
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
