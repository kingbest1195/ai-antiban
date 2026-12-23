import { useCallback, useEffect, useState } from "react";
import { Badge, Banner, Button, Card, Icon, Link, Skeleton } from "../../ui";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import {
  applyAntigravityFullPreset,
  diagnoseAntigravity400,
  getAntigravityShieldStatus,
} from "../../utils/api/antigravityShield";
import type {
  AntigravityBillingDiagnosis,
  AntigravityReanimatorReport,
  AntigravityShieldReport,
  AntigravityVectorReport,
} from "../../utils/api/antigravityShield";
import { getCoverageSnapshot, restartAppWithGateway } from "../../utils/api/coverage";
import type { CoverageSnapshot } from "../../types";
import { cleanAntigravityAuthCache } from "../../utils/api/sos";
import { syncOsTimezone } from "../../utils/api/sysproxy";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Explain } from "../shell-v4";
import { AntigravityReanimatorCard } from "./AntigravityReanimatorCard";
import { TeleportProjectCard } from "./TeleportProjectCard";

export interface AntigravityV4ScreenProps {
  onToast?: ShowToast;
  initialReport?: AntigravityShieldReport | null;
  initialReanimatorReport?: AntigravityReanimatorReport | null;
  coverageSnapshot?: CoverageSnapshot | null;
  onNavigateToPrograms?: () => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

function stepClass(status: AntigravityVectorReport["status"]): string {
  if (status === "ok") return "za-step za-step--ok";
  if (status === "warning") return "za-step za-step--warn";
  return "za-step za-step--todo";
}

/**
 * Экран «Antigravity» DS v4 (§10.1 Киллер-фича #2):
 * 5-векторный Антигравити-щит (`antigravity_full`, DNS/DoH, WebRTC/STUN, часовой пояс ОС,
 * честная диагностика ошибки 400 региона платёжного профиля Google), очистка кэша, перезапуск
 * и двусторонний переезд контекста `CLAUDE.md ↔ AGENTS.md / .gemini/GEMINI.md`.
 */
export function AntigravityV4Screen({
  onToast,
  initialReport = null,
  initialReanimatorReport = null,
  coverageSnapshot,
  onNavigateToPrograms,
  getExplainProps,
}: AntigravityV4ScreenProps) {
  const [report, setReport] = useState<AntigravityShieldReport | null>(initialReport);
  const [fetchedCoverage, setFetchedCoverage] = useState<CoverageSnapshot | null>(null);
  const [diagnosis, setDiagnosis] = useState<AntigravityBillingDiagnosis | null>(null);
  const [loading, setLoading] = useState(!initialReport);
  const [busy, setBusy] = useState<"preset" | "tz" | "cache" | "restart" | "diag" | null>(null);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    try {
      const next = await getAntigravityShieldStatus();
      setReport(next);
    } catch (err) {
      onToast?.(
        "Не удалось проверить Антигравити-щит",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    if (!initialReport) {
      void loadStatus();
    }
  }, [initialReport, loadStatus]);

  useEffect(() => {
    if (coverageSnapshot !== undefined) return;
    let active = true;
    getCoverageSnapshot()
      .then((snap) => {
        if (active) setFetchedCoverage(snap);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [coverageSnapshot]);

  const handleApplyPreset = async () => {
    if (busy) return;
    setBusy("preset");
    try {
      const next = await applyAntigravityFullPreset();
      setReport(next);
      onToast?.(
        "Защита Antigravity включена",
        "Antigravity, Gemini и Google OAuth идут по одному маршруту.",
        "success",
      );
    } catch (err) {
      onToast?.(
        "Не удалось настроить защиту Antigravity",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setBusy(null);
    }
  };

  const handleSyncTz = async () => {
    if (busy) return;
    setBusy("tz");
    try {
      await syncOsTimezone(report?.exitTimezone ?? undefined);
      await loadStatus();
      onToast?.("Часовой пояс ОС синхронизирован", "Совпадает со страной выхода.", "success");
    } catch (err) {
      onToast?.(
        "Не удалось синхронизировать часовой пояс",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setBusy(null);
    }
  };

  const handleCleanCache = async () => {
    if (busy) return;
    setBusy("cache");
    try {
      const res = await cleanAntigravityAuthCache();
      if (res.files_removed === 0) {
        onToast?.(
          "Файлы сессии уже очищены",
          "Старые файлы входа не найдены (удалено: 0). Настройки, расширения, проекты и GEMINI.md сохранены.",
          "info",
        );
      } else {
        const backupNote = res.backup_path ? ` Бэкап: ${res.backup_path}.` : "";
        onToast?.(
          "Сессия входа очищена",
          `Удалено файлов: ${res.files_removed}.${backupNote} Настройки, расширения, проекты и GEMINI.md сохранены.`,
          "success",
        );
      }
    } catch (err) {
      onToast?.(
        "Не удалось очистить сессию входа",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setBusy(null);
    }
  };

  const handleRestartAntigravity = async () => {
    if (busy) return;
    setBusy("restart");
    try {
      const outcome = await restartAppWithGateway("antigravity");
      if (outcome === "restarted") {
        onToast?.("Antigravity перезапущен", "Трафик идёт через шлюз Заставы.", "success");
      } else {
        onToast?.("Перезапуск не завершён", `Статус: ${outcome}. Откройте Antigravity вручную.`, "warning");
      }
    } finally {
      setBusy(null);
    }
  };

  const handleDiagnose400 = async () => {
    if (busy) return;
    setBusy("diag");
    try {
      const diag = await diagnoseAntigravity400(400);
      setDiagnosis(diag);
    } catch (err) {
      onToast?.(
        "Не удалось выполнить диагностику 400",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setBusy(null);
    }
  };

  const shellExplain = useShellV4Explain();
  const resolvedExplainProps = getExplainProps ?? shellExplain?.getExplainProps;
  const cleanExplain = resolvedExplainProps ? resolvedExplainProps("clean") : { "data-explain": "clean" as const };
  const restartExplain = resolvedExplainProps ? resolvedExplainProps("restart") : { "data-explain": "restart" as const };
  const isDirectVpnReady = Boolean(
    report?.antigravityFullActive && report.overallOk && !report.routeId,
  );
  const netClean =
    (report?.vectors ?? []).find((v) => v.id === "google_billing_400")?.status === "ok";
  const effectiveCoverage = coverageSnapshot !== undefined ? coverageSnapshot : fetchedCoverage;
  const antigravityApp = (effectiveCoverage?.apps ?? []).find((a) => a.id === "antigravity");
  const showAgentCoverageWarn = Boolean(
    antigravityApp &&
      antigravityApp.status !== "not_installed" &&
      (antigravityApp.status === "off" || antigravityApp.bypass_suspected),
  );

  return (
    <div className="za-page" data-testid="antigravity-v4-screen">
      <Card
        data-tour="antigravity-shield"
        title="Войти в Antigravity из России и Беларуси"
        aside={
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Badge tone={report?.overallOk ? "ok" : "warn"}>
              {report?.overallOk ? "Щит активен" : "Нужна настройка"}
            </Badge>
            <Button
              variant="quiet"
              size="sm"
              iconOnly
              icon="refresh"
              aria-label="Обновить статус Антигравити-щита"
              disabled={loading}
              onClick={() => void loadStatus()}
            />
          </div>
        }
      >
        <p className="za-lead">
          VPN и смены часового пояса недостаточно: Google смотрит ещё на регион платёжного профиля и
          старый кэш входа. Пройдём по 5 векторам — бесплатно и без сторонних патчеров.
        </p>

        {loading && !report ? (
          <div style={{ marginTop: 12 }}>
            <Skeleton variant="text" lines={3} />
          </div>
        ) : report ? (
          <>
            <ul className="za-steps" style={{ marginTop: 10 }}>
              {(report.vectors ?? []).map((v, idx) => (
                <li key={v.id} className={stepClass(v.status)}>
                  <span className="za-step__mark">
                    {v.status === "ok" ? (
                      <Icon name="check" />
                    ) : v.status === "warning" ? (
                      <Icon name="alert" />
                    ) : (
                      idx + 1
                    )}
                  </span>
                  <div className="za-step__body">
                    <p className="za-step__title">{v.title}</p>
                    <p className="za-step__sub">
                      {v.summary}
                      {v.actionHint ? ` ${v.actionHint}` : ""}
                    </p>
                  </div>
                  {v.id === "route_google_oauth" && !report.antigravityFullActive && (
                    <Button
                      size="sm"
                      disabled={busy !== null}
                      onClick={() => void handleApplyPreset()}
                    >
                      {busy === "preset" ? "Настраиваем…" : "Настроить защиту"}
                    </Button>
                  )}
                  {v.id === "os_tz_locale" && v.status !== "ok" && (
                    <Button
                      size="sm"
                      disabled={busy !== null}
                      onClick={() => void handleSyncTz()}
                    >
                      {busy === "tz" ? "Синхронизация…" : "Исправить пояс"}
                    </Button>
                  )}
                  {v.id === "google_billing_400" && (
                    <Button
                      size="sm"
                      disabled={busy !== null}
                      onClick={() => void handleDiagnose400()}
                    >
                      {busy === "diag" ? "Проверяем…" : "Почему ошибка 400?"}
                    </Button>
                  )}
                </li>
              ))}
            </ul>

            {showAgentCoverageWarn && (
              <Banner
                tone="warn"
                icon="alert"
                title={
                  antigravityApp?.bypass_suspected
                    ? "Фоновый агент Antigravity идёт мимо Заставы"
                    : "Агент Antigravity ещё не подключён к Заставе"
                }
                className="zs-bunker__block"
                action={
                  onNavigateToPrograms ? (
                    <Button size="sm" variant="secondary" onClick={onNavigateToPrograms}>
                      Открыть «Программы»
                    </Button>
                  ) : undefined
                }
              >
                «Щит активен» защищает вход в аккаунт, но фоновый агент Antigravity обходит системную маршрутизацию.
                Перезапустите Antigravity через Заставу (для запуска из Dock/GUI) или включите «Весь терминал»
                внизу раздела «Программы» (для запуска из терминала).
              </Banner>
            )}

            <div style={{ display: "flex", gap: 8, marginTop: 12, flexWrap: "wrap" }}>
              {isDirectVpnReady ? (
                <Button
                  disabled={loading || busy !== null}
                  onClick={() => void loadStatus()}
                >
                  {loading ? "Проверяем…" : "Проверить ещё раз"}
                </Button>
              ) : (
                <Button
                  variant="primary"
                  disabled={busy !== null}
                  onClick={() => void handleApplyPreset()}
                >
                  {busy === "preset"
                    ? "Настраиваем…"
                    : report.antigravityFullActive
                      ? "Обновить защиту Antigravity"
                      : "Настроить защиту Antigravity"}
                </Button>
              )}
              <Button
                disabled={busy !== null}
                onClick={() => void handleCleanCache()}
                {...cleanExplain}
              >
                {busy === "cache" ? "Очищаем…" : "Очистить сессию входа"}
              </Button>
              <Button
                disabled={busy !== null}
                onClick={() => void handleRestartAntigravity()}
                {...restartExplain}
              >
                {busy === "restart" ? "Перезапуск…" : "Перезапустить Antigravity"}
              </Button>
            </div>

            {diagnosis ? (
              <Banner
                tone={diagnosis.likelyBillingRegionMismatch ? "warn" : "ok"}
                icon="alert"
                title={diagnosis.title}
                className="zs-bunker__block"
              >
                <p>{diagnosis.explanation}</p>
                {(diagnosis.recommendedSteps ?? []).length > 0 && (
                  <p style={{ marginTop: 6 }}>
                    {(diagnosis.recommendedSteps ?? []).join(" ")}{" "}
                    <Link href="https://payments.google.com">payments.google.com</Link>
                  </p>
                )}
              </Banner>
            ) : !netClean ? (
              <Banner tone="info" icon="shield" title="Если появляется ошибка 400" className="zs-bunker__block">
                <span>
                  {report.billing400Hint}{" "}
                  <Link href="https://payments.google.com">Проверить платёжный профиль</Link>
                </span>
              </Banner>
            ) : null}
          </>
        ) : null}
      </Card>

      <AntigravityReanimatorCard
        initialReanimatorReport={initialReanimatorReport ?? report?.reanimator ?? null}
        onToast={onToast}
      />

      <TeleportProjectCard onToast={onToast} getExplainProps={resolvedExplainProps} />
    </div>
  );
}
