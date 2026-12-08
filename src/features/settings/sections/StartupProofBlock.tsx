import { useCallback, useEffect, useRef, useState } from "react";
import { Badge, Banner, Button, Row, Rows, Spinner } from "../../../ui";
import { settings as copy } from "../../../shared/copy/ru";
import type { ShowToast } from "../../../shared/hooks";
import { getStartupProof, isRestartableAiApp, openStartupLog, restartAiApp } from "../../../utils/api/startupProof";
import type { StartupProof } from "../../../utils/api/startupProof";
import {
  describeStartupProof,
  loadStartupProof,
  restartAndRefreshStartupProof,
  startupAppDisplayName,
} from "./startupProofView";

const t = copy.startupProof;

export interface StartupProofBlockViewProps {
  proof: StartupProof | null;
  loading: boolean;
  error: boolean;
  logError: boolean;
  restartingApp?: string | null;
  recheckBusy?: boolean;
  onOpenLog: () => void;
  onRecheck: () => void;
  onRestartApp?: (appName: string) => void;
}

/** Блок «Порядок запуска»: понятное доказательство, что защита включилась раньше фоновых ИИ-приложений. */
export function StartupProofBlockView({
  proof,
  loading,
  error,
  logError,
  restartingApp = null,
  recheckBusy = false,
  onOpenLog,
  onRecheck,
  onRestartApp,
}: StartupProofBlockViewProps) {
  const view = proof ? describeStartupProof(proof) : null;
  const busy = loading || restartingApp !== null || recheckBusy;
  return (
    <div className="zs-settings__startup" data-testid="startup-proof">
      <p className="zs-settings__sub">{t.title}</p>
      {loading && !view && <p className="zs-settings__hint">{t.loading}</p>}
      {error && !view && (
        <Banner tone="info" title={t.summaryInfo} role="status">
          {t.error}
        </Banner>
      )}
      {view && (
        <>
          <Banner tone={view.tone} title={view.title} role="status">
            {view.lead}
          </Banner>
          {view.apps.length > 0 ? (
            <Rows>
              {view.apps.map((app) => {
                const isRestarting = restartingApp === app.name;
                const trail =
                  app.verdict === "before_protection" && isRestartableAiApp(app.name) ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={busy}
                      onClick={() => onRestartApp?.(app.name)}
                      aria-busy={isRestarting || undefined}
                    >
                      {isRestarting ? (
                        <>
                          <Spinner size={12} />
                          {t.restarting}
                        </>
                      ) : (
                        t.restartAction
                      )}
                    </Button>
                  ) : (
                    <Badge tone={app.tone === "neutral" ? "info" : app.tone}>{app.badge}</Badge>
                  );
                return (
                  <Row
                    key={app.key}
                    icon="shield"
                    tone={app.tone}
                    title={app.label}
                    sub={app.text}
                    trail={trail}
                  />
                );
              })}
            </Rows>
          ) : (
            <p className="zs-settings__hint">{t.noApps}</p>
          )}
        </>
      )}
      <div className="zs-settings__form">
        <Button variant="secondary" size="sm" disabled={busy || !view?.canOpenLog} onClick={onOpenLog}>
          {t.openLog}
        </Button>
        <Button variant="secondary" size="sm" disabled={busy} onClick={onRecheck}>
          {t.recheck}
        </Button>
      </div>
      {logError && (
        <p className="zs-settings__hint" role="status">
          {t.openLogFailed}
        </p>
      )}
    </div>
  );
}

export interface StartupProofBlockProps {
  onToast?: ShowToast;
  onRecheckExtra?: () => void;
  recheckBusy?: boolean;
}

/** Контейнер: читает `get_startup_proof`, открывает журнал и перезапускает ИИ-приложения в 1 клик. */
export function StartupProofBlock({ onToast, onRecheckExtra, recheckBusy = false }: StartupProofBlockProps) {
  const [proof, setProof] = useState<StartupProof | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [logError, setLogError] = useState(false);
  const [restartingApp, setRestartingApp] = useState<string | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    const result = await loadStartupProof(getStartupProof);
    if (!mountedRef.current) return;
    if (result.ok) {
      setProof(result.proof);
      setError(false);
    } else {
      setError(true);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleOpenLog = useCallback(async () => {
    setLogError(false);
    try {
      await openStartupLog();
    } catch {
      if (mountedRef.current) setLogError(true);
    }
  }, []);

  const handleRestartApp = useCallback(
    async (appName: string) => {
      if (restartingApp !== null) return;
      setRestartingApp(appName);
      const outcome = await restartAndRefreshStartupProof({
        appName,
        restart: restartAiApp,
        refresh: getStartupProof,
      });
      if (!mountedRef.current) return;
      setRestartingApp(null);
      const label = startupAppDisplayName(appName);
      if (!outcome.ok) {
        onToast?.(t.restartErrTitle(label), outcome.error, "error");
        return;
      }
      if (outcome.refreshed.ok) {
        setProof(outcome.refreshed.proof);
        setError(false);
      } else {
        setError(true);
      }
      onToast?.(t.restartOkTitle(label), t.restartOkText, "success");
    },
    [onToast, restartingApp],
  );

  return (
    <StartupProofBlockView
      proof={proof}
      loading={loading}
      error={error}
      logError={logError}
      restartingApp={restartingApp}
      recheckBusy={recheckBusy}
      onOpenLog={() => void handleOpenLog()}
      onRecheck={() => {
        void load();
        onRecheckExtra?.();
      }}
      onRestartApp={(name) => void handleRestartApp(name)}
    />
  );
}
