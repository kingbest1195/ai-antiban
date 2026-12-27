import { useState } from "react";
import type {
  RollbackReleaseInfo,
  UpdateCheckResult,
  UpdateProgressPayload,
  UpdateStatusPayload,
} from "../../../types";
import { openExternal } from "../../../utils/opener";
import { Banner, Button, Collapse, Mono, Progress, Row, Rows, Spinner, Switch } from "../../../ui";
import { settings as copy } from "../../../shared/copy/ru";

export interface UpdatesSectionProps {
  appVersion: string;
  autoUpdateEnabled: boolean;
  updatingToggle: boolean;
  onToggleAutoUpdate: () => void;
  rollbackReleases: RollbackReleaseInfo[];
  rollbackLoading: boolean;
  rollbackLoaded: boolean;
  rollbackError: string | null;
  rollingBackVersion: string | null;
  installingUpdate: boolean;
  updateProgress: UpdateProgressPayload | null;
  updaterStatus: UpdateStatusPayload | null;
  confirmRollbackVersion: string | null;
  setConfirmRollbackVersion: (version: string | null) => void;
  onLoadRollbackVersions?: () => Promise<void>;
  onInstallRollback?: (version: string) => Promise<void>;
  checkingUpdate?: boolean;
  updateInfo?: UpdateCheckResult | null;
  lastCheckError?: string | null;
  onCheckUpdates?: () => Promise<void> | void;
  onOpenUpdateModal?: () => void;
}

const formatReleaseDate = (iso: string | null) => {
  if (!iso) return "";
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleDateString("ru-RU", { day: "numeric", month: "short", year: "numeric" });
};

/** Секция «Обновления»: автообновление, текущая версия и сворачиваемый откат на прошлую версию. */
export function UpdatesSection({
  appVersion,
  autoUpdateEnabled,
  updatingToggle,
  onToggleAutoUpdate,
  rollbackReleases,
  rollbackLoading,
  rollbackLoaded,
  rollbackError,
  rollingBackVersion,
  installingUpdate,
  updateProgress,
  updaterStatus,
  confirmRollbackVersion,
  setConfirmRollbackVersion,
  onLoadRollbackVersions,
  onInstallRollback,
  checkingUpdate = false,
  updateInfo = null,
  lastCheckError = null,
  onCheckUpdates,
  onOpenUpdateModal,
}: UpdatesSectionProps) {
  const [rollbackOpen, setRollbackOpen] = useState(false);

  const versionSub = checkingUpdate
    ? copy.updates.checkingSub
    : lastCheckError
      ? copy.updates.checkErrorTitle
      : updateInfo
        ? updateInfo.update_available
          ? copy.updates.availableSub(updateInfo.latest_version)
          : copy.updates.upToDate(updateInfo.current_version)
        : copy.rollback.currentSub;

  const handleToggleRollback = () => {
    const next = !rollbackOpen;
    setRollbackOpen(next);
    if (next) {
      setConfirmRollbackVersion(null);
      if (onLoadRollbackVersions && !rollbackLoaded && !rollbackLoading) {
        void onLoadRollbackVersions();
      }
    }
  };

  return (
    <>
      <Rows>
        <Row
          icon="refresh"
          title={copy.updates.title}
          sub={autoUpdateEnabled ? copy.updates.on : copy.updates.off}
          trail={
            <Switch
              checked={autoUpdateEnabled}
              disabled={updatingToggle}
              onChange={onToggleAutoUpdate}
              aria-label={copy.updates.label}
            />
          }
        />
      </Rows>

      <div className="zs-settings__subsection">
        <Rows>
          <Row
            className="zs-row--wrap zs-settings__rollback-row"
            icon="info"
            title={
              <>
                {copy.rollback.currentTitle}: <Mono>v{appVersion}</Mono>
              </>
            }
            sub={versionSub}
            trail={
              <div className="zs-settings__rollback-actions">
                {updateInfo?.update_available && onOpenUpdateModal && (
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={installingUpdate}
                    onClick={onOpenUpdateModal}
                  >
                    {copy.updates.availableAction(updateInfo.latest_version)}
                  </Button>
                )}
                {onCheckUpdates && (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={checkingUpdate || installingUpdate}
                    onClick={() => void onCheckUpdates()}
                  >
                    {checkingUpdate && <Spinner size={14} />}
                    {checkingUpdate ? copy.updates.checkingAction : copy.updates.checkAction}
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="secondary"
                  aria-expanded={rollbackOpen}
                  disabled={installingUpdate}
                  onClick={handleToggleRollback}
                >
                  Откатиться на прошлую версию
                </Button>
              </div>
            }
          />
        </Rows>

        {lastCheckError && (
          <div className="zs-settings__rows">
            <Banner tone="warn" title={copy.updates.checkErrorTitle}>
              {lastCheckError}
            </Banner>
          </div>
        )}

        {installingUpdate && rollingBackVersion && (
          <div className="zs-settings__rows">
            <Progress
              label={
                updaterStatus?.message ||
                updateProgress?.phase ||
                copy.rollback.installing(rollingBackVersion)
              }
              value={updateProgress && updateProgress.total_bytes > 0 ? updateProgress.percent : undefined}
            />
          </div>
        )}

        <Collapse open={rollbackOpen}>
          <div className="zs-settings__rollback-panel">
            {onLoadRollbackVersions && (
              <div className="zs-settings__exc-actions">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={rollbackLoading || installingUpdate}
                  onClick={() => {
                    setConfirmRollbackVersion(null);
                    void onLoadRollbackVersions();
                  }}
                >
                  {rollbackLoading
                    ? copy.rollback.loadingAction
                    : rollbackLoaded
                      ? copy.rollback.refreshAction
                      : copy.rollback.loadAction}
                </Button>
              </div>
            )}

            {rollbackError && (
              <Banner tone="warn" title={copy.rollback.errorTitle}>
                {rollbackError}
              </Banner>
            )}

            {rollbackLoading && rollbackReleases.length === 0 && (
              <p className="zs-settings__hint">{copy.rollback.loading}</p>
            )}

            {rollbackLoaded && !rollbackLoading && rollbackReleases.length === 0 && !rollbackError && (
              <p className="zs-settings__empty">{copy.rollback.empty}</p>
            )}

            {rollbackReleases.length > 0 && (
              <Rows>
                {rollbackReleases.map((rel) => {
                  const isConfirming = confirmRollbackVersion === rel.version;
                  const isActiveRollback = installingUpdate && rollingBackVersion === rel.version;
                  const dateLabel = formatReleaseDate(rel.published_at);
                  const subParts = [dateLabel, rel.name && rel.name !== rel.tag ? rel.name : null].filter(Boolean);
                  return (
                    <Row
                      key={rel.version}
                      className={isConfirming ? "zs-row--wrap zs-settings__rollback-row" : undefined}
                      icon="refresh"
                      title={
                        <span className="zs-settings__rollback-title">
                          <Mono>{rel.tag || `v${rel.version}`}</Mono>
                          {rel.notes_url && (
                            <Button size="sm" variant="quiet" onClick={() => openExternal(rel.notes_url!)}>
                              {copy.rollback.releaseNotes}
                            </Button>
                          )}
                        </span>
                      }
                      sub={isConfirming ? copy.rollback.confirmQuestion(rel.version) : subParts.join(" · ") || undefined}
                      trail={
                        isConfirming ? (
                          <div className="zs-settings__rollback-actions">
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={installingUpdate}
                              onClick={() => {
                                if (!onInstallRollback) return;
                                setConfirmRollbackVersion(null);
                                void onInstallRollback(rel.version);
                              }}
                            >
                              {isActiveRollback
                                ? copy.rollback.installing(rel.version)
                                : copy.rollback.confirmAction(rel.version)}
                            </Button>
                            <Button
                              size="sm"
                              variant="quiet"
                              disabled={installingUpdate}
                              onClick={() => setConfirmRollbackVersion(null)}
                            >
                              {copy.rollback.cancelAction}
                            </Button>
                          </div>
                        ) : (
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={installingUpdate}
                            onClick={() => setConfirmRollbackVersion(rel.version)}
                          >
                            {isActiveRollback ? copy.rollback.installing(rel.version) : copy.rollback.rollbackAction}
                          </Button>
                        )
                      }
                    />
                  );
                })}
              </Rows>
            )}
          </div>
        </Collapse>
      </div>
    </>
  );
}
