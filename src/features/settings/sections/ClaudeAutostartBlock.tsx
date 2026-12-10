import { useCallback, useEffect, useRef, useState } from "react";
import { Badge, Banner, Button, Row, Rows } from "../../../ui";
import { settings as copy } from "../../../shared/copy/ru";
import { humanizeErrorText } from "../../../shared/errors";
import type { ShowToast } from "../../../shared/hooks";
import {
  clearClaudeAutostartDismiss,
  dismissClaudeAutostart,
  isClaudeAutostartDismissed,
} from "../../../shared/lib/claudeAutostartDismiss";
import {
  disableClaudeAutostart,
  getClaudeAutostartStatus,
  openOsLoginItemsSettings,
  restoreClaudeAutostart,
  type ClaudeAutostartStatus,
} from "../../../utils/api/autostart";

const t = copy.claudeAutostart;

export interface ClaudeAutostartBlockViewProps {
  status: ClaudeAutostartStatus | null;
  zastavaAutostartEnabled?: boolean;
  dismissed?: boolean;
  canRestore?: boolean;
  busyAction?: "disable" | "restore" | "open" | null;
  onDisable?: () => void;
  onRestore?: () => void;
  onOpenOsSettings?: () => void;
  onDismiss?: () => void;
  onUndismiss?: () => void;
}

/** UI-блок контроля автозапуска Claude Desktop (F3). Не рендерится при `installed === false`. */
export function ClaudeAutostartBlockView({
  status,
  zastavaAutostartEnabled = true,
  dismissed = false,
  canRestore = false,
  busyAction = null,
  onDisable,
  onRestore,
  onOpenOsSettings,
  onDismiss,
  onUndismiss,
}: ClaudeAutostartBlockViewProps) {
  if (!status || !status.installed) return null;

  const busy = busyAction !== null;

  if (status.platform === "windows") {
    if (status.enabled === true) {
      if (dismissed) {
        return (
          <div className="zs-settings__detected" data-testid="claude-autostart-block">
            <Rows>
              <Row
                icon="shield"
                title={t.title}
                sub={t.ignoredSub}
                trail={
                  <Button variant="quiet" size="sm" disabled={busy} onClick={onUndismiss}>
                    {t.showAgainAction}
                  </Button>
                }
              />
            </Rows>
          </div>
        );
      }

      const canOneClick = status.can_disable_one_click && !status.policy_locked;
      return (
        <div className="zs-settings__detected" data-testid="claude-autostart-block">
          <Banner tone="warn" title={t.windowsWarnTitle} role="status">
            <p>{status.policy_locked ? t.windowsPolicyText : status.detail || t.windowsWarnText}</p>
            <div className="zs-settings__form">
              {canOneClick && (
                <Button variant="primary" size="sm" disabled={busy} onClick={onDisable}>
                  {busyAction === "disable" ? t.disablingAction : t.disableAction}
                </Button>
              )}
              <Button variant="secondary" size="sm" disabled={busy} onClick={onOpenOsSettings}>
                {t.openOsAction}
              </Button>
              <Button variant="quiet" size="sm" disabled={busy} onClick={onDismiss}>
                {t.ignoreAction}
              </Button>
            </div>
          </Banner>
        </div>
      );
    }

    if (status.enabled === false) {
      return (
        <div className="zs-settings__detected" data-testid="claude-autostart-block">
          <Rows>
            <Row
              icon="shield"
              tone="ok"
              title={t.disabledOkTitle}
              sub={t.disabledOkSub}
              trail={
                canRestore ? (
                  <Button variant="quiet" size="sm" disabled={busy} onClick={onRestore}>
                    {busyAction === "restore" ? t.restoringAction : t.restoreAction}
                  </Button>
                ) : (
                  <Badge tone="ok">Отключён</Badge>
                )
              }
            />
          </Rows>
        </div>
      );
    }

    return null;
  }

  if (status.platform === "macos") {
    const needsAttention = status.startup_proof === "before_protection" || !zastavaAutostartEnabled;

    if (needsAttention && !dismissed) {
      const isBefore = status.startup_proof === "before_protection";
      return (
        <div className="zs-settings__detected" data-testid="claude-autostart-block">
          <Banner
            tone="info"
            title={isBefore ? t.macosBeforeTitle : t.macosZastavaOffTitle}
            role="status"
          >
            <p>{isBefore ? t.macosBeforeText : t.macosZastavaOffText}</p>
            <div className="zs-settings__form">
              <Button variant="secondary" size="sm" disabled={busy} onClick={onOpenOsSettings}>
                {t.openMacOsAction}
              </Button>
              <Button variant="quiet" size="sm" disabled={busy} onClick={onDismiss}>
                {t.ignoreAction}
              </Button>
            </div>
          </Banner>
        </div>
      );
    }

    if (dismissed) {
      return (
        <div className="zs-settings__detected" data-testid="claude-autostart-block">
          <Rows>
            <Row
              icon="shield"
              title={t.title}
              sub={t.ignoredSub}
              trail={
                <Button variant="quiet" size="sm" disabled={busy} onClick={onUndismiss}>
                  {t.showAgainAction}
                </Button>
              }
            />
          </Rows>
        </div>
      );
    }

    if (status.startup_proof === "after_protection") {
      return (
        <div className="zs-settings__detected" data-testid="claude-autostart-block">
          <Rows>
            <Row
              icon="shield"
              tone="ok"
              title={t.macosOkTitle}
              sub={t.macosOkSub}
              trail={<Badge tone="ok">Под защитой</Badge>}
            />
          </Rows>
        </div>
      );
    }
  }

  return null;
}

export interface ClaudeAutostartBlockProps {
  zastavaAutostartEnabled?: boolean;
  onToast?: ShowToast;
  initialStatus?: ClaudeAutostartStatus | null;
}

/** Контейнер F3: загружает статус автозапуска Claude Desktop и выполняет 1-клик действия. */
export function ClaudeAutostartBlock({
  zastavaAutostartEnabled = true,
  onToast,
  initialStatus,
}: ClaudeAutostartBlockProps) {
  const [status, setStatus] = useState<ClaudeAutostartStatus | null>(initialStatus ?? null);
  const [dismissed, setDismissed] = useState(() => isClaudeAutostartDismissed(initialStatus));
  const [canRestore, setCanRestore] = useState(false);
  const [busyAction, setBusyAction] = useState<"disable" | "restore" | "open" | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (initialStatus !== undefined) return;
    let active = true;
    getClaudeAutostartStatus()
      .then((next) => {
        if (!active || !mountedRef.current) return;
        setStatus(next);
        setDismissed(isClaudeAutostartDismissed(next));
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [initialStatus]);

  const handleDisable = useCallback(async () => {
    if (busyAction) return;
    setBusyAction("disable");
    try {
      const next = await disableClaudeAutostart();
      if (!mountedRef.current) return;
      setStatus(next);
      setCanRestore(true);
      setDismissed(false);
      onToast?.(t.toastDisabledTitle, t.toastDisabledText, "success");
    } catch (err) {
      if (mountedRef.current) {
        onToast?.(t.toastErrTitle, humanizeErrorText(err), "error");
      }
    } finally {
      if (mountedRef.current) setBusyAction(null);
    }
  }, [busyAction, onToast]);

  const handleRestore = useCallback(async () => {
    if (busyAction) return;
    setBusyAction("restore");
    try {
      const next = await restoreClaudeAutostart();
      if (!mountedRef.current) return;
      setStatus(next);
      setCanRestore(false);
      setDismissed(isClaudeAutostartDismissed(next));
      onToast?.(t.toastRestoredTitle, t.toastRestoredText, "info");
    } catch (err) {
      if (mountedRef.current) {
        onToast?.(t.toastErrTitle, humanizeErrorText(err), "error");
      }
    } finally {
      if (mountedRef.current) setBusyAction(null);
    }
  }, [busyAction, onToast]);

  const handleOpenOsSettings = useCallback(async () => {
    if (busyAction) return;
    setBusyAction("open");
    try {
      await openOsLoginItemsSettings();
    } catch (err) {
      if (mountedRef.current) {
        onToast?.(t.toastOpenOsErrTitle, humanizeErrorText(err), "error");
      }
    } finally {
      if (mountedRef.current) setBusyAction(null);
    }
  }, [busyAction, onToast]);

  const handleDismiss = useCallback(() => {
    if (!status) return;
    dismissClaudeAutostart(status);
    setDismissed(true);
  }, [status]);

  const handleUndismiss = useCallback(() => {
    clearClaudeAutostartDismiss();
    setDismissed(false);
  }, []);

  return (
    <ClaudeAutostartBlockView
      status={status}
      zastavaAutostartEnabled={zastavaAutostartEnabled}
      dismissed={dismissed}
      canRestore={canRestore}
      busyAction={busyAction}
      onDisable={() => void handleDisable()}
      onRestore={() => void handleRestore()}
      onOpenOsSettings={() => void handleOpenOsSettings()}
      onDismiss={handleDismiss}
      onUndismiss={handleUndismiss}
    />
  );
}
