import { useState } from "react";
import type { ProviderId, SafeLogoutResult } from "../../types";
import { Badge, Button, Card, ConfirmModal, Row, Rows } from "../../ui";
import { backup as copy } from "../../shared/copy/ru";
import { bunkerCopy } from "../../shared/copy/ru/bunker";
import type { ClaudeBackup, ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { cleanAppCache, safeLogoutClaude } from "../../utils/api";
import { cleanAntigravityAuthCache } from "../../utils/api/sos";
import { SafeLogoutSummary } from "../backup/SafeLogoutSummary";
import type { ExplainTargetProps } from "../mascot";

export interface AccountsTracesV4CardProps {
  backup?: ClaudeBackup;
  onToast?: ShowToast;
  onNavigateToCleanRoom?: (step?: number) => void;
  onProfileSwitched?: (profileName: string, pinnedIp?: string | null) => Promise<unknown> | void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

type TraceCleanState = { status: "cleaned"; files: number } | { status: "already_clean" };

const CLIENTS: { provider: ProviderId; name: string; icon: "term" | "globe" }[] = [
  { provider: "anthropic", name: copy.cache.claude, icon: "term" },
  { provider: "openai", name: copy.cache.chatgpt, icon: "globe" },
];

/**
 * Карточка «Следы на компьютере» + очистка кэша входа Claude/ChatGPT/Antigravity,
 * переход в «Чистую комнату» и «Безопасный выход перед сменой VPN» для экрана «Аккаунты и риск».
 */
export function AccountsTracesV4Card({
  backup,
  onToast,
  onNavigateToCleanRoom,
  onProfileSwitched,
  getExplainProps,
}: AccountsTracesV4CardProps) {
  const [pendingClient, setPendingClient] = useState<ProviderId | null>(null);
  const [localCleaning, setLocalCleaning] = useState<ProviderId | null>(null);
  const [cleaningAntigravity, setCleaningAntigravity] = useState(false);
  const [cleanStates, setCleanStates] = useState<Record<string, TraceCleanState>>({});
  const [safeLogoutOpen, setSafeLogoutOpen] = useState(false);
  const [safeLogoutBusy, setSafeLogoutBusy] = useState(false);
  const [safeLogoutSummary, setSafeLogoutSummary] = useState<SafeLogoutResult | null>(null);

  const tCache = copy.cache;
  const tProfiles = copy.profiles;
  const tTraces = bunkerCopy.accounts.traces;
  const cleanExplain = getExplainProps ? getExplainProps("clean") : { "data-explain": "clean" as const };

  const isBusy = (p: ProviderId) => {
    if (backup) return p === "anthropic" ? backup.cleaningClaude : backup.cleaningGpt;
    return localCleaning === p;
  };

  const handleConfirmClean = async () => {
    if (!pendingClient) return;
    const provider = pendingClient;
    if (backup) {
      await backup.handleCleanSpecificClientCache(provider);
      setCleanStates((prev) => ({ ...prev, [provider]: { status: "cleaned", files: 1 } }));
      setPendingClient(null);
      return;
    }
    setLocalCleaning(provider);
    try {
      const res = await cleanAppCache(provider);
      const clientName = provider === "anthropic" ? copy.cache.claude : copy.cache.chatgpt;
      setCleanStates((prev) => ({
        ...prev,
        [provider]: res.files_removed > 0 ? { status: "cleaned", files: res.files_removed } : { status: "already_clean" },
      }));
      onToast?.(
        res.files_removed > 0 ? `Локальные данные ${clientName} очищены` : tCache.alreadyCleanTitle(clientName),
        res.files_removed > 0
          ? `Удалено файлов: ${res.files_removed}. Войдите в ${clientName} заново.`
          : tCache.alreadyCleanText(clientName),
        res.files_removed > 0 ? "success" : "info",
      );
      setPendingClient(null);
    } catch (err) {
      onToast?.("Не удалось очистить локальные данные", humanizeErrorText(err), "error");
    } finally {
      setLocalCleaning(null);
    }
  };

  const handleCleanAntigravity = async () => {
    if (cleaningAntigravity) return;
    setCleaningAntigravity(true);
    try {
      const res = await cleanAntigravityAuthCache();
      setCleanStates((prev) => ({
        ...prev,
        antigravity:
          res.files_removed > 0 ? { status: "cleaned", files: res.files_removed } : { status: "already_clean" },
      }));
      if (res.files_removed > 0) {
        onToast?.(
          tTraces.antigravityCleanedTitle,
          tTraces.antigravityCleanedText(res.files_removed, res.backup_path),
          res.success ? "success" : "warning",
        );
      } else {
        onToast?.(tTraces.antigravityAlreadyCleanTitle, tTraces.antigravityAlreadyCleanText, "info");
      }
    } catch (err) {
      onToast?.(tTraces.antigravityCleanErrTitle, humanizeErrorText(err), "error");
    } finally {
      setCleaningAntigravity(false);
    }
  };

  const handleSafeLogout = async () => {
    if (safeLogoutBusy) return;
    setSafeLogoutBusy(true);
    try {
      const res = await safeLogoutClaude();
      setSafeLogoutOpen(false);
      setSafeLogoutSummary(res);
      await onProfileSwitched?.("", null);
    } catch (err) {
      onToast?.(copy.toast.safeLogoutError, humanizeErrorText(err), "error");
    } finally {
      setSafeLogoutBusy(false);
    }
  };

  const renderStatusBadge = (key: string) => {
    const state = cleanStates[key];
    if (!state) return null;
    return (
      <Badge tone="ok" icon="check">
        {state.status === "cleaned" ? tTraces.statusCleaned(state.files) : tTraces.statusAlreadyClean}
      </Badge>
    );
  };

  const pendingTarget = CLIENTS.find((c) => c.provider === pendingClient);

  return (
    <>
      <Card title={tTraces.title} data-testid="accounts-traces-v4-card">
        <p className="za-lead">{tTraces.lead}</p>

        <Rows className="zs-accounts-risk__traces-list">
          {CLIENTS.map((c) => (
            <Row
              key={c.provider}
              icon={c.icon}
              title={c.name}
              sub={tTraces.defaultSub}
              trail={
                <>
                  {renderStatusBadge(c.provider)}
                  <div {...cleanExplain}>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={isBusy(c.provider)}
                      onClick={() => setPendingClient(c.provider)}
                    >
                      {isBusy(c.provider) ? tCache.cleaning : tCache.clean}
                    </Button>
                  </div>
                </>
              }
            />
          ))}

          <Row
            icon="shield"
            title={tTraces.antigravityName}
            sub={tTraces.antigravitySub}
            trail={
              <>
                {renderStatusBadge("antigravity")}
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={cleaningAntigravity}
                  onClick={() => void handleCleanAntigravity()}
                >
                  {cleaningAntigravity ? tCache.cleaning : tTraces.cleanAuthCacheBtn}
                </Button>
              </>
            }
          />

          {onNavigateToCleanRoom && (
            <Row
              icon="globe"
              title={tTraces.cleanRoomLinkTitle}
              sub={tTraces.cleanRoomLinkSub}
              onClick={() => onNavigateToCleanRoom(1)}
            />
          )}
        </Rows>

        <div className="zs-accounts-risk__safe-logout" {...cleanExplain}>
          <Button
            block
            variant="secondary"
            icon="power"
            disabled={safeLogoutBusy}
            onClick={() => setSafeLogoutOpen(true)}
          >
            {safeLogoutBusy ? tProfiles.safeLogoutBusy : tProfiles.safeLogout}
          </Button>
        </div>

        <SafeLogoutSummary result={safeLogoutSummary} onClose={() => setSafeLogoutSummary(null)} />
      </Card>

      <ConfirmModal
        open={pendingClient !== null}
        title={tCache.confirmTitle(pendingTarget?.name ?? "")}
        confirmLabel={tCache.confirmAction}
        busy={pendingClient !== null && isBusy(pendingClient)}
        busyLabel={tCache.cleaning}
        onConfirm={() => void handleConfirmClean()}
        onCancel={() => setPendingClient(null)}
      >
        {tCache.confirmText}
      </ConfirmModal>

      <ConfirmModal
        open={safeLogoutOpen}
        title={tProfiles.safeLogoutModalTitle}
        confirmLabel={tProfiles.safeLogoutModalConfirm}
        busy={safeLogoutBusy}
        busyLabel={tProfiles.safeLogoutBusy}
        onConfirm={() => void handleSafeLogout()}
        onCancel={() => (safeLogoutBusy ? undefined : setSafeLogoutOpen(false))}
      >
        {tProfiles.safeLogoutModalText}
      </ConfirmModal>
    </>
  );
}
