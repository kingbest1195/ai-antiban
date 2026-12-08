import { useState } from "react";
import type { ProviderId, SafeLogoutResult } from "../../types";
import { Button, Card, ConfirmModal, Row, Rows } from "../../ui";
import { backup as copy } from "../../shared/copy/ru";
import type { ClaudeBackup, ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { cleanAppCache, safeLogoutClaude } from "../../utils/api";
import { SafeLogoutSummary } from "../backup/SafeLogoutSummary";
import type { ExplainTargetProps } from "../mascot";

export interface AccountsTracesV4CardProps {
  backup?: ClaudeBackup;
  onToast?: ShowToast;
  onProfileSwitched?: (profileName: string, pinnedIp?: string | null) => Promise<unknown> | void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

const CLIENTS: { provider: ProviderId; name: string; icon: "term" | "globe" }[] = [
  { provider: "anthropic", name: copy.cache.claude, icon: "term" },
  { provider: "openai", name: copy.cache.chatgpt, icon: "globe" },
];

/**
 * Карточка «Следы на компьютере» + «Безопасный выход перед сменой VPN» для экрана «Аккаунты и риск».
 * Переиспользует `cleanAppCache` / `ClaudeBackup` и `SafeLogoutSummary` (§11.5 #21).
 */
export function AccountsTracesV4Card({
  backup,
  onToast,
  onProfileSwitched,
  getExplainProps,
}: AccountsTracesV4CardProps) {
  const [pendingClient, setPendingClient] = useState<ProviderId | null>(null);
  const [localCleaning, setLocalCleaning] = useState<ProviderId | null>(null);
  const [safeLogoutOpen, setSafeLogoutOpen] = useState(false);
  const [safeLogoutBusy, setSafeLogoutBusy] = useState(false);
  const [safeLogoutSummary, setSafeLogoutSummary] = useState<SafeLogoutResult | null>(null);

  const tCache = copy.cache;
  const tProfiles = copy.profiles;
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
      setPendingClient(null);
      return;
    }
    setLocalCleaning(provider);
    try {
      const res = await cleanAppCache(provider);
      const clientName = provider === "anthropic" ? "Claude Desktop" : "ChatGPT Desktop";
      onToast?.(
        res.files_removed > 0
          ? `Локальные данные ${clientName} очищены`
          : tCache.alreadyCleanTitle(clientName),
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

  const pendingTarget = CLIENTS.find((c) => c.provider === pendingClient);

  return (
    <>
      <Card title="Следы на компьютере" data-testid="accounts-traces-v4-card">
        <p className="za-lead">
          Удаляем только локальные файлы входа, кэш сессий и ID устройства. Переписки и настройки остаются.
        </p>

        <Rows className="zs-accounts-risk__traces-list">
          {CLIENTS.map((c) => (
            <Row
              key={c.provider}
              icon={c.icon}
              title={c.name}
              sub="Нужно будет войти заново"
              trail={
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
              }
            />
          ))}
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
