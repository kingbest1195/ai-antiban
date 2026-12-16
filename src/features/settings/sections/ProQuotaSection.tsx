import { useCallback, useEffect, useState } from "react";
import { Badge, Banner, Button, Row, Rows, Skeleton } from "../../../ui";
import type { ShowToast } from "../../../shared/hooks";
import { humanizeErrorText } from "../../../shared/errors";
import { activateProToken, clearProToken, getProStatus, type ProStatusView } from "../../../utils/api/pro";
import {
  getQuotaCockpitSnapshot,
  removeQuotaApiKey,
  saveQuotaApiKey,
  type ApiBalanceStatus,
  type QuotaApiProvider,
  type QuotaCockpitSnapshot,
} from "../../../utils/api/quotaCockpit";

export interface ProQuotaSectionProps {
  initialProStatus?: ProStatusView | null;
  initialQuotaSnapshot?: QuotaCockpitSnapshot | null;
  onToast?: ShowToast;
}

function formatExpiryDate(unixSecs: number | null | undefined): string {
  if (!unixSecs) return "";
  try {
    return new Date(unixSecs * 1000).toLocaleDateString("ru-RU");
  } catch {
    return "";
  }
}

function resolveProBadge(pro: ProStatusView): { label: string; tone: "ok" | "warn" | "neutral"; icon?: "check" | "alert" } {
  if (pro.access.kind === "pro_active") return { label: "ProActive", tone: "ok", icon: "check" };
  if (pro.access.kind === "pro_grace") return { label: "ProGrace 72ч", tone: "warn", icon: "alert" };
  return { label: "Free Always", tone: "neutral" };
}

/** Секция «Zastava Pro и API-балансы» в Настройках. */
export function ProQuotaSection({
  initialProStatus = null,
  initialQuotaSnapshot = null,
  onToast,
}: ProQuotaSectionProps) {
  const [proStatus, setProStatus] = useState<ProStatusView | null>(initialProStatus);
  const [quotaSnapshot, setQuotaSnapshot] = useState<QuotaCockpitSnapshot | null>(initialQuotaSnapshot);
  const [loading, setLoading] = useState(!initialProStatus);
  const [tokenInput, setTokenInput] = useState("");
  const [activating, setActivating] = useState(false);
  const [proError, setProError] = useState<string | null>(null);
  const [apiInputs, setApiInputs] = useState<Record<QuotaApiProvider, string>>({
    deepseek: "",
    openrouter: "",
  });
  const [apiBusy, setApiBusy] = useState<QuotaApiProvider | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [pro, snap] = await Promise.all([getProStatus(), getQuotaCockpitSnapshot(false)]);
      setProStatus(pro);
      setQuotaSnapshot(snap);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (initialProStatus) return;
    void refresh();
  }, [initialProStatus, refresh]);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.addEventListener !== "function") return;
    const onProChanged = () => {
      void refresh();
    };
    window.addEventListener("zastava:pro-status-changed", onProChanged);
    return () => window.removeEventListener("zastava:pro-status-changed", onProChanged);
  }, [refresh]);

  const handleActivate = async () => {
    const clean = tokenInput.trim();
    if (!clean || activating) return;
    setActivating(true);
    setProError(null);
    try {
      await activateProToken(clean);
      setTokenInput("");
      await refresh();
      onToast?.("Zastava Pro активирован", "Функции Pro и ввод API-ключей разблокированы.", "success");
    } catch (err) {
      setProError(humanizeErrorText(err));
    } finally {
      setActivating(false);
    }
  };

  const handleClearPro = async () => {
    if (activating) return;
    setActivating(true);
    setProError(null);
    try {
      await clearProToken();
      await refresh();
      onToast?.("Ключ Pro сброшен", "Активен базовый режим Free Always.", "info");
    } catch (err) {
      setProError(humanizeErrorText(err));
    } finally {
      setActivating(false);
    }
  };

  const handleSaveApiKey = async (provider: QuotaApiProvider) => {
    const raw = apiInputs[provider].trim();
    if (!raw || apiBusy) return;
    setApiBusy(provider);
    setProError(null);
    try {
      await saveQuotaApiKey(provider, raw);
      setApiInputs((prev) => ({ ...prev, [provider]: "" }));
      await refresh();
      onToast?.("API-ключ сохранён", "Ключ сохранён локально и запрашивает только баланс.", "success");
    } catch (err) {
      setProError(humanizeErrorText(err));
    } finally {
      setApiBusy(null);
    }
  };

  const handleRemoveApiKey = async (provider: QuotaApiProvider) => {
    if (apiBusy) return;
    setApiBusy(provider);
    setProError(null);
    try {
      await removeQuotaApiKey(provider);
      await refresh();
      onToast?.("API-ключ удалён", "Ключ удалён из локального хранилища.", "info");
    } catch (err) {
      setProError(humanizeErrorText(err));
    } finally {
      setApiBusy(null);
    }
  };

  const renderApiKeyRow = (provider: QuotaApiProvider, title: string, status?: ApiBalanceStatus) => {
    const configured = Boolean(status?.configured);
    const busy = apiBusy === provider;
    return (
      <Row
        key={provider}
        icon="key"
        tone={configured ? "ok" : "neutral"}
        title={title}
        sub={
          configured
            ? `Подключён (${status?.keyHint ?? "***"}) · хранится локально (0600), ключ не показывается`
            : "Не добавлен · opt-in ввод только для проверки остатка баланса"
        }
        trail={
          configured ? (
            <div className="zs-settings__badges">
              <Badge tone="ok" icon="check">
                Подключён
              </Badge>
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                onClick={() => void handleRemoveApiKey(provider)}
              >
                {busy ? "Удаляем…" : "Удалить"}
              </Button>
            </div>
          ) : (
            <form
              className="zs-settings__api-form"
              onSubmit={(e) => {
                e.preventDefault();
                void handleSaveApiKey(provider);
              }}
            >
              <input
                type="password"
                className="zs-input zs-settings__api-input"
                autoComplete="off"
                value={apiInputs[provider]}
                onChange={(e) => setApiInputs((prev) => ({ ...prev, [provider]: e.target.value }))}
                placeholder="sk-..."
                aria-label={`API-ключ ${title}`}
                disabled={busy}
              />
              <Button
                type="submit"
                size="sm"
                variant="secondary"
                disabled={busy || apiInputs[provider].trim().length < 8}
              >
                {busy ? "Сохраняем…" : "Сохранить"}
              </Button>
            </form>
          )
        }
      />
    );
  };

  const badge = proStatus ? resolveProBadge(proStatus) : { label: "Free Always", tone: "neutral" as const };
  const isProAllowed = Boolean(proStatus?.is_pro_allowed);
  const expiresLabel =
    proStatus?.access.kind === "pro_active"
      ? formatExpiryDate(proStatus.access.expires_at)
      : proStatus?.access.kind === "pro_grace"
        ? formatExpiryDate(proStatus.access.grace_until)
        : "";

  return (
    <section className="za-settings-group" data-testid="settings-pro-section">
      <h2 className="zs-overline">Zastava Pro и балансы API</h2>
      <div className="zs-card">
        {loading && !proStatus ? (
          <Skeleton variant="text" lines={2} />
        ) : (
          <>
            <Rows>
              <Row
                icon="shield"
                tone={isProAllowed ? (proStatus?.access.kind === "pro_grace" ? "warn" : "ok") : "neutral"}
                title="Статус лицензии"
                sub={
                  proStatus?.access.kind === "pro_active"
                    ? `План ${proStatus.plan ?? "pro"}${expiresLabel ? ` · активен до ${expiresLabel}` : ""}`
                    : proStatus?.access.kind === "pro_grace"
                      ? `Офлайн-льгота до 72ч${expiresLabel ? ` (до ${expiresLabel})` : ""} — проверяем доступ при появлении сети`
                      : "Вся базовая защита, проверки, Бункер и реаниматор всегда бесплатны"
                }
                trail={
                  <div className="zs-settings__badges">
                    <Badge tone={badge.tone} icon={badge.icon}>
                      {badge.label}
                    </Badge>
                    {isProAllowed && (
                      <Button
                        size="sm"
                        variant="quiet"
                        disabled={activating}
                        onClick={() => void handleClearPro()}
                      >
                        Сбросить
                      </Button>
                    )}
                  </div>
                }
              />
            </Rows>

            {!isProAllowed && (
              <form
                className="zs-settings__pro-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleActivate();
                }}
              >
                <input
                  type="text"
                  className="zs-input zs-settings__pro-input"
                  value={tokenInput}
                  onChange={(e) => {
                    setTokenInput(e.target.value);
                    if (proError) setProError(null);
                  }}
                  placeholder="ZSTV-PRO-... или zastava://pro/..."
                  aria-label="Ключ активации Zastava Pro"
                  disabled={activating}
                />
                <Button
                  type="submit"
                  size="sm"
                  variant="primary"
                  disabled={activating || !tokenInput.trim()}
                >
                  {activating ? "Активируем…" : "Активировать Pro"}
                </Button>
              </form>
            )}

            {isProAllowed && (
              <div className="zs-settings__api-sub" data-testid="settings-pro-api-keys">
                <p className="zs-settings__label zs-settings__label--flush">
                  API-ключи для пульта квот (opt-in)
                </p>
                <Rows>
                  {renderApiKeyRow("deepseek", "DeepSeek", quotaSnapshot?.deepseek)}
                  {renderApiKeyRow("openrouter", "OpenRouter", quotaSnapshot?.openrouter)}
                </Rows>
              </div>
            )}

            {proError && (
              <Banner className="zs-settings__result" tone="warn" role="alert" title="Ошибка Zastava Pro">
                {proError}
              </Banner>
            )}
          </>
        )}
      </div>
    </section>
  );
}
