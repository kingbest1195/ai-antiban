import { useEffect, useMemo, useState } from "react";
import type { ClaudeProfile } from "../../types";
import { Badge, Banner, Button, Icon, Mono, Segmented, Select } from "../../ui";
import type { SegmentedOption, SelectOption } from "../../ui";
import { WatchdogMascot } from "../mascot";
import { listClaudeProfiles } from "../../utils/api/profiles";
import {
  applyPresetDeepLink,
  previewPresetDeepLink,
  type SafePresetV1,
} from "../../utils/api/supporter";
import { isSetupBundleInput, type SetupBundleApplyResult } from "../../utils/api/setupBundle";
import { SetupBundlePreviewView } from "./SetupBundlePreviewView";
import { humanizeErrorText } from "../../shared/errors";
import { formatIp, maskIpsInText } from "../../shared/lib/format";
import { decodeZastavaKeyPreview, formatRemainingTimeRu } from "../../shared/lib/zastavaKey";
import type { DeepLinkConfirmOptions, DeepLinkScope } from "../../app/DeepLinkModal";
import "./popups.css";

export interface DeepLinkV4ModalProps {
  /** Ссылка `zastava://...`, `zastava://preset/...`, `zastava://setup/...` или код `ZSTV-XXXX-XXXX`. */
  deepLinkUrl: string | null;
  hideIpMode?: boolean;
  submitting?: boolean;
  initialProfiles?: ClaudeProfile[];
  onClose?: () => void;
  onConfirmKey?: (options: DeepLinkConfirmOptions) => Promise<void> | void;
  onConfirmPreset?: (preset: SafePresetV1, rawUrl: string) => Promise<void> | void;
  onConfirmSetupBundle?: (codeOrLink: string, pairGuard: boolean) => Promise<SetupBundleApplyResult | void>;
  onRollbackSetupBundle?: () => Promise<void>;
}

const SCOPE_OPTIONS: SegmentedOption<DeepLinkScope>[] = [
  { value: "all", label: "Ко всем профилям" },
  { value: "profile", label: "К профилю Claude" },
  { value: "save_only", label: "Только добавить" },
];

/** Окно импорта ключа или безопасного пресета из ссылки `zastava://` (DS v4 + §11.5 #11–#12). */
export function DeepLinkV4Modal({
  deepLinkUrl,
  hideIpMode = false,
  submitting = false,
  initialProfiles,
  onClose,
  onConfirmKey,
  onConfirmPreset,
  onConfirmSetupBundle,
  onRollbackSetupBundle,
}: DeepLinkV4ModalProps) {
  const isSetupBundle = Boolean(deepLinkUrl && isSetupBundleInput(deepLinkUrl));
  const isPreset = Boolean(deepLinkUrl && /^zastava:\/\/preset\//i.test(deepLinkUrl.trim()));

  const [scope, setScope] = useState<DeepLinkScope>("all");
  const [profiles, setProfiles] = useState<ClaudeProfile[]>(initialProfiles ?? []);
  const [selectedProfileId, setSelectedProfileId] = useState<string>(
    initialProfiles?.[0]?.id ?? "default",
  );
  const [preset, setPreset] = useState<SafePresetV1 | null>(null);
  const [presetError, setPresetError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!deepLinkUrl || isPreset || isSetupBundle || initialProfiles) return;
    setScope("all");
    listClaudeProfiles()
      .then((res) => {
        const list = res.profiles || [];
        setProfiles(list);
        setSelectedProfileId(res.active_profile_id || list[0]?.id || "default");
      })
      .catch(() => {});
  }, [deepLinkUrl, isPreset, isSetupBundle, initialProfiles]);

  useEffect(() => {
    if (!deepLinkUrl || !isPreset) {
      setPreset(null);
      setPresetError(null);
      return;
    }
    let active = true;
    setPresetError(null);
    previewPresetDeepLink(deepLinkUrl)
      .then((parsed) => {
        if (active) setPreset(parsed);
      })
      .catch((err) => {
        if (active) setPresetError(humanizeErrorText(err));
      });
    return () => {
      active = false;
    };
  }, [deepLinkUrl, isPreset]);

  const preview = useMemo(
    () => (deepLinkUrl && !isPreset && !isSetupBundle ? decodeZastavaKeyPreview(deepLinkUrl) : null),
    [deepLinkUrl, isPreset, isSetupBundle],
  );

  if (!deepLinkUrl) return null;

  if (isSetupBundle) {
    return (
      <SetupBundlePreviewView
        codeOrLink={deepLinkUrl}
        onClose={onClose}
        onConfirmSetupBundle={onConfirmSetupBundle}
        onRollbackSetupBundle={onRollbackSetupBundle}
      />
    );
  }

  const profileOptions: SelectOption[] = profiles.map((p) => ({
    value: p.id,
    label: p.is_active ? `${p.name} (активен)` : p.name,
  }));

  const expiryText = preview?.expires_at
    ? `${new Date(preview.expires_at * 1000).toLocaleDateString("ru-RU")} (${formatRemainingTimeRu(preview.expires_at)})`
    : null;

  const handleConfirm = async () => {
    if (busy || submitting) return;
    setBusy(true);
    try {
      if (isPreset && preset) {
        if (onConfirmPreset) await onConfirmPreset(preset, deepLinkUrl);
        else await applyPresetDeepLink(deepLinkUrl);
        onClose?.();
      } else {
        await onConfirmKey?.({
          scope,
          profileId: scope === "profile" ? selectedProfileId : undefined,
        });
      }
    } catch (err) {
      setPresetError(humanizeErrorText(err));
    } finally {
      setBusy(false);
    }
  };

  if (isPreset) {
    return (
      <section className="zp-win zp-win--inline zp-pad" role="dialog" aria-label="Импорт безопасного пресета">
        <div className="zp-head">
          <WatchdogMascot state="protected" size={40} variant="v4" decorative />
          <div style={{ flex: 1, minWidth: 0 }}>
            <h2 className="zp-title">Импорт безопасного пресета</h2>
            <p className="zp-reason">Ссылку открыли из Telegram или файла настроек</p>
          </div>
        </div>

        {presetError && (
          <div style={{ marginTop: "12px" }}>
            <Banner tone="danger" icon="alert" title="Пресет отклонён проверкой">
              {presetError}
            </Banner>
          </div>
        )}

        {preset && !presetError && (
          <div className="zp-fact">
            <div className="zp-route">
              <b>{preset.name}</b>
              {preset.preferred_country && <Badge tone="info">{preset.preferred_country}</Badge>}
            </div>
            <div className="zp-fact__foot">
              <span className="zp-reason" style={{ margin: 0 }}>
                {preset.label || "Только настройки маршрута без секретов"}
              </span>
              <Badge tone="ok" icon="check">
                Проверен
              </Badge>
            </div>
          </div>
        )}

        <div className="zp-btns">
          <Button variant="quiet" disabled={busy} onClick={onClose}>
            Не сейчас
          </Button>
          {preset && !presetError && (
            <Button variant="primary" disabled={busy} onClick={() => void handleConfirm()}>
              {busy ? "Применяем…" : "Применить пресет"}
            </Button>
          )}
        </div>
      </section>
    );
  }

  return (
    <section className="zp-win zp-win--inline zp-pad" role="dialog" aria-label="Добавить ключ из ссылки">
      <div className="zp-head">
        <WatchdogMascot state="protected" size={40} variant="v4" decorative />
        <div style={{ flex: 1, minWidth: 0 }}>
          <h2 className="zp-title">Добавить ключ из ссылки?</h2>
          <p className="zp-reason">Ссылку открыли из Telegram-бота Заставы</p>
        </div>
      </div>

      <div className="zp-fact">
        <div className="zp-route">
          <b>{preview?.label || "Ключ Заставы"}</b>
          {preview?.country && <Badge tone="info">{preview.country}</Badge>}
          <Badge tone="ok" icon="key">
            Проверен
          </Badge>
        </div>
        {(preview?.exit_ip || preview?.entrySummary || expiryText) && (
          <div className="zp-fact__foot" style={{ flexDirection: "column", alignItems: "flex-start", gap: "4px" }}>
            {preview?.exit_ip && (
              <span className="zp-reason" style={{ margin: 0 }}>
                Выходной IP: <Mono>{formatIp(preview.exit_ip, hideIpMode)}</Mono>
              </span>
            )}
            {preview?.entrySummary && (
              <span className="zp-reason" style={{ margin: 0 }}>
                Узел входа: <Mono>{maskIpsInText(preview.entrySummary, hideIpMode)}</Mono>
              </span>
            )}
            {expiryText && (
              <span className="zp-reason" style={{ margin: 0 }}>
                Действует до: {expiryText}
              </span>
            )}
          </div>
        )}
      </div>

      <div className="zp-dl-scope">
        <span className="zs-t-label">Куда применить ключ</span>
        <Segmented aria-label="Куда применить ключ" options={SCOPE_OPTIONS} value={scope} onChange={setScope} />
        {scope === "profile" && profileOptions.length > 0 && (
          <Select
            label="Профиль Claude"
            options={profileOptions}
            value={selectedProfileId}
            onChange={(e) => setSelectedProfileId(e.target.value)}
          />
        )}
      </div>

      <p className="zp-note" style={{ marginTop: "10px" }}>
        {scope === "all"
          ? "Сразу переведём на него Claude, ChatGPT, Gemini и Antigravity. Банки и российские сайты пойдут напрямую."
          : scope === "profile"
            ? "Ключ привяжется только к Claude выбранного профиля и не затронет остальные сервисы."
            : "Ключ сохранится в списке маршрутов, но не изменит текущее подключение."}
      </p>

      <div className="zp-btns">
        <Button variant="quiet" disabled={busy || submitting} onClick={onClose}>
          Не сейчас
        </Button>
        <Button variant="primary" disabled={busy || submitting} onClick={() => void handleConfirm()}>
          <Icon name="key" size={14} />
          {busy || submitting ? "Подключаем…" : "Добавить и включить"}
        </Button>
      </div>
    </section>
  );
}
