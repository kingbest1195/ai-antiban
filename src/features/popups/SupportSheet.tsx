import { useCallback, useEffect, useRef, useState } from "react";
import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { Badge, Banner, Button, Card, Field, Segmented, Sheet, cx } from "../../ui";
import { humanizeErrorText } from "../../shared/errors";
import {
  GUARDIAN_CLOAK_OPTIONS,
  useGuardianCloak,
  type GuardianCloak,
} from "../../shared/lib/guardianCloak";
import { WatchdogMascot, WatchdogPaws } from "../mascot";
import { openExternal } from "../../utils/opener";
import { activateSupporterKey, clearSupporterKey, type SupporterState } from "../../utils/api/supporter";
import { GIFT_72H_BOT_URL, type Goal1Status } from "../supporter/SupporterModal";
import {
  buildSupportGoal1BotUrl,
  fetchGoal1WithFallback,
  readGoal1Cache,
} from "./goal1Progress";
import "./popups.css";
import "./trayPopover.css";

const DONATION_TIERS = V4_TARIFFS_COPY.supporterTiers;

export interface SupportSheetProps {
  open: boolean;
  onClose: () => void;
  supporter: SupporterState | null;
  onSupporterChange?: (next: SupporterState | null) => void;
  initialGoal1?: Goal1Status | null;
  initialKeyUrl?: string | null;
  onDeepLinkConsumed?: () => void;
  onNotify?: (title: string, text: string, tone?: "success" | "warning" | "error" | "info") => void;
}

/** Лист «Поддержать» DS v4 (§11.5 #14: Цель #1, донаты, диплинк/плащ Стража, подпись о бесплатности). */
export function SupportSheet({
  open,
  onClose,
  supporter,
  onSupporterChange,
  initialGoal1 = null,
  initialKeyUrl = null,
  onDeepLinkConsumed,
  onNotify,
}: SupportSheetProps) {
  const [selectedAmount, setSelectedAmount] = useState<number>(490);
  const [customAmount, setCustomAmount] = useState<string>("");
  const [goldPreview, setGoldPreview] = useState<boolean>(false);
  const [keyInput, setKeyInput] = useState<string>("");
  const [goal1, setGoal1] = useState<Goal1Status | null>(() => initialGoal1 ?? readGoal1Cache()?.data ?? null);
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [activatedNotice, setActivatedNotice] = useState<boolean>(false);
  const [cloak, setCloak] = useGuardianCloak();

  const busyRef = useRef<boolean>(false);
  const lastDeepLinkRef = useRef<string | null>(null);
  const onSupporterChangeRef = useRef(onSupporterChange);
  onSupporterChangeRef.current = onSupporterChange;
  const onDeepLinkConsumedRef = useRef(onDeepLinkConsumed);
  onDeepLinkConsumedRef.current = onDeepLinkConsumed;
  const onNotifyRef = useRef(onNotify);
  onNotifyRef.current = onNotify;

  useEffect(() => {
    if (!open || initialGoal1) return;
    const cached = readGoal1Cache();
    if (cached) {
      setGoal1(cached.data);
      if (cached.fresh) return;
    }
    let active = true;
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    void fetchGoal1WithFallback({ signal: ctrl?.signal }).then((fresh) => {
      if (active && fresh) setGoal1(fresh);
    });
    return () => {
      active = false;
      ctrl?.abort();
    };
  }, [open, initialGoal1]);

  const activateKey = useCallback(async (rawKey: string, fromDeepLink: boolean) => {
    const trimmed = rawKey.trim();
    if (!trimmed || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setError(null);
    try {
      const next = await activateSupporterKey(trimmed);
      onSupporterChangeRef.current?.(next);
      setKeyInput("");
      setActivatedNotice(true);
      onNotifyRef.current?.(
        "Ключ Стража активирован",
        "Спасибо за поддержку! Включён золотой щит Стража Заставы.",
        "success",
      );
      if (fromDeepLink) {
        onDeepLinkConsumedRef.current?.();
      }
    } catch (err) {
      setActivatedNotice(false);
      setError(humanizeErrorText(err));
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    if (!open) {
      lastDeepLinkRef.current = null;
      setActivatedNotice(false);
      setError(null);
      return;
    }
    const trimmed = initialKeyUrl?.trim() ?? "";
    if (!trimmed) {
      lastDeepLinkRef.current = null;
      return;
    }
    if (!/^zastava:\/\/supporter\//i.test(trimmed)) return;
    if (lastDeepLinkRef.current === trimmed) return;
    lastDeepLinkRef.current = trimmed;
    setKeyInput(trimmed);
    void activateKey(trimmed, true);
  }, [open, initialKeyUrl, activateKey]);

  const isGuardian = Boolean(supporter);
  const displayedGoal1 = initialGoal1 ?? goal1;
  const parsedCustom = customAmount.trim() ? Number(customAmount.trim()) : Number.NaN;
  const activeRub = Number.isFinite(parsedCustom) && parsedCustom > 0 ? Math.round(parsedCustom) : selectedAmount;

  const handleActivate = () => activateKey(keyInput, false);

  const handleClear = async () => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setError(null);
    setActivatedNotice(false);
    try {
      await clearSupporterKey();
      onSupporterChangeRef.current?.(null);
    } catch (err) {
      setError(humanizeErrorText(err));
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  };

  return (
    <Sheet
      open={open}
      onClose={onClose}
      aria-label="Застава всегда бесплатна"
      className="za5-sheet-dlg za5-ton is-pap"
    >
      <div className="za5-sh-dh za5-sh-dh--pap">
        <Button
          variant="quiet"
          size="sm"
          iconOnly
          icon="x"
          className="za5-sh-cls"
          aria-label="Закрыть"
          onClick={onClose}
        />
        <h2 className="za5-sh-title">{"Застава\nбесплатна"}</h2>
        <p className="za5-sh-sub za5-sh-sub--pap">И такой останется. Можно помочь ей расти</p>
        <div className={cx("za5-sh-dog za5-sh-dog--pap", (!isGuardian || cloak === "gold") && "za5-ton is-gold")}>
          <WatchdogMascot
            state="protected"
            mood="m-happy"
            variant="v51"
            guardian
            decorative
          />
        </div>
      </div>

      <div className="za5-sh-db-wrap">
        <div className="za5-sh-paws za5-sh-paws--pap">
          <WatchdogPaws mood="m-on" />
        </div>

        <div className="za5-sh-db">

        <p className="za-lead">
          Вся защита открыта без подписок — Застава бесплатна и денег за неё не берут. Цель #1 (сертификат Apple) уже собрана, сейчас открыта Цель #2 — подпись Windows (15 000 ₽).
        </p>

        <div>
          <Card>
          {(displayedGoal1?.goal1_completed ?? true) && (
            <p className="zs-t-caption" style={{ color: "var(--brand-text)", margin: "0 0 6px" }}>
              ✓ Цель #1 (Apple Developer) собрана
            </p>
          )}
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px" }}>
            <span className="zs-row__title">Цель #2 · Подпись Windows</span>
            <Badge tone={isGuardian ? "warn" : "info"}>
              {isGuardian ? "Страж Заставы" : displayedGoal1 ? `${Math.round(displayedGoal1.percent)}%` : "15 000 ₽"}
            </Badge>
          </div>
          {displayedGoal1 ? (
            <div style={{ marginTop: "8px" }}>
              <p className="zs-row__sub">
                {Math.round(displayedGoal1.raised_rub).toLocaleString("ru-RU")} ₽ из{" "}
                {Math.round(displayedGoal1.target_rub).toLocaleString("ru-RU")} ₽
                {(displayedGoal1.carryover_rub ?? 0) > 0
                  ? ` · +${Math.round(displayedGoal1.carryover_rub!).toLocaleString("ru-RU")} ₽ перенос из Цели #1`
                  : ""}
                {displayedGoal1.guardians_count > 0 ? ` · Стражей: ${Math.round(displayedGoal1.guardians_count)}` : ""}
              </p>
              <div
                className="zp-prog"
                role="progressbar"
                aria-label="Прогресс Цели #2"
                aria-valuenow={Math.min(100, Math.max(0, Math.round(displayedGoal1.percent)))}
                aria-valuemin={0}
                aria-valuemax={100}
              >
                <i style={{ width: `${Math.min(100, Math.max(0, displayedGoal1.percent))}%` }} />
              </div>
            </div>
          ) : (
            <p className="zs-row__sub" style={{ marginTop: "4px" }}>
              От 490 ₽ бот сразу пришлёт ключ к золотому щиту Стража.
            </p>
          )}
        </Card>
      </div>

      <div className="zs-card" style={{ background: "var(--bg-2)", marginTop: "12px", display: "flex", gap: "14px", alignItems: "center" }}>
        <button
          type="button"
          className="za-iconbtn"
          style={{ width: "56px", height: "56px" }}
          aria-label="Примерить золотой щит"
          onClick={() => setGoldPreview((v) => !v)}
        >
          <WatchdogMascot state="protected" size={48} guardian={isGuardian || goldPreview} variant="v4" decorative />
        </button>
        <div style={{ flex: 1 }}>
          <p className="zs-row__title">Золотой плащ Стража</p>
          <p className="zs-row__sub">От 490 ₽ — бот сразу пришлёт ключ. Нажмите на маскота, чтобы примерить.</p>
        </div>
      </div>

      {isGuardian && (
        <div className="zs-card" style={{ marginTop: "12px" }} data-testid="support-guardian-cloak">
          <p className="zs-row__title" style={{ marginBottom: "4px" }}>
            Облик плаща Стража
          </p>
          <p className="zs-row__sub" style={{ marginBottom: "10px" }}>
            Выберите цвет плаща маскота на всех экранах
          </p>
          <Segmented<GuardianCloak>
            aria-label="Облик плаща Стража"
            className="zp-sup-cloak-seg"
            options={[...GUARDIAN_CLOAK_OPTIONS]}
            value={cloak}
            onChange={setCloak}
          />
        </div>
      )}

      <div className="zp-sup-tiers" role="group" aria-label="Сумма поддержки">
        {DONATION_TIERS.map((tier) => (
          <button
            key={tier.amount}
            type="button"
            className={cx("zp-sup-tier", !customAmount && selectedAmount === tier.amount && "zp-sup-tier--active")}
            onClick={() => {
              setSelectedAmount(tier.amount);
              setCustomAmount("");
            }}
          >
            <b>{tier.label}</b>
            <span>{tier.compactReward}</span>
          </button>
        ))}
      </div>

      <div className="zp-sup-custom">
        <Field
          label="Своя сумма (от 100 ₽)"
          value={customAmount}
          placeholder="Например, 750"
          onChange={(e) => setCustomAmount(e.target.value)}
        />
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "8px", marginTop: "14px" }}>
        <Button variant="primary" block onClick={() => void openExternal(buildSupportGoal1BotUrl(activeRub))}>
          Поддержать в Telegram ({activeRub} ₽)
        </Button>
        <Button block icon="key" onClick={() => void openExternal(GIFT_72H_BOT_URL)}>
          {V4_TARIFFS_COPY.giftForFriend.title}
        </Button>
        <div className="za-hint">
          <span>{V4_TARIFFS_COPY.giftForFriend.summary}</span>
        </div>
      </div>

      {activatedNotice && (
        <div style={{ marginTop: "12px" }}>
          <Banner tone="ok" icon="check" title="Ключ Стража активирован">
            Спасибо за поддержку! Статус Стража Заставы активен на этом устройстве.
          </Banner>
        </div>
      )}

      {error && (
        <div style={{ marginTop: "12px" }}>
          <Banner tone="danger" icon="alert" title="Не удалось активировать ключ">
            {error}
          </Banner>
        </div>
      )}

      {isGuardian ? (
        <div className="za-addrow" style={{ marginTop: "14px", alignItems: "center", justifyContent: "space-between" }}>
          <span className="zs-row__sub">Ключ Стража активирован на этом устройстве</span>
          <Button variant="danger" size="sm" disabled={busy} onClick={() => void handleClear()}>
            Отвязать ключ Стража
          </Button>
        </div>
      ) : (
        <div style={{ marginTop: "14px" }}>
          <Field
            label="Ключ Стража"
            value={keyInput}
            placeholder="Уже есть ключ? zastava://supporter/…"
            onChange={(e) => setKeyInput(e.target.value)}
            action={
              <Button disabled={busy || !keyInput.trim()} onClick={() => void handleActivate()}>
                Активировать
              </Button>
            }
          />
        </div>
      )}

      <p className="zp-sup-free">
        Застава бесплатна и денег за неё не берут — вся защита от утечек и блокировок работает без ограничений.
      </p>
        </div>
      </div>
    </Sheet>
  );
}
