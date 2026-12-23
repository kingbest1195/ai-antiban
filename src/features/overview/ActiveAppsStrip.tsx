import { useState } from "react";
import type { AppStateData, CoverageSnapshot } from "../../types";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import { clearTrustedExceptions } from "../../utils/api";
import { Button, Icon, cx } from "../../ui";
import { getActiveAppExplainProps } from "../mascot";
import type { ExplainTargetProps } from "../mascot";
import { buildActiveAppsStripModel, buildManualOverrideSummary } from "./activeAppsModel";
import "./activeAppsStrip.css";

export interface ActiveAppsStripProps {
  coverageSnapshot?: CoverageSnapshot | null;
  protectionOn: boolean;
  killswitchFrozen?: boolean;
  compact?: boolean;
  state?: AppStateData | null;
  onOpenApps?: () => void;
  onResetOverrides?: () => Promise<void>;
  onRefreshState?: () => Promise<unknown>;
  onRetry?: () => void;
  onToast?: ShowToast;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

/**
 * Компактная полоса активных программ под `OverviewHeroV4` + 1-строчный баннер активного
 * принудительного пропуска (`session_allowed_providers` / `trusted_exceptions`) со сбросом в 1 клик.
 */
export function ActiveAppsStrip({
  coverageSnapshot,
  protectionOn,
  killswitchFrozen = false,
  compact = false,
  state,
  onOpenApps,
  onResetOverrides,
  onRefreshState,
  onRetry,
  onToast,
  getExplainProps,
}: ActiveAppsStripProps) {
  const [resetting, setResetting] = useState(false);

  const model = buildActiveAppsStripModel({
    coverageSnapshot,
    protectionOn,
    compact,
  });
  const overrideSummary = !killswitchFrozen ? buildManualOverrideSummary(state) : null;
  const forceAllowExplainProps = getExplainProps
    ? getExplainProps("forceAllow")
    : ({ "data-explain": "forceAllow" } as const);

  const handleResetOverride = async () => {
    if (resetting) return;
    setResetting(true);
    try {
      try {
        if (onResetOverrides) {
          await onResetOverrides();
        } else {
          await clearTrustedExceptions();
        }
      } catch (err) {
        onToast?.("Не удалось сбросить пропуск", humanizeErrorText(err), "warning");
        return;
      }

      onToast?.(
        "Принудительный пропуск сброшен",
        "Застава снова проверяет все запросы к ИИ.",
        "info",
      );

      if (!onResetOverrides) {
        try {
          await onRefreshState?.();
          onRetry?.();
        } catch (err) {
          onToast?.("Пропуск сброшен, но не удалось обновить состояние", humanizeErrorText(err), "warning");
        }
      }
    } finally {
      setResetting(false);
    }
  };

  return (
    <div className="za-active-wrap">
      <section
        className="za-active-strip"
        aria-label="Запущенные программы"
        data-testid="active-apps-strip"
      >
        {model.totalRunning === 0 ? (
          <div className="za-active-strip__empty-row">
            <span className="za-active-strip__empty">
              Сейчас запущенных ИИ-программ и терминалов нет
            </span>
            {onOpenApps && (
              <button
                type="button"
                className="za-app-pill za-app-pill--more"
                onClick={onOpenApps}
              >
                Программы
                <Icon name="chev" size={12} />
              </button>
            )}
          </div>
        ) : (
          <>
            <span className="za-active-strip__label">Запущено</span>
            {!protectionOn && (
              <span className="za-active-strip__off">Защита выкл.</span>
            )}
            <div className="za-active-strip__pills">
              {model.visible.map((item) => (
                <button
                  key={item.app.id}
                  type="button"
                  className={cx("za-app-pill", `za-app-pill--${item.tone}`)}
                  onClick={onOpenApps}
                  title={item.title}
                  aria-label={`${item.app.name} — ${item.statusLabel}`}
                  {...getActiveAppExplainProps(item.pillStatus, getExplainProps)}
                >
                  <span className="za-app-pill__dot" aria-hidden="true" />
                  <span className="za-app-pill__name">{item.app.name}</span>
                  {item.tone !== "neutral" && (
                    <Icon
                      name={item.tone === "ok" ? "check" : "alert"}
                      size={11}
                      className="za-app-pill__ic"
                    />
                  )}
                </button>
              ))}
              {model.overflowCount > 0 && (
                <button
                  type="button"
                  className="za-app-pill za-app-pill--more"
                  onClick={onOpenApps}
                  aria-label={`Ещё ${model.overflowCount} запущенных программ — открыть «Программы»`}
                  data-testid="active-apps-overflow"
                >
                  +{model.overflowCount}
                </button>
              )}
            </div>
          </>
        )}
      </section>

      {overrideSummary && (
        <div
          className="za-override-strip"
          role="status"
          data-testid="active-override-strip"
          {...forceAllowExplainProps}
        >
          <Icon name="alert" size={14} className="za-override-strip__ic" />
          <span className="za-override-strip__text">{overrideSummary.summaryText}</span>
          <Button
            size="sm"
            variant="secondary"
            disabled={resetting}
            onClick={() => void handleResetOverride()}
          >
            {resetting ? "Сбрасываем…" : "Сбросить"}
          </Button>
        </div>
      )}
    </div>
  );
}
