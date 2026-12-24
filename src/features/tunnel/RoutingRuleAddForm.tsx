import { Button } from "../../ui";
import type {
  ImportRoutingResultDto,
  RoutingRuleAction,
  RoutingRuleType,
} from "../../utils/api/tunnelRouting";
import {
  formatImportSummary,
  RULE_ACTION_OPTIONS,
  RULE_TYPE_OPTIONS,
  getRuleTypeMeta,
  type RuleInputMode,
} from "./routingRulesHelpers";

export interface RoutingRuleAddFormProps {
  mode: RuleInputMode;
  ruleType: RoutingRuleType;
  pattern: string;
  bulkText: string;
  importText?: string;
  action: RoutingRuleAction;
  busy: boolean;
  error: string | null;
  importResult?: ImportRoutingResultDto | null;
  geoReady?: boolean;
  onModeChange: (next: RuleInputMode) => void;
  onRuleTypeChange: (next: RoutingRuleType) => void;
  onPatternChange: (next: string) => void;
  onBulkTextChange: (next: string) => void;
  onImportTextChange?: (next: string) => void;
  onActionChange: (next: RoutingRuleAction) => void;
  onSubmitSingle: () => void;
  onSubmitBulk: () => void;
  onPasteImport?: () => void;
  onSubmitImport?: () => void;
}

/** Форма добавления правил: одиночное правило, список или импорт Happ / v2box. */
export function RoutingRuleAddForm({
  mode,
  ruleType,
  pattern,
  bulkText,
  importText = "",
  action,
  busy,
  error,
  importResult = null,
  geoReady = false,
  onModeChange,
  onRuleTypeChange,
  onPatternChange,
  onBulkTextChange,
  onImportTextChange,
  onActionChange,
  onSubmitSingle,
  onSubmitBulk,
  onPasteImport,
  onSubmitImport,
}: RoutingRuleAddFormProps) {
  const typeMeta = getRuleTypeMeta(ruleType);
  const importedHasGeo = Boolean(
    importResult?.config.custom_rules.some(
      (r) => r.rule_type === "geo_site" || r.rule_type === "geo_ip",
    ),
  );

  return (
    <div className="zr-add-wrap">
      <div className="zr-block-head">
        <span className="zs-overline">Свои правила</span>
        <div
          className="zr-mode-pill"
          role="radiogroup"
          aria-label="Режим добавления правил"
        >
          <button
            type="button"
            role="radio"
            aria-checked={mode === "single"}
            className="zr-mode-pill__btn"
            onClick={() => onModeChange("single")}
            data-explain="Добавить одно правило с типом, шаблоном и действием"
            data-testid="routing-mode-single"
          >
            Одно правило
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={mode === "bulk"}
            className="zr-mode-pill__btn"
            onClick={() => onModeChange("bulk")}
            data-explain="Вставить сразу список доменов или IP по одному на строку"
            data-testid="routing-mode-bulk"
          >
            Списком
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={mode === "import"}
            className="zr-mode-pill__btn"
            onClick={() => onModeChange("import")}
            data-explain="Импортировать набор правил из Happ JSON или ссылки v2box://"
            data-testid="routing-mode-import"
          >
            Happ / v2box
          </button>
        </div>
      </div>

      {mode === "single" && (
        <div className="zr-single-row" data-testid="routing-single-form">
          <select
            aria-label="Тип правила"
            className="zs-input zr-select zr-select--type"
            value={ruleType}
            disabled={busy}
            onChange={(e) => onRuleTypeChange(e.target.value as RoutingRuleType)}
            data-explain="Что проверяем: домен, regex, порт, IP, geo-категорию или программу"
            data-testid="routing-rule-type"
          >
            {RULE_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <input
            type="text"
            aria-label="Шаблон правила"
            className="zs-input zr-pattern-input"
            value={pattern}
            disabled={busy}
            placeholder={typeMeta.placeholder}
            aria-invalid={Boolean(error) || undefined}
            onChange={(e) => onPatternChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
                e.preventDefault();
                onSubmitSingle();
              }
            }}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            data-testid="routing-rule-pattern"
          />

          <select
            aria-label="Действие для правила"
            className="zs-input zr-select zr-select--action"
            value={action}
            disabled={busy}
            onChange={(e) => onActionChange(e.target.value as RoutingRuleAction)}
            data-explain="Куда направлять трафик: напрямую, через сервер или блокировать"
            data-testid="routing-rule-action"
          >
            {RULE_ACTION_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <Button
            variant="primary"
            className="zr-add-btn"
            disabled={busy}
            onClick={onSubmitSingle}
            data-explain="Сохранить правило маршрутизации в конфигурацию"
            data-testid="routing-rule-add-btn"
          >
            Добавить
          </Button>
        </div>
      )}

      {mode === "bulk" && (
        <div className="zr-bulk-box" data-testid="routing-bulk-form">
          <div className="zr-bulk-controls">
            <select
              aria-label="Тип правил списка"
              className="zs-input zr-select zr-select--type"
              value={ruleType}
              disabled={busy}
              onChange={(e) => onRuleTypeChange(e.target.value as RoutingRuleType)}
              data-explain="Общий тип для всех строк вставленного списка"
              data-testid="routing-bulk-type"
            >
              {RULE_TYPE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              aria-label="Действие для списка"
              className="zs-input zr-select zr-select--action"
              value={action}
              disabled={busy}
              onChange={(e) => onActionChange(e.target.value as RoutingRuleAction)}
              data-explain="Действие для всех добавляемых строк"
              data-testid="routing-bulk-action"
            >
              {RULE_ACTION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <textarea
            aria-label="Список правил (по одному на строку)"
            className="zs-input zr-textarea"
            value={bulkText}
            disabled={busy}
            rows={4}
            placeholder={`${typeMeta.placeholder}\nПо одному шаблону на строку`}
            aria-invalid={Boolean(error) || undefined}
            onChange={(e) => onBulkTextChange(e.target.value)}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            data-testid="routing-bulk-textarea"
          />

          <div className="zr-bulk-foot">
            <span className="zr-bulk-hint">Пустые строки и повторы пропускаются автоматически</span>
            <Button
              variant="primary"
              className="zr-add-btn"
              disabled={busy}
              onClick={onSubmitBulk}
              data-explain="Проверить и добавить все строки списка за один раз"
              data-testid="routing-bulk-add-btn"
            >
              Добавить списком
            </Button>
          </div>
        </div>
      )}

      {mode === "import" && (
        <div className="zr-bulk-box" data-testid="routing-import-form">
          <textarea
            aria-label="JSON правил Happ / Xray или ссылка v2box://"
            className="zs-input zr-textarea"
            value={importText}
            disabled={busy}
            rows={4}
            placeholder="Вставьте JSON правил (Happ / Xray) или ссылку v2box://routes?multi=..."
            aria-invalid={Boolean(error) || undefined}
            onChange={(e) => onImportTextChange?.(e.target.value)}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            data-testid="routing-import-textarea"
          />

          <div className="zr-import-foot">
            <Button
              size="md"
              variant="secondary"
              className="zr-add-btn"
              disabled={busy}
              onClick={onPasteImport}
              data-explain="Вставить правила из буфера обмена"
              data-testid="routing-import-paste-btn"
            >
              Вставить
            </Button>
            <Button
              size="md"
              variant="primary"
              className="zr-add-btn"
              disabled={busy}
              onClick={onSubmitImport}
              data-explain="Разобрать JSON или v2box:// ссылку и добавить правила"
              data-testid="routing-import-submit-btn"
            >
              Импортировать
            </Button>
          </div>

          {importResult && (
            <div className="zr-import-status" role="status" data-testid="routing-import-result">
              <p className="zr-import-summary">{formatImportSummary(importResult)}</p>
              {(importResult.warnings.length > 0 || (importedHasGeo && !geoReady)) && (
                <p className="zr-import-warn" data-testid="routing-import-warnings">
                  {importResult.warnings.slice(0, 2).join(" ")}
                  {importResult.warnings.length > 2
                    ? ` (+ ещё ${importResult.warnings.length - 2})`
                    : ""}
                  {importedHasGeo && !geoReady
                    ? " Для правил GeoSite / GeoIP скачайте Geo-базы ниже."
                    : ""}
                </p>
              )}
            </div>
          )}
        </div>
      )}

      {error && (
        <p className="zr-error" role="alert" data-testid="routing-rule-error">
          {error}
        </p>
      )}
    </div>
  );
}
