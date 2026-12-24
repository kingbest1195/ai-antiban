import { useEffect, useId, useState, type JSX } from "react";
import { Badge, Button, Card, Collapse, Icon, Row, Rows, Switch } from "../../ui";
import {
  DEFAULT_GEO_ASSETS_STATUS,
  DEFAULT_GEO_SOURCE_CONFIG,
  DEFAULT_TUNNEL_ROUTING_CONFIG,
  downloadGeoAssets,
  getGeoAssetsStatus,
  getRoutingRules,
  importLocalGeoAsset,
  importRoutingRules,
  saveRoutingRules,
  setGeoSource,
  validateCustomRoutingRule,
  validateGeoSourceConfig,
  type CustomRoutingRule,
  type GeoAssetsStatusDto,
  type GeoSourceConfig,
  type GeoSourcePreset,
  type ImportRoutingResultDto,
  type RoutingPresets,
  type RoutingRuleAction,
  type RoutingRuleType,
  type TunnelRoutingConfig,
} from "../../utils/api/tunnelRouting";
import { RoutingGeoSources } from "./RoutingGeoSources";
import { RoutingRuleAddForm } from "./RoutingRuleAddForm";
import {
  countActiveRules,
  createClientRuleId,
  filterCustomRules,
  getRuleActionMeta,
  getRuleTypeMeta,
  hasGeoCustomRules,
  isGeoAssetsReady,
  parseBulkRulePatterns,
  type RuleInputMode,
} from "./routingRulesHelpers";
import "./routingRules.css";

interface RoutingRulesSectionProps {
  isTunnelActive?: boolean;
  defaultOpen?: boolean;
  initialConfig?: TunnelRoutingConfig;
  initialGeoStatus?: GeoAssetsStatusDto;
}

/** Сворачиваемая карточка правил маршрутизации (v2box/Happ стиль, Decision A1). */
export function RoutingRulesSection({
  isTunnelActive = false,
  defaultOpen = false,
  initialConfig = DEFAULT_TUNNEL_ROUTING_CONFIG,
  initialGeoStatus = DEFAULT_GEO_ASSETS_STATUS,
}: RoutingRulesSectionProps): JSX.Element {
  const panelId = useId();
  const [open, setOpen] = useState(defaultOpen);
  const [config, setConfig] = useState<TunnelRoutingConfig>(initialConfig);
  const [geoStatus, setGeoStatus] = useState<GeoAssetsStatusDto>(initialGeoStatus);
  const [geoSourceState, setGeoSourceState] = useState<GeoSourceConfig>(
    initialConfig.geo_source ?? DEFAULT_GEO_SOURCE_CONFIG,
  );
  const [mode, setMode] = useState<RuleInputMode>("single");
  const [ruleType, setRuleType] = useState<RoutingRuleType>("domain_suffix");
  const [pattern, setPattern] = useState("");
  const [bulkText, setBulkText] = useState("");
  const [importText, setImportText] = useState("");
  const [importResult, setImportResult] = useState<ImportRoutingResultDto | null>(null);
  const [filterQuery, setFilterQuery] = useState("");
  const [confirmClearAll, setConfirmClearAll] = useState(false);
  const [action, setAction] = useState<RoutingRuleAction>("proxy");
  const [saving, setSaving] = useState(false);
  const [downloadingGeo, setDownloadingGeo] = useState(false);
  const [importingLocalGeo, setImportingLocalGeo] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [geoError, setGeoError] = useState<string | null>(null);
  const [geoPromptPending, setGeoPromptPending] = useState(false);
  const [appliedLive, setAppliedLive] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void Promise.all([
      getRoutingRules().catch(() => DEFAULT_TUNNEL_ROUTING_CONFIG),
      getGeoAssetsStatus().catch(() => DEFAULT_GEO_ASSETS_STATUS),
    ]).then(([loadedCfg, loadedGeo]) => {
      if (cancelled) return;
      setConfig(loadedCfg);
      setGeoStatus(loadedGeo);
      setGeoSourceState({
        preset: loadedCfg.geo_source?.preset ?? loadedGeo.preset ?? "metacubex",
        custom_geosite_url: loadedCfg.geo_source?.custom_geosite_url ?? loadedGeo.custom_geosite_url ?? null,
        custom_geoip_url: loadedCfg.geo_source?.custom_geoip_url ?? loadedGeo.custom_geoip_url ?? null,
      });
    });
    return () => { cancelled = true; };
  }, []);

  const persistConfig = async (nextConfig: TunnelRoutingConfig): Promise<boolean> => {
    setSaving(true);
    setError(null);
    try {
      const saved = await saveRoutingRules({ ...nextConfig, geo_source: geoSourceState });
      setConfig(saved);
      setAppliedLive(Boolean(isTunnelActive));
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : "Не удалось сохранить правила маршрутизации.");
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleTogglePreset = (key: keyof Pick<RoutingPresets, "ru_direct" | "social_proxy" | "ads_reject">) => {
    void persistConfig({
      ...config,
      presets: { ...config.presets, [key]: !config.presets[key], lan_direct: true },
    });
  };

  const handleAddSingle = () => {
    const validationError = validateCustomRoutingRule(ruleType, pattern);
    if (validationError) return setError(validationError);
    const trimmed = pattern.trim();
    if (config.custom_rules.some((r) => r.rule_type === ruleType && r.pattern.toLowerCase() === trimmed.toLowerCase())) {
      return setError(`Такое правило уже есть в списке: «${trimmed}».`);
    }
    const nextRule: CustomRoutingRule = { id: createClientRuleId(), enabled: true, rule_type: ruleType, pattern: trimmed, action };
    const isGeoRule = ruleType === "geo_site" || ruleType === "geo_ip";
    void persistConfig({ ...config, custom_rules: [...config.custom_rules, nextRule] }).then((ok) => {
      if (!ok) return;
      setPattern("");
      if (isGeoRule && !isGeoAssetsReady(geoStatus)) setGeoPromptPending(true);
    });
  };

  const handleAddBulk = () => {
    const parsed = parseBulkRulePatterns(ruleType, bulkText);
    if (parsed.error) return setError(parsed.error);
    const existingKeys = new Set(config.custom_rules.map((r) => `${r.rule_type}::${r.pattern.toLowerCase()}`));
    const additions: CustomRoutingRule[] = parsed.patterns
      .filter((item) => !existingKeys.has(`${ruleType}::${item.toLowerCase()}`))
      .map((item) => ({ id: createClientRuleId(), enabled: true, rule_type: ruleType, pattern: item, action }));
    if (additions.length === 0) return setError("Все строки из списка уже добавлены ранее.");
    const isGeoRule = ruleType === "geo_site" || ruleType === "geo_ip";
    void persistConfig({ ...config, custom_rules: [...config.custom_rules, ...additions] }).then((ok) => {
      if (!ok) return;
      setBulkText("");
      if (isGeoRule && !isGeoAssetsReady(geoStatus)) setGeoPromptPending(true);
    });
  };

  const handlePasteImport = async () => {
    setError(null);
    try {
      const clip = await navigator.clipboard?.readText();
      if (!clip) return setError("Буфер обмена пуст или недоступен.");
      setImportText(clip);
    } catch {
      setError("Не удалось прочитать буфер обмена — вставьте текст вручную.");
    }
  };

  const handleImportExternal = async () => {
    setSaving(true);
    setError(null);
    try {
      const res = await importRoutingRules(importText);
      setImportResult(res);
      setConfig(res.config);
      if (res.added > 0) {
        setImportText("");
        setAppliedLive(Boolean(isTunnelActive));
        if (hasGeoCustomRules(res.config.custom_rules) && !isGeoAssetsReady(geoStatus)) setGeoPromptPending(true);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Не удалось импортировать правила.");
    } finally {
      setSaving(false);
    }
  };

  const handlePresetChange = async (preset: GeoSourcePreset) => {
    const next: GeoSourceConfig = { ...geoSourceState, preset };
    setGeoSourceState(next);
    setGeoError(null);
    if (preset === "custom") return;
    try {
      setGeoStatus(await setGeoSource(next));
    } catch (e) {
      setGeoError(e instanceof Error ? e.message : "Не удалось сохранить источник Geo-баз.");
    }
  };

  const handleDownloadGeo = async () => {
    const check = validateGeoSourceConfig(geoSourceState);
    if (check.error) return setGeoError(check.error);
    setDownloadingGeo(true);
    setGeoError(null);
    try {
      setGeoStatus(await downloadGeoAssets(check.normalized));
      setGeoSourceState(check.normalized);
      setGeoPromptPending(false);
    } catch (e) {
      setGeoError(e instanceof Error ? e.message : "Не удалось скачать Geo-базы.");
    } finally {
      setDownloadingGeo(false);
    }
  };

  const handleImportLocalGeo = async (kind: "geosite" | "geoip", filePath: string): Promise<boolean> => {
    setImportingLocalGeo(true);
    setGeoError(null);
    try {
      const nextStatus = await importLocalGeoAsset(kind, filePath);
      setGeoStatus(nextStatus);
      if (isGeoAssetsReady(nextStatus)) setGeoPromptPending(false);
      return true;
    } catch (e) {
      setGeoError(e instanceof Error ? e.message : "Не удалось импортировать локальный файл .dat.");
      return false;
    } finally {
      setImportingLocalGeo(false);
    }
  };

  const { presetsCount, customCount } = countActiveRules(config);
  const geoReady = isGeoAssetsReady(geoStatus);
  const showMissingGeoNotice = !geoReady && (geoPromptPending || hasGeoCustomRules(config.custom_rules));
  const showFilterBar = config.custom_rules.length > 5;
  const visibleRules = showFilterBar ? filterCustomRules(config.custom_rules, filterQuery) : config.custom_rules;

  return (
    <Card className="zr-card" data-testid="routing-rules-section">
      <button
        type="button"
        className="zr-head"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((prev) => !prev)}
        data-explain="Настроить готовые пресеты и свои правила маршрутизации по доменам, IP и geo-базам"
        data-testid="routing-rules-toggle"
      >
        <span className="zs-row__icon"><Icon name="globe" /></span>
        <span className="zr-head__text">
          <span className="zr-head__title">Правила маршрутизации</span>
          <span className="zr-head__sub">Пресеты и свои домены, IP или geo-базы — как в v2box</span>
        </span>
        <span className="zr-head__trail">
          <Badge tone="neutral" data-testid="routing-rules-count-pill">{`Пресеты: ${presetsCount} · Свои: ${customCount}`}</Badge>
          <Icon name="chev" size={16} className="zr-head__chev" />
        </span>
      </button>

      <Collapse open={open} id={panelId}>
        <div className="zr-body" data-testid="routing-rules-body">
          {isTunnelActive && (
            <p className="zr-live-status" role="status" data-testid="routing-live-status">
              <Icon name="check" size={14} />
              <span>
                {saving ? "Применяем правила к активному подключению…" : appliedLive ? "Правила применены к активному подключению" : "Подключение активно — изменения применяются сразу"}
              </span>
            </p>
          )}

          <div className="zr-block">
            <span className="zs-overline">Готовые пресеты</span>
            <Rows className="zr-presets-rows">
              <Row
                title="РФ-сайты, банки и Госуслуги → Напрямую"
                sub="Российские домены и локальные сервисы не замедляются и идут мимо сервера"
                trail={<Switch checked={config.presets.ru_direct} disabled={saving} onChange={() => handleTogglePreset("ru_direct")} aria-label="РФ-сайты, банки и Госуслуги напрямую" data-explain="Отправлять российские сайты, банки и Госуслуги напрямую без прокси" data-testid="routing-preset-ru-direct" />}
              />
              <Row
                title="Соцсети, YouTube и Threads → Через сервер"
                sub="Популярные видеохостинги и соцсети открываются через выбранный сервер"
                trail={<Switch checked={config.presets.social_proxy} disabled={saving} onChange={() => handleTogglePreset("social_proxy")} aria-label="Соцсети, YouTube и Threads через сервер" data-explain="Направлять YouTube, Threads и соцсети через сервер" data-testid="routing-preset-social-proxy" />}
              />
              <Row
                title="Реклама и трекеры → Блокировать"
                sub="Отсекает известные рекламные и аналитические домены на уровне маршрутизации"
                trail={<Switch checked={config.presets.ads_reject} disabled={saving} onChange={() => handleTogglePreset("ads_reject")} aria-label="Реклама и трекеры блокировать" data-explain="Блокировать рекламные сети и трекеры встроенным правилом" data-testid="routing-preset-ads-reject" />}
              />
            </Rows>
            <div className="zr-passive-note" data-explain="Локальная сеть (localhost, 192.168.x.x) и ИИ-сервисы защищены системными правилами и не отключаются" data-testid="routing-passive-note">
              <Icon name="lock" size={14} />
              <span>Локальная сеть (LAN) всегда напрямую · ИИ-сервисы всегда под защитой Заставы</span>
            </div>
          </div>

          <div className="zr-block">
            <RoutingRuleAddForm
              mode={mode}
              ruleType={ruleType}
              pattern={pattern}
              bulkText={bulkText}
              importText={importText}
              action={action}
              busy={saving}
              error={error}
              importResult={importResult}
              geoReady={geoReady}
              onModeChange={(next) => { setMode(next); setError(null); }}
              onRuleTypeChange={(next) => { setRuleType(next); setError(null); }}
              onPatternChange={(next) => { setPattern(next); if (error) setError(null); }}
              onBulkTextChange={(next) => { setBulkText(next); if (error) setError(null); }}
              onImportTextChange={(next) => { setImportText(next); if (error) setError(null); }}
              onActionChange={setAction}
              onSubmitSingle={handleAddSingle}
              onSubmitBulk={handleAddBulk}
              onPasteImport={() => void handlePasteImport()}
              onSubmitImport={() => void handleImportExternal()}
            />

            {showFilterBar && (
              <div className="zr-filter-bar" data-testid="routing-rules-filter-bar">
                <input
                  type="search"
                  aria-label="Поиск по правилам"
                  className="zs-input zr-filter-input"
                  value={filterQuery}
                  placeholder="Поиск по домену или группе..."
                  onChange={(e) => setFilterQuery(e.target.value)}
                  data-testid="routing-rules-search"
                />
                {!confirmClearAll ? (
                  <Button size="md" variant="quiet" className="zr-clear-btn" disabled={saving} onClick={() => setConfirmClearAll(true)} data-explain="Удалить все пользовательские правила маршрутизации" data-testid="routing-rules-clear-btn">
                    Очистить все
                  </Button>
                ) : (
                  <span className="zr-clear-confirm" data-testid="routing-rules-clear-confirm">
                    <Button
                      size="md"
                      variant="danger-solid"
                      className="zr-clear-btn"
                      disabled={saving}
                      onClick={() => void persistConfig({ ...config, custom_rules: [] }).then((ok) => { if (ok) { setConfirmClearAll(false); setFilterQuery(""); } })}
                      data-testid="routing-rules-clear-confirm-btn"
                    >
                      {`Удалить (${config.custom_rules.length})`}
                    </Button>
                    <Button size="md" variant="quiet" className="zr-clear-btn" disabled={saving} onClick={() => setConfirmClearAll(false)} data-testid="routing-rules-clear-cancel-btn">
                      Отмена
                    </Button>
                  </span>
                )}
              </div>
            )}

            {config.custom_rules.length === 0 ? (
              <p className="zr-empty" data-testid="routing-rules-empty">
                Своих правил пока нет — добавьте домен, IP, порт или импортируйте из Happ / v2box.
              </p>
            ) : visibleRules.length === 0 ? (
              <p className="zr-empty" data-testid="routing-rules-filter-empty">По запросу правила не найдены.</p>
            ) : (
              <ul className="zr-rules-list zr-list" data-testid="routing-rules-list">
                {visibleRules.map((rule) => {
                  const typeMeta = getRuleTypeMeta(rule.rule_type);
                  const actionMeta = getRuleActionMeta(rule.action);
                  return (
                    <li key={rule.id} className={`zr-rule-row${rule.enabled ? "" : " zr-rule-row--off"}`} data-testid={`routing-rule-item-${rule.id}`}>
                      <Switch
                        checked={rule.enabled}
                        disabled={saving}
                        onChange={() => void persistConfig({ ...config, custom_rules: config.custom_rules.map((r) => (r.id === rule.id ? { ...r, enabled: !r.enabled } : r)) })}
                        aria-label={`Включить правило ${rule.pattern}`}
                        data-explain="Включить или временно отключить это правило"
                      />
                      <Badge tone="neutral" className="zr-rule-row__type">{typeMeta.shortTag}</Badge>
                      <span className="zs-mono zr-rule-row__pattern">{rule.pattern}</span>
                      {rule.remark && (
                        <span className="zr-rule-row__remark" title={rule.remark} data-testid="routing-rule-remark">
                          {rule.remark}
                        </span>
                      )}
                      <span className="zr-rule-row__trail">
                        <Badge tone={actionMeta.tone}>{actionMeta.label}</Badge>
                        <Button
                          iconOnly
                          icon="x"
                          size="sm"
                          variant="quiet"
                          disabled={saving}
                          onClick={() => void persistConfig({ ...config, custom_rules: config.custom_rules.filter((r) => r.id !== rule.id) })}
                          aria-label={`Удалить правило ${rule.pattern}`}
                          data-explain="Удалить правило из списка"
                          data-testid={`routing-rule-delete-${rule.id}`}
                        />
                      </span>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          <RoutingGeoSources
            geoStatus={geoStatus}
            geoSource={geoSourceState}
            busy={saving}
            downloadingGeo={downloadingGeo}
            importingLocalGeo={importingLocalGeo}
            showMissingGeoNotice={showMissingGeoNotice}
            geoError={geoError}
            onPresetChange={(p) => void handlePresetChange(p)}
            onCustomUrlChange={(kind, value) => {
              setGeoError(null);
              setGeoSourceState((prev) => ({
                ...prev,
                custom_geosite_url: kind === "geosite" ? value : prev.custom_geosite_url,
                custom_geoip_url: kind === "geoip" ? value : prev.custom_geoip_url,
              }));
            }}
            onDownloadGeo={() => void handleDownloadGeo()}
            onImportLocal={handleImportLocalGeo}
          />
        </div>
      </Collapse>
    </Card>
  );
}
