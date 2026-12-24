import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it } from "vitest";
import {
  DEFAULT_GEO_ASSETS_STATUS,
  downloadGeoAssets,
  getGeoAssetsStatus,
  getRoutingRules,
  importLocalGeoAsset,
  importRoutingRules,
  resetMockTunnelRoutingState,
  saveRoutingRules,
  setGeoSource,
  validateCustomRoutingRule,
  validateGeoSourceConfig,
  type CustomRoutingRule,
} from "../../utils/api/tunnelRouting";
import { RoutingGeoSources } from "./RoutingGeoSources";
import { RoutingRuleAddForm } from "./RoutingRuleAddForm";
import { RoutingRulesSection } from "./RoutingRulesSection";
import {
  countActiveRules,
  filterCustomRules,
  formatGeoSizeMb,
  formatGeoStatusSummary,
  parseBulkRulePatterns,
} from "./routingRulesHelpers";

describe("tunnelRouting API & RoutingRulesSection", () => {
  beforeEach(() => {
    resetMockTunnelRoutingState();
  });

  it("renders collapsed by default with title, subtitle, and active count pill", () => {
    const html = renderToStaticMarkup(createElement(RoutingRulesSection, { isTunnelActive: false }));

    expect(html).toContain("Правила маршрутизации");
    expect(html).toContain("Пресеты и свои домены, IP или geo-базы — как в v2box");
    expect(html).toContain("Пресеты: 1 · Свои: 0");
    expect(html).toContain('aria-expanded="false"');
    expect(html).toContain("Локальная сеть (LAN) всегда напрямую · ИИ-сервисы всегда под защитой Заставы");
    expect(html).toContain("Geo-базы не загружены — нужны только для правил GeoSite / GeoIP");
    expect(html).toContain("Скачать / Обновить");
    expect(html).toContain("Загрузить .dat");
  });

  it("renders expanded state with active tunnel notice, presets, 3-way mode pill, and new rule types", () => {
    const html = renderToStaticMarkup(
      createElement(RoutingRulesSection, { isTunnelActive: true, defaultOpen: true }),
    );

    expect(html).toContain('aria-expanded="true"');
    expect(html).toContain("Подключение активно — изменения применяются сразу");
    expect(html).toContain("РФ-сайты, банки и Госуслуги → Напрямую");
    expect(html).toContain("Соцсети, YouTube и Threads → Через сервер");
    expect(html).toContain("Реклама и трекеры → Блокировать");
    expect(html).toContain("Одно правило");
    expect(html).toContain("Списком");
    expect(html).toContain("Happ / v2box");
    expect(html).toContain("Regex домена");
    expect(html).toContain("Порт (UDP/TCP)");
    expect(html).toContain("Источник Geo-баз");
    expect(html).toContain("MetaCubeX/meta-rules-dat (по умолчанию)");
    expect(html).toContain("runetfreedom/russia-v2ray-rules-dat (РФ)");
    expect(html).toContain("Chocolate4U/Iran-v2ray-rules");
    expect(html).toContain("Свои ссылки (URL)");
  });

  it("renders bulk and Happ/v2box import modes cleanly", () => {
    const bulkHtml = renderToStaticMarkup(
      createElement(RoutingRuleAddForm, {
        mode: "bulk",
        ruleType: "ip_cidr",
        pattern: "",
        bulkText: "1.2.3.0/24",
        action: "direct",
        busy: false,
        error: "Укажите маску подсети",
        onModeChange: () => {},
        onRuleTypeChange: () => {},
        onPatternChange: () => {},
        onBulkTextChange: () => {},
        onActionChange: () => {},
        onSubmitSingle: () => {},
        onSubmitBulk: () => {},
      }),
    );

    expect(bulkHtml).toContain("Добавить списком");
    expect(bulkHtml).toContain("1.2.3.0/24");
    expect(bulkHtml).toContain('role="alert"');

    const importHtml = renderToStaticMarkup(
      createElement(RoutingRuleAddForm, {
        mode: "import",
        ruleType: "domain_suffix",
        pattern: "",
        bulkText: "",
        importText: "v2box://routes?multi=W10=",
        action: "proxy",
        busy: false,
        error: null,
        geoReady: false,
        importResult: {
          added: 12,
          skipped_duplicates: 2,
          skipped_unsupported: 1,
          warnings: ["Категория преобразована"],
          config: {
            presets: { ru_direct: true, social_proxy: false, ads_reject: false, lan_direct: true },
            custom_rules: [
              { id: "r1", enabled: true, rule_type: "geo_site", pattern: "ir", action: "direct" },
            ],
          },
        },
        onModeChange: () => {},
        onRuleTypeChange: () => {},
        onPatternChange: () => {},
        onBulkTextChange: () => {},
        onActionChange: () => {},
        onSubmitSingle: () => {},
        onSubmitBulk: () => {},
      }),
    );

    expect(importHtml).toContain("routing-import-form");
    expect(importHtml).toContain("Вставить");
    expect(importHtml).toContain("Импортировать");
    expect(importHtml).toContain("Добавлено: 12 · Дублей: 2 · Пропущено: 1");
    expect(importHtml).toContain("Для правил GeoSite / GeoIP скачайте Geo-базы ниже.");
  });

  it("renders Geo-DB custom URL inputs and inline local .dat import row", () => {
    const html = renderToStaticMarkup(
      createElement(RoutingGeoSources, {
        geoStatus: {
          ...DEFAULT_GEO_ASSETS_STATUS,
          geosite_installed: true,
          geosite_size_bytes: 4_613_734,
        },
        geoSource: {
          preset: "custom",
          custom_geosite_url: "https://example.com/geosite.dat",
          custom_geoip_url: "https://example.com/geoip.dat",
        },
        busy: false,
        downloadingGeo: false,
        importingLocalGeo: false,
        showMissingGeoNotice: true,
        geoError: null,
        defaultLocalImportOpen: true,
        onPresetChange: () => {},
        onCustomUrlChange: () => {},
        onDownloadGeo: () => {},
        onImportLocal: async () => true,
      }),
    );

    expect(html).toContain("routing-geo-custom-urls");
    expect(html).toContain("https://example.com/geosite.dat");
    expect(html).toContain("https://example.com/geoip.dat");
    expect(html).toContain("routing-geo-local-row");
    expect(html).toContain("geosite.dat");
    expect(html).toContain("geoip.dat");
    expect(html).toContain("Импортировать");
    expect(html).toContain("Geo-базы частично · geosite.dat (4.4 МБ) · geoip.dat — нет");
  });

  it("renders filter/clear bar and remark pills when custom_rules.length > 5", () => {
    const rules: CustomRoutingRule[] = Array.from({ length: 6 }, (_, i) => ({
      id: `r-${i + 1}`,
      enabled: true,
      rule_type: "domain_suffix",
      pattern: `site${i + 1}.example.com`,
      action: "proxy",
      remark: i === 0 ? "Рабочий домен" : null,
    }));

    expect(filterCustomRules(rules, "Рабочий")).toHaveLength(1);
    expect(filterCustomRules(rules, "site4")).toHaveLength(1);
    expect(filterCustomRules(rules, "none")).toHaveLength(0);

    const emptyHtml = renderToStaticMarkup(
      createElement(RoutingRulesSection, { isTunnelActive: false, defaultOpen: true }),
    );
    expect(emptyHtml).not.toContain("routing-rules-filter-bar");

    const fullHtml = renderToStaticMarkup(
      createElement(RoutingRulesSection, {
        isTunnelActive: false,
        defaultOpen: true,
        initialConfig: {
          presets: { ru_direct: true, social_proxy: false, ads_reject: false, lan_direct: true },
          custom_rules: rules,
        },
      }),
    );
    expect(fullHtml).toContain("routing-rules-filter-bar");
    expect(fullHtml).toContain("Поиск по домену или группе...");
    expect(fullHtml).toContain("Очистить все");
    expect(fullHtml).toContain("zr-list");
    expect(fullHtml).toContain("routing-rule-remark");
    expect(fullHtml).toContain("Рабочий домен");
  });

  it("validates domain_regex, network_port, and GeoSourceConfig identically to Rust schema_v50", () => {
    expect(validateCustomRoutingRule("domain_suffix", "example.com")).toBeNull();
    expect(validateCustomRoutingRule("domain", "api.example.com")).toBeNull();
    expect(validateCustomRoutingRule("domain_keyword", "openai")).toBeNull();
    expect(validateCustomRoutingRule("domain_regex", "\\.ir$")).toBeNull();
    expect(validateCustomRoutingRule("domain_regex", "^(foo|bar)\\.ru$")).toBeNull();
    expect(validateCustomRoutingRule("network_port", "udp:443")).toBeNull();
    expect(validateCustomRoutingRule("network_port", "any:1000-2000")).toBeNull();
    expect(validateCustomRoutingRule("ip_cidr", "192.0.2.0/24")).toBeNull();
    expect(validateCustomRoutingRule("ip_cidr", "2001:db8::/32")).toBeNull();
    expect(validateCustomRoutingRule("geo_site", "category-ru")).toBeNull();
    expect(validateCustomRoutingRule("geo_ip", "RU")).toBeNull();
    expect(validateCustomRoutingRule("process_name", "Telegram.exe")).toBeNull();

    expect(validateCustomRoutingRule("domain_regex", "[unclosed")).not.toBeNull();
    expect(validateCustomRoutingRule("domain_regex", "bad,regex")).not.toBeNull();
    expect(validateCustomRoutingRule("network_port", "icmp:443")).not.toBeNull();
    expect(validateCustomRoutingRule("network_port", "udp:0")).not.toBeNull();
    expect(validateCustomRoutingRule("network_port", "tcp:2000-1000")).not.toBeNull();
    expect(validateCustomRoutingRule("domain_suffix", "bad.com,DIRECT")).not.toBeNull();

    expect(validateGeoSourceConfig({ preset: "runetfreedom" }).error).toBeNull();
    expect(validateGeoSourceConfig({ preset: "custom" }).error).not.toBeNull();
    expect(
      validateGeoSourceConfig({
        preset: "custom",
        custom_geosite_url: "http://insecure.example.com/geosite.dat",
      }).error,
    ).not.toBeNull();
    expect(
      validateGeoSourceConfig({
        preset: "custom",
        custom_geosite_url: "https://mirror.example.com/geosite.dat",
      }).error,
    ).toBeNull();
  });

  it("parses bulk lines, deduplicates, and reports exact invalid line number", () => {
    const ok = parseBulkRulePatterns("domain_suffix", "example.com\n\nEXAMPLE.COM\napi.test.org\n");
    expect(ok.error).toBeNull();
    expect(ok.patterns).toEqual(["example.com", "api.test.org"]);

    const bad = parseBulkRulePatterns("ip_cidr", "10.0.0.0/8\nnot-a-cidr\n");
    expect(bad.error).toContain("Строка 2:");
  });

  it("persists routing config, geo sources, local .dat, and Happ/v2box imports in mock mode", async () => {
    const initial = await getRoutingRules();
    expect(initial.presets.ru_direct).toBe(true);
    expect(initial.custom_rules).toEqual([]);

    const saved = await saveRoutingRules({
      presets: { ru_direct: true, social_proxy: true, ads_reject: false, lan_direct: false },
      custom_rules: [
        {
          id: "",
          enabled: true,
          rule_type: "geo_site",
          pattern: " category-ru ",
          action: "direct",
          remark: "  РФ  ",
        },
      ],
    });
    expect(saved.presets.lan_direct).toBe(true);
    expect(saved.custom_rules[0].remark).toBe("РФ");
    expect(countActiveRules(saved)).toEqual({ presetsCount: 2, customCount: 1 });

    const geo0 = await getGeoAssetsStatus();
    expect(geo0).toEqual(DEFAULT_GEO_ASSETS_STATUS);

    const geoSrc = await setGeoSource({ preset: "iran" });
    expect(geoSrc.preset).toBe("iran");

    const geoLocal = await importLocalGeoAsset("geosite", "/tmp/geosite.dat");
    expect(geoLocal.geosite_installed).toBe(true);
    expect(geoLocal.geoip_installed).toBe(false);

    const geo1 = await downloadGeoAssets();
    expect(geo1.geosite_installed).toBe(true);
    expect(geo1.geoip_installed).toBe(true);
    expect(formatGeoSizeMb(geo1.geosite_size_bytes)).toBe("11.9 МБ");
    expect(formatGeoSizeMb(geo1.geoip_size_bytes)).toBe("4.6 МБ");
    expect(formatGeoStatusSummary(geo1)).toContain("Geo-базы установлены");

    const happJson = JSON.stringify([
      {
        outboundTag: "direct",
        domain: ["geosite:category-ru", "regexp:\\.ir$", "full:api.example.com"],
        ip: ["geoip:ir"],
        network: "udp",
        port: "443",
        remarks: "Iran + QUIC",
      },
    ]);
    const importedJson = await importRoutingRules(happJson);
    expect(importedJson.added).toBe(4); // category-ru already exists so 1 dup + 4 added
    expect(importedJson.skipped_duplicates).toBe(1);
    expect(importedJson.config.custom_rules.some((r) => r.rule_type === "domain_regex")).toBe(true);
    expect(importedJson.config.custom_rules.some((r) => r.rule_type === "network_port")).toBe(true);

    const v2boxPayload = btoa(JSON.stringify([{ outboundTag: "proxy", domain: ["domain:threads.net"], remarks: "Social" }]));
    const importedUri = await importRoutingRules(`v2box://routes?multi=${encodeURIComponent(v2boxPayload)}`);
    expect(importedUri.added).toBe(1);
    const lastRule = importedUri.config.custom_rules[importedUri.config.custom_rules.length - 1];
    expect(lastRule?.pattern).toBe("threads.net");
    expect(lastRule?.remark).toBe("Social");
  });
});
