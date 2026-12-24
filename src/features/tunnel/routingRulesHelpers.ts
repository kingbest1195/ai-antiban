import type {
  CustomRoutingRule,
  GeoAssetsStatusDto,
  GeoSourcePreset,
  ImportRoutingResultDto,
  RoutingRuleAction,
  RoutingRuleType,
  TunnelRoutingConfig,
} from "../../utils/api/tunnelRouting";
import { validateCustomRoutingRule } from "../../utils/api/tunnelRouting";
import type { BadgeTone } from "../../ui";

export type RuleInputMode = "single" | "bulk" | "import";

export interface RuleTypeMeta {
  value: RoutingRuleType;
  label: string;
  shortTag: string;
  placeholder: string;
}

export const RULE_TYPE_OPTIONS: readonly RuleTypeMeta[] = [
  {
    value: "domain_suffix",
    label: "Домен и поддомены",
    shortTag: "Домен",
    placeholder: "example.com",
  },
  {
    value: "domain",
    label: "Точный домен",
    shortTag: "Точный",
    placeholder: "api.example.com",
  },
  {
    value: "domain_keyword",
    label: "Ключевое слово",
    shortTag: "Слово",
    placeholder: "openai",
  },
  {
    value: "domain_regex",
    label: "Regex домена",
    shortTag: "Regex",
    placeholder: "\\.ir$",
  },
  {
    value: "ip_cidr",
    label: "IP / подсеть",
    shortTag: "IP",
    placeholder: "1.2.3.0/24",
  },
  {
    value: "network_port",
    label: "Порт (UDP/TCP)",
    shortTag: "Порт",
    placeholder: "udp:443",
  },
  {
    value: "geo_site",
    label: "GeoSite",
    shortTag: "GeoSite",
    placeholder: "category-ru",
  },
  {
    value: "geo_ip",
    label: "GeoIP",
    shortTag: "GeoIP",
    placeholder: "RU",
  },
  {
    value: "process_name",
    label: "Программа",
    shortTag: "Программа",
    placeholder: "Telegram.exe",
  },
] as const;

export interface RuleActionMeta {
  value: RoutingRuleAction;
  label: string;
  tone: BadgeTone;
}

export const RULE_ACTION_OPTIONS: readonly RuleActionMeta[] = [
  { value: "direct", label: "Напрямую", tone: "neutral" },
  { value: "proxy", label: "Через сервер", tone: "ok" },
  { value: "reject", label: "Блокировать", tone: "danger" },
] as const;

export interface GeoSourceOption {
  value: GeoSourcePreset;
  label: string;
}

export const GEO_SOURCE_OPTIONS: readonly GeoSourceOption[] = [
  { value: "metacubex", label: "MetaCubeX/meta-rules-dat (по умолчанию)" },
  { value: "runetfreedom", label: "runetfreedom/russia-v2ray-rules-dat (РФ)" },
  { value: "loyalsoldier", label: "Loyalsoldier/v2ray-rules-dat" },
  { value: "v2fly", label: "v2fly/domain-list-community" },
  { value: "iran", label: "Chocolate4U/Iran-v2ray-rules" },
  { value: "custom", label: "Свои ссылки (URL)" },
] as const;

export function getRuleTypeMeta(ruleType: RoutingRuleType): RuleTypeMeta {
  return RULE_TYPE_OPTIONS.find((opt) => opt.value === ruleType) ?? RULE_TYPE_OPTIONS[0];
}

export function getRuleActionMeta(action: RoutingRuleAction): RuleActionMeta {
  return RULE_ACTION_OPTIONS.find((opt) => opt.value === action) ?? RULE_ACTION_OPTIONS[1];
}

export function countActiveRules(config: TunnelRoutingConfig): {
  presetsCount: number;
  customCount: number;
} {
  const presetsCount =
    Number(config.presets.ru_direct) +
    Number(config.presets.social_proxy) +
    Number(config.presets.ads_reject);
  const customCount = config.custom_rules.filter((r) => r.enabled).length;
  return { presetsCount, customCount };
}

export function hasGeoCustomRules(rules: readonly CustomRoutingRule[]): boolean {
  return rules.some(
    (r) => r.enabled && (r.rule_type === "geo_site" || r.rule_type === "geo_ip"),
  );
}

export function isGeoAssetsReady(status: GeoAssetsStatusDto | null): boolean {
  return Boolean(status?.geosite_installed && status?.geoip_installed);
}

export function formatGeoSizeMb(bytes: number | null | undefined): string {
  if (!bytes || bytes <= 0) return "—";
  const mb = bytes / (1024 * 1024);
  return `${mb.toFixed(1)} МБ`;
}

export function formatGeoStatusSummary(status: GeoAssetsStatusDto): string {
  if (status.geosite_installed && status.geoip_installed) {
    return `Geo-базы установлены · geosite.dat (${formatGeoSizeMb(status.geosite_size_bytes)}) · geoip.dat (${formatGeoSizeMb(status.geoip_size_bytes)})`;
  }
  if (status.geosite_installed || status.geoip_installed) {
    const geositeLabel = status.geosite_installed
      ? `geosite.dat (${formatGeoSizeMb(status.geosite_size_bytes)})`
      : "geosite.dat — нет";
    const geoipLabel = status.geoip_installed
      ? `geoip.dat (${formatGeoSizeMb(status.geoip_size_bytes)})`
      : "geoip.dat — нет";
    return `Geo-базы частично · ${geositeLabel} · ${geoipLabel}`;
  }
  return "Geo-базы не загружены — нужны только для правил GeoSite / GeoIP";
}

export function formatImportSummary(res: ImportRoutingResultDto): string {
  return `Добавлено: ${res.added} · Дублей: ${res.skipped_duplicates} · Пропущено: ${res.skipped_unsupported}`;
}

export function filterCustomRules(
  rules: readonly CustomRoutingRule[],
  rawQuery: string,
): CustomRoutingRule[] {
  const query = rawQuery.trim().toLowerCase();
  if (!query) return [...rules];
  return rules.filter((rule) => {
    const typeMeta = getRuleTypeMeta(rule.rule_type);
    return (
      rule.pattern.toLowerCase().includes(query) ||
      (rule.remark?.toLowerCase().includes(query) ?? false) ||
      typeMeta.shortTag.toLowerCase().includes(query)
    );
  });
}

export function createClientRuleId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `rule-${crypto.randomUUID()}`;
  }
  return `rule-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

export interface BulkParseResult {
  patterns: string[];
  error: string | null;
}

/** Разбирает многострочный ввод шаблонов, пропуская пустые строки и дубликаты. */
export function parseBulkRulePatterns(
  ruleType: RoutingRuleType,
  rawText: string,
): BulkParseResult {
  const lines = rawText.split(/\r?\n/);
  const seen = new Set<string>();
  const patterns: string[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    const err = validateCustomRoutingRule(ruleType, trimmed);
    if (err) {
      return { patterns: [], error: `Строка ${i + 1}: ${err}` };
    }
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      patterns.push(trimmed);
    }
  }

  if (patterns.length === 0) {
    return {
      patterns: [],
      error: "Вставьте хотя бы одно правило (по одному шаблону на строку).",
    };
  }
  return { patterns, error: null };
}
