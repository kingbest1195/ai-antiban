import { isTauri, tauriInvoke } from "./client";

export interface RoutingPresets {
  ru_direct: boolean;
  social_proxy: boolean;
  ads_reject: boolean;
  lan_direct: boolean;
}

export type GeoSourcePreset = "metacubex" | "v2fly" | "loyalsoldier" | "runetfreedom" | "iran" | "custom";

export interface GeoSourceConfig {
  preset: GeoSourcePreset;
  custom_geosite_url?: string | null;
  custom_geoip_url?: string | null;
}

export type RoutingRuleType =
  | "domain_suffix"
  | "domain"
  | "domain_keyword"
  | "domain_regex"
  | "ip_cidr"
  | "network_port"
  | "geo_site"
  | "geo_ip"
  | "process_name";

export type RoutingRuleAction = "direct" | "proxy" | "reject";

export interface CustomRoutingRule {
  id: string;
  enabled: boolean;
  rule_type: RoutingRuleType;
  pattern: string;
  action: RoutingRuleAction;
  remark?: string | null;
}

export interface TunnelRoutingConfig {
  presets: RoutingPresets;
  custom_rules: CustomRoutingRule[];
  geo_source?: GeoSourceConfig;
}

export interface GeoAssetsStatusDto {
  geosite_installed: boolean;
  geoip_installed: boolean;
  geosite_size_bytes: number | null;
  geoip_size_bytes: number | null;
  updated_at: number | null;
  preset: GeoSourcePreset;
  custom_geosite_url: string | null;
  custom_geoip_url: string | null;
}

export interface ImportRoutingResultDto {
  added: number;
  skipped_duplicates: number;
  skipped_unsupported: number;
  warnings: string[];
  config: TunnelRoutingConfig;
}

export const MAX_CUSTOM_ROUTING_RULES = 500;
export const MAX_GEO_SOURCE_URL_LEN = 1024;
export const MAX_RULE_REMARK_CHARS = 80;

export const DEFAULT_GEO_SOURCE_CONFIG: GeoSourceConfig = {
  preset: "metacubex",
  custom_geosite_url: null,
  custom_geoip_url: null,
};

export const DEFAULT_TUNNEL_ROUTING_CONFIG: TunnelRoutingConfig = {
  presets: { ru_direct: true, social_proxy: false, ads_reject: false, lan_direct: true },
  custom_rules: [],
  geo_source: { ...DEFAULT_GEO_SOURCE_CONFIG },
};

export const DEFAULT_GEO_ASSETS_STATUS: GeoAssetsStatusDto = {
  geosite_installed: false,
  geoip_installed: false,
  geosite_size_bytes: null,
  geoip_size_bytes: null,
  updated_at: null,
  preset: "metacubex",
  custom_geosite_url: null,
  custom_geoip_url: null,
};

const FORBIDDEN_INJECTION_CHARS = new Set([
  ",", "'", "\"", "{", "}", "[", "]", "#", "&", "*", "?", "|", ">", "<",
  "%", "@", "`", "\\", ";", "=", "!", "$", "~", "^", "(", ")", "+",
]);

function cloneGeoSource(src?: GeoSourceConfig | null): GeoSourceConfig {
  return {
    preset: src?.preset ?? "metacubex",
    custom_geosite_url: src?.custom_geosite_url ?? null,
    custom_geoip_url: src?.custom_geoip_url ?? null,
  };
}

function cloneRoutingConfig(cfg: TunnelRoutingConfig): TunnelRoutingConfig {
  return {
    presets: { ...cfg.presets },
    custom_rules: cfg.custom_rules.map((r) => ({ ...r, remark: r.remark ?? null })),
    geo_source: cloneGeoSource(cfg.geo_source),
  };
}

const hasControlChars = (raw: string): boolean => {
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code < 32 || code === 127) return true;
  }
  return false;
};

function hasForbiddenChars(raw: string, allowColonSlash: boolean): boolean {
  if (hasControlChars(raw)) return true;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (FORBIDDEN_INJECTION_CHARS.has(ch)) return true;
    if (!allowColonSlash && (ch === ":" || ch === "/")) return true;
  }
  return false;
}

function isValidDomainPattern(pattern: string): boolean {
  if (!pattern || pattern.length > 253 || pattern.startsWith(".") || pattern.endsWith(".")) return false;
  return pattern.split(".").every(
    (label) => label.length >= 1 && label.length <= 63 && !label.startsWith("-") && !label.endsWith("-") && /^[A-Za-z0-9-]+$/.test(label),
  );
}

function isValidIpv4(ip: string): boolean {
  const parts = ip.split(".");
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && (p.length === 1 || !p.startsWith("0")) && Number(p) <= 255);
}

function isValidIpv6(ip: string): boolean {
  if (!ip || ip.length > 45 || !/^[0-9a-fA-F:]+$/.test(ip)) return false;
  const doubleColons = ip.split("::");
  if (doubleColons.length > 2) return false;
  const groups = ip.split(":").filter((g) => g !== "");
  if (doubleColons.length === 1 && groups.length !== 8) return false;
  if (doubleColons.length === 2 && groups.length >= 8) return false;
  return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

function validateNetworkPortPattern(pattern: string): string | null {
  const colonIdx = pattern.indexOf(":");
  if (colonIdx === -1) return `Ожидается формат <udp|tcp|any>:<port[-port]>: «${pattern}». Пример: udp:443`;
  const proto = pattern.slice(0, colonIdx).trim().toLowerCase();
  if (proto !== "udp" && proto !== "tcp" && proto !== "any") return `Протокол должен быть udp, tcp или any: «${pattern}».`;
  const portSpec = pattern.slice(colonIdx + 1).trim();
  const parsePort = (s: string) => (/^\d+$/.test(s) && Number(s) >= 1 && Number(s) <= 65535 ? Number(s) : null);
  const dashIdx = portSpec.indexOf("-");
  if (dashIdx !== -1) {
    const start = parsePort(portSpec.slice(0, dashIdx).trim());
    const end = parsePort(portSpec.slice(dashIdx + 1).trim());
    if (start === null || end === null) return `Порт должен быть в диапазоне 1..=65535: «${pattern}».`;
    return start <= end ? null : `Начальный порт больше конечного: «${pattern}».`;
  }
  return parsePort(portSpec) !== null ? null : `Порт должен быть в диапазоне 1..=65535: «${pattern}».`;
}

function normalizeHttpsGeoUrl(raw: string | null | undefined, label: string): { value: string | null; error: string | null } {
  if (!raw) return { value: null, error: null };
  if (hasControlChars(raw)) return { value: null, error: `URL ${label} содержит недопустимые управляющие символы.` };
  const trimmed = raw.trim();
  if (!trimmed) return { value: null, error: null };
  if (trimmed.length > MAX_GEO_SOURCE_URL_LEN) return { value: null, error: `URL ${label} слишком длинный (максимум ${MAX_GEO_SOURCE_URL_LEN} символов).` };
  if (/\s/.test(trimmed)) return { value: null, error: `URL ${label} не должен содержать пробелы.` };
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol.toLowerCase() !== "https:" || !parsed.hostname) return { value: null, error: `URL ${label} должен начинаться с https://.` };
    return { value: trimmed, error: null };
  } catch {
    return { value: null, error: `Некорректный URL ${label}.` };
  }
}

/** Проверяет корректность конфигурации источника Geo-DB (зеркало Rust `validate_geo_source_config`). */
export function validateGeoSourceConfig(source: GeoSourceConfig): { normalized: GeoSourceConfig; error: string | null } {
  const gs = normalizeHttpsGeoUrl(source.custom_geosite_url, "geosite.dat");
  if (gs.error) return { normalized: cloneGeoSource(source), error: gs.error };
  const gi = normalizeHttpsGeoUrl(source.custom_geoip_url, "geoip.dat");
  if (gi.error) return { normalized: cloneGeoSource(source), error: gi.error };
  const normalized: GeoSourceConfig = { preset: source.preset, custom_geosite_url: gs.value, custom_geoip_url: gi.value };
  if (normalized.preset === "custom" && !normalized.custom_geosite_url && !normalized.custom_geoip_url) {
    return { normalized, error: "Для собственного источника Geo-DB укажите HTTPS-ссылку на geosite.dat и/или geoip.dat." };
  }
  return { normalized, error: null };
}

/** Проверяет корректность шаблона пользовательского правила (зеркало Rust `validate_custom_rule`). */
export function validateCustomRoutingRule(ruleType: RoutingRuleType, rawPattern: string): string | null {
  if (ruleType === "domain_regex") {
    if (hasControlChars(rawPattern) || rawPattern.includes(",")) return "Регулярное выражение содержит управляющие символы или запятую.";
  } else if (hasForbiddenChars(rawPattern, ruleType === "ip_cidr" || ruleType === "network_port")) {
    return "Шаблон правила содержит недопустимые или управляющие символы.";
  }
  const pattern = rawPattern.trim();
  if (!pattern) return "Введите домен, IP-подсеть, порт, geo-тег или имя программы.";
  if (pattern.length > 256) return "Шаблон правила слишком длинный (максимум 256 символов).";

  switch (ruleType) {
    case "domain_suffix":
    case "domain":
      return isValidDomainPattern(pattern) ? null : `Некорректный домен: «${pattern}». Пример: example.com`;
    case "domain_keyword":
      return /^[A-Za-z0-9._-]+$/.test(pattern) ? null : `Некорректное ключевое слово: «${pattern}». Допустимы латиница, цифры, «.», «-», «_».`;
    case "domain_regex":
      try {
        new RegExp(pattern);
        return null;
      } catch {
        return `Некорректное регулярное выражение: «${pattern}».`;
      }
    case "network_port":
      return validateNetworkPortPattern(pattern);
    case "ip_cidr": {
      const slashIdx = pattern.indexOf("/");
      if (slashIdx === -1) return `Укажите маску подсети, например 1.2.3.0/24: «${pattern}».`;
      const ipStr = pattern.slice(0, slashIdx);
      const prefixStr = pattern.slice(slashIdx + 1);
      if (!/^\d+$/.test(prefixStr)) return `Некорректная маска подсети: «${pattern}».`;
      const prefix = Number(prefixStr);
      if (isValidIpv4(ipStr)) return prefix <= 32 ? null : `Маска IPv4 не может быть больше /32: «${pattern}».`;
      if (isValidIpv6(ipStr)) return prefix <= 128 ? null : `Маска IPv6 не может быть больше /128: «${pattern}».`;
      return `Некорректный IP-адрес в подсети: «${pattern}».`;
    }
    case "geo_site":
      return pattern.length <= 64 && /^[A-Za-z0-9_-]+$/.test(pattern) ? null : `Некорректная категория GeoSite: «${pattern}». Пример: category-ru`;
    case "geo_ip":
      return pattern.length >= 2 && pattern.length <= 32 && /^[A-Za-z0-9_-]+$/.test(pattern) ? null : `Некорректный код GeoIP: «${pattern}». Пример: RU`;
    case "process_name":
      return pattern.length <= 128 && /^[A-Za-z0-9._ -]+$/.test(pattern) ? null : `Некорректное имя программы: «${pattern}». Пример: Telegram.exe`;
  }
}

let mockRoutingConfig: TunnelRoutingConfig = cloneRoutingConfig(DEFAULT_TUNNEL_ROUTING_CONFIG);
let mockGeoAssetsStatus: GeoAssetsStatusDto = { ...DEFAULT_GEO_ASSETS_STATUS };
let mockRuleSeq = 1;

export function resetMockTunnelRoutingState(config?: Partial<TunnelRoutingConfig>, geoStatus?: Partial<GeoAssetsStatusDto>): void {
  const geoSource = cloneGeoSource(config?.geo_source ?? DEFAULT_GEO_SOURCE_CONFIG);
  mockRoutingConfig = {
    presets: { ...DEFAULT_TUNNEL_ROUTING_CONFIG.presets, ...config?.presets },
    custom_rules: (config?.custom_rules ?? []).map((r) => ({ ...r, remark: r.remark ?? null })),
    geo_source: geoSource,
  };
  mockGeoAssetsStatus = {
    ...DEFAULT_GEO_ASSETS_STATUS,
    preset: geoSource.preset,
    custom_geosite_url: geoSource.custom_geosite_url ?? null,
    custom_geoip_url: geoSource.custom_geoip_url ?? null,
    ...geoStatus,
  };
  mockRuleSeq = 1;
}

function sanitizeRemark(raw?: string | null): string | null {
  if (!raw) return null;
  const cleaned = Array.from(raw).filter((ch) => ch.charCodeAt(0) >= 32 && ch.charCodeAt(0) !== 127).join("");
  const trimmed = cleaned.trim().slice(0, MAX_RULE_REMARK_CHARS).trim();
  return trimmed || null;
}

function normalizeDedupKey(r: Pick<CustomRoutingRule, "rule_type" | "pattern" | "action">): string {
  const p = r.pattern.trim();
  const norm =
    r.rule_type === "domain_regex" || r.rule_type === "process_name"
      ? p
      : r.rule_type === "geo_ip"
        ? p.toLowerCase() === "private" ? "private" : /^[A-Za-z]{2}$/.test(p) ? p.toUpperCase() : p.toLowerCase()
        : p.toLowerCase();
  return `${r.rule_type}::${norm}::${r.action}`;
}

function decodeV2boxMultiUriMock(raw: string): string {
  const qIdx = raw.trim().slice(8).indexOf("?");
  if (qIdx === -1) throw new Error("В ссылке v2box:// отсутствует параметр ?multi=");
  const query = raw.trim().slice(8).slice(qIdx + 1).split("#")[0];
  const pair = query.split("&").find((p) => p.toLowerCase().startsWith("multi="));
  if (!pair) throw new Error("В ссылке v2box:// отсутствует параметр multi=");
  const b64 = decodeURIComponent(pair.slice(6)).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!b64) throw new Error("Параметр multi в ссылке v2box:// пуст");
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function parseMockExternalRules(raw: string): { rules: CustomRoutingRule[]; skippedUnsupported: number; warnings: string[] } {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error("Вставьте JSON правил (Happ/Xray) или ссылку v2box://routes?multi=...");
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(/^v2box:\/\//i.test(trimmed) ? decodeV2boxMultiUriMock(trimmed) : trimmed);
  } catch (e) {
    throw new Error(`Некорректный JSON правил маршрутизации: ${e instanceof Error ? e.message : String(e)}`);
  }
  const rootObj = parsedJson && typeof parsedJson === "object" && !Array.isArray(parsedJson) ? (parsedJson as Record<string, unknown>) : null;
  const routingObj = rootObj?.routing && typeof rootObj.routing === "object" ? (rootObj.routing as Record<string, unknown>) : null;
  const items: unknown[] = Array.isArray(parsedJson)
    ? parsedJson
    : Array.isArray(rootObj?.rules)
      ? (rootObj.rules as unknown[])
      : Array.isArray(routingObj?.rules)
        ? (routingObj.rules as unknown[])
        : rootObj
          ? [rootObj]
          : (() => { throw new Error("Ожидается JSON-массив правил маршрутизации"); })();

  const rules: CustomRoutingRule[] = [];
  const warnings: string[] = [];
  let skippedUnsupported = 0;
  const pushWarn = (w: string) => { if (!warnings.includes(w)) warnings.push(w); };

  for (const item of items) {
    if (!item || typeof item !== "object" || Array.isArray(item)) { skippedUnsupported += 1; continue; }
    const o = item as Record<string, unknown>;
    const enabled = typeof o.enabled === "boolean" ? o.enabled : typeof o.isEnable === "boolean" ? o.isEnable : true;
    const remark = sanitizeRemark(typeof o.remarks === "string" ? o.remarks : typeof o.remark === "string" ? o.remark : null);
    const rawTag = String(o.outboundTag ?? o.tag ?? "").trim().toLowerCase();
    const action: RoutingRuleAction | null = rawTag === "direct" ? "direct" : rawTag === "proxy" ? "proxy" : rawTag === "block" || rawTag === "reject" ? "reject" : null;
    if (!action) { skippedUnsupported += 1; pushWarn(`Правило «${remark ?? "без имени"}» пропущено: неподдерживаемое действие «${rawTag}».`); continue; }

    const listStr = (keys: string[]) => keys.flatMap((k) => (typeof o[k] === "string" ? [o[k] as string] : Array.isArray(o[k]) ? (o[k] as unknown[]).filter((v): v is string => typeof v === "string") : []));
    const pushRule = (rt: RoutingRuleType, pat: string) => {
      const err = validateCustomRoutingRule(rt, pat);
      if (err) { skippedUnsupported += 1; pushWarn(`Пропущено правило: ${err}`); }
      else rules.push({ id: "", enabled, rule_type: rt, pattern: pat.trim(), action, remark });
    };

    for (const rawEntry of listStr(["domain", "list"])) {
      const e = rawEntry.trim();
      if (!e) continue;
      const idx = e.indexOf(":");
      if (idx === -1) { pushRule(e.includes(".") ? "domain_suffix" : "domain_keyword", e.replace(/^\.+/, "").toLowerCase()); continue; }
      const p = e.slice(0, idx).trim().toLowerCase();
      const t = e.slice(idx + 1).trim();
      if (p === "domain") pushRule("domain_suffix", t.replace(/^\.+/, "").toLowerCase());
      else if (p === "full") pushRule("domain", t.replace(/^\.+/, "").toLowerCase());
      else if (p === "keyword") pushRule("domain_keyword", t.toLowerCase());
      else if (p === "regexp" || p === "regex") pushRule("domain_regex", t);
      else if (p === "geosite") pushRule("geo_site", t.toLowerCase());
      else if (p.startsWith("geosite") || p === "ext") {
        const tag = p === "ext" ? (t.split(":")[1] ?? "") : t;
        if (tag) { pushWarn(`Категория «${e}» преобразована — проверьте источник Geo-DB.`); pushRule(p === "ext" && t.toLowerCase().includes("geoip") ? "geo_ip" : "geo_site", tag.toLowerCase()); }
        else skippedUnsupported += 1;
      } else { skippedUnsupported += 1; pushWarn(`Неподдерживаемый префикс домена «${e}».`); }
    }

    for (const rawIp of listStr(["ip", "listIP"])) {
      const e = rawIp.trim();
      if (!e) continue;
      if (e.toLowerCase().startsWith("geoip:")) pushRule("geo_ip", e.slice(6).trim());
      else if (e.toLowerCase().startsWith("ext:") || /^geoip[^:]+:/i.test(e)) {
        const tag = e.toLowerCase().startsWith("ext:") ? (e.slice(4).split(":")[1] ?? "") : e.slice(e.indexOf(":") + 1);
        if (tag) { pushWarn(`Категория «${e}» преобразована — проверьте источник Geo-DB.`); pushRule("geo_ip", tag); }
        else skippedUnsupported += 1;
      } else if (isValidIpv4(e)) pushRule("ip_cidr", `${e}/32`);
      else if (isValidIpv6(e)) pushRule("ip_cidr", `${e}/128`);
      else pushRule("ip_cidr", e.toLowerCase());
    }

    const portStr = typeof o.port === "string" ? o.port.trim() : typeof o.port === "number" ? String(o.port) : "";
    if (portStr) {
      const net = typeof o.network === "string" ? o.network.trim().toLowerCase() : "";
      const proto = net === "" || net === "any" || net === "tcp,udp" || net === "udp,tcp" ? "any" : net === "udp" || net === "tcp" ? net : null;
      if (!proto) { skippedUnsupported += 1; pushWarn(`Неподдерживаемая сеть «${net}».`); }
      else for (const p of portStr.split(",").map((x) => x.trim()).filter(Boolean)) pushRule("network_port", `${proto}:${p}`);
    }
  }
  return { rules, skippedUnsupported, warnings };
}

export async function getRoutingRules(): Promise<TunnelRoutingConfig> {
  return isTauri() ? await tauriInvoke<TunnelRoutingConfig>("get_routing_rules") : cloneRoutingConfig(mockRoutingConfig);
}

export async function saveRoutingRules(config: TunnelRoutingConfig): Promise<TunnelRoutingConfig> {
  if (isTauri()) return await tauriInvoke<TunnelRoutingConfig>("save_routing_rules", { config });
  if (config.custom_rules.length > MAX_CUSTOM_ROUTING_RULES) {
    throw new Error(`Превышен лимит пользовательских правил (максимум ${MAX_CUSTOM_ROUTING_RULES}).`);
  }
  const sourceCheck = validateGeoSourceConfig(config.geo_source ?? mockRoutingConfig.geo_source ?? DEFAULT_GEO_SOURCE_CONFIG);
  if (sourceCheck.error) throw new Error(sourceCheck.error);
  const seenIds = new Set<string>();
  const normalizedRules: CustomRoutingRule[] = config.custom_rules.map((rule) => {
    const err = validateCustomRoutingRule(rule.rule_type, rule.pattern);
    if (err) throw new Error(err);
    let nextId = rule.id.trim();
    if (!nextId || seenIds.has(nextId)) nextId = `rule-mock-${mockRuleSeq++}`;
    seenIds.add(nextId);
    return { ...rule, id: nextId, pattern: rule.pattern.trim(), remark: sanitizeRemark(rule.remark) };
  });
  mockRoutingConfig = { presets: { ...config.presets, lan_direct: true }, custom_rules: normalizedRules, geo_source: sourceCheck.normalized };
  return cloneRoutingConfig(mockRoutingConfig);
}

export async function getGeoAssetsStatus(): Promise<GeoAssetsStatusDto> {
  return isTauri() ? await tauriInvoke<GeoAssetsStatusDto>("get_geo_assets_status") : { ...mockGeoAssetsStatus };
}

export async function setGeoSource(source: GeoSourceConfig): Promise<GeoAssetsStatusDto> {
  if (isTauri()) return await tauriInvoke<GeoAssetsStatusDto>("set_geo_source", { source });
  const { normalized, error } = validateGeoSourceConfig(source);
  if (error) throw new Error(error);
  mockRoutingConfig.geo_source = normalized;
  mockGeoAssetsStatus = {
    ...mockGeoAssetsStatus,
    preset: normalized.preset,
    custom_geosite_url: normalized.custom_geosite_url ?? null,
    custom_geoip_url: normalized.custom_geoip_url ?? null,
  };
  return { ...mockGeoAssetsStatus };
}

export async function downloadGeoAssets(source?: GeoSourceConfig): Promise<GeoAssetsStatusDto> {
  if (isTauri()) return await tauriInvoke<GeoAssetsStatusDto>("download_geo_assets", { source: source ?? null });
  const target = source ?? mockRoutingConfig.geo_source ?? DEFAULT_GEO_SOURCE_CONFIG;
  const { normalized, error } = validateGeoSourceConfig(target);
  if (error) throw new Error(error);
  mockRoutingConfig.geo_source = normalized;
  mockGeoAssetsStatus = {
    geosite_installed: true,
    geoip_installed: true,
    geosite_size_bytes: 12_480_512,
    geoip_size_bytes: 4_820_992,
    updated_at: Math.floor(Date.now() / 1000),
    preset: normalized.preset,
    custom_geosite_url: normalized.custom_geosite_url ?? null,
    custom_geoip_url: normalized.custom_geoip_url ?? null,
  };
  return { ...mockGeoAssetsStatus };
}

export async function importLocalGeoAsset(kind: "geosite" | "geoip", filePath: string): Promise<GeoAssetsStatusDto> {
  if (isTauri()) return await tauriInvoke<GeoAssetsStatusDto>("import_local_geo_asset", { kind, filePath });
  if (!filePath.trim() || hasControlChars(filePath)) {
    throw new Error("Путь к локальному файлу Geo-DB пуст или содержит недопустимые символы.");
  }
  const now = Math.floor(Date.now() / 1000);
  mockGeoAssetsStatus =
    kind === "geosite"
      ? { ...mockGeoAssetsStatus, geosite_installed: true, geosite_size_bytes: 4_613_734, updated_at: now }
      : { ...mockGeoAssetsStatus, geoip_installed: true, geoip_size_bytes: 17_720_934, updated_at: now };
  return { ...mockGeoAssetsStatus };
}

export async function importRoutingRules(raw: string): Promise<ImportRoutingResultDto> {
  if (isTauri()) return await tauriInvoke<ImportRoutingResultDto>("import_routing_rules", { raw });
  const parsed = parseMockExternalRules(raw);
  const seen = new Set(mockRoutingConfig.custom_rules.map(normalizeDedupKey));
  const toAdd: CustomRoutingRule[] = [];
  let skippedDuplicates = 0;
  for (const r of parsed.rules) {
    if (seen.has(normalizeDedupKey(r))) { skippedDuplicates += 1; continue; }
    seen.add(normalizeDedupKey(r));
    toAdd.push({ ...r, id: `rule-mock-${mockRuleSeq++}` });
  }
  const totalAfter = mockRoutingConfig.custom_rules.length + toAdd.length;
  if (totalAfter > MAX_CUSTOM_ROUTING_RULES) {
    throw new Error(`Импорт превысит лимит пользовательских правил (${totalAfter} > ${MAX_CUSTOM_ROUTING_RULES}).`);
  }
  mockRoutingConfig = { ...mockRoutingConfig, custom_rules: [...mockRoutingConfig.custom_rules, ...toAdd] };
  return {
    added: toAdd.length,
    skipped_duplicates: skippedDuplicates,
    skipped_unsupported: parsed.skippedUnsupported,
    warnings: parsed.warnings,
    config: cloneRoutingConfig(mockRoutingConfig),
  };
}
