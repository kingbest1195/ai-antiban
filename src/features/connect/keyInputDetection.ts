import { isProTokenInput } from "../../utils/api/pro";
import { isSetupBundleInput } from "../../utils/api/setupBundle";

export type ConnectInputKind =
  | "empty"
  | "pro_token"
  | "setup_bundle"
  | "full_vpn_sub"
  | "route_key";

const SUB_URL_RE = /^https?:\/\/\S*\/sub(?:\/|$|\?|#)/i;
const VPN_TUNNEL_RE = /^(?:vless|vmess):\/\/\S+/i;

function stripOuterQuotes(raw: string): string {
  return raw.trim().replace(/^["']+|["']+$/g, "").trim();
}

/** Определяет, является ли ввод ссылкой подписки полного VPN (`/sub/`, `vless://`, `vmess://`). */
export function isFullVpnSubscriptionInput(raw: string): boolean {
  const clean = stripOuterQuotes(raw);
  if (!clean) return false;
  return SUB_URL_RE.test(clean) || VPN_TUNNEL_RE.test(clean);
}

/** Классифицирует строку, вставленную в поле ключа на экране «Подключение». */
export function classifyConnectInput(raw: string): ConnectInputKind {
  const clean = stripOuterQuotes(raw);
  if (!clean) return "empty";
  if (isProTokenInput(clean)) return "pro_token";
  if (isSetupBundleInput(clean)) return "setup_bundle";
  if (isFullVpnSubscriptionInput(clean)) return "full_vpn_sub";
  return "route_key";
}
