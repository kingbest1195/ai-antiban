import { useCallback, useState } from "react";
import { classifyDeepLink, type DeepLinkRoute } from "../../shared/lib/deepLinkRouter";

export interface DeepLinkDispatchHandlers {
  onSupporterLink: (rawUrl: string) => void;
  onPresetLink: (rawUrl: string) => void;
  onRouteKey: (rawUrl: string) => void;
  onInvalidDeepLink?: (reason: string, rawUrl: string) => void;
}

/**
 * Pure pre-router dispatcher: routes `zastava://supporter/...` and `zastava://preset/...`
 * before `DeepLinkModal`, passing only valid `route_key` links through.
 */
export function dispatchDeepLinkRoute(
  rawUrl: string,
  handlers: DeepLinkDispatchHandlers,
): DeepLinkRoute {
  const route = classifyDeepLink(rawUrl);
  switch (route.kind) {
    case "supporter":
      handlers.onSupporterLink(route.rawUrl);
      break;
    case "preset":
      handlers.onPresetLink(route.rawUrl);
      break;
    case "route_key":
      handlers.onRouteKey(route.rawUrl);
      break;
    case "invalid":
      handlers.onInvalidDeepLink?.(route.reason, route.rawUrl);
      break;
  }
  return route;
}

export interface UseV33DeepLinksOptions {
  onRouteKey: (rawUrl: string) => void;
  onInvalidDeepLink?: (reason: string, rawUrl: string) => void;
}

export function useV33DeepLinks({ onRouteKey, onInvalidDeepLink }: UseV33DeepLinksOptions) {
  const [supporterDeepLink, setSupporterDeepLink] = useState<string | null>(null);
  const [presetDeepLink, setPresetDeepLink] = useState<string | null>(null);

  const handleIncomingDeepLink = useCallback(
    (rawUrl: string) =>
      dispatchDeepLinkRoute(rawUrl, {
        onSupporterLink: (url) => setSupporterDeepLink(url),
        onPresetLink: (url) => setPresetDeepLink(url),
        onRouteKey,
        onInvalidDeepLink,
      }),
    [onRouteKey, onInvalidDeepLink],
  );

  return {
    supporterDeepLink,
    clearSupporterDeepLink: useCallback(() => setSupporterDeepLink(null), []),
    presetDeepLink,
    clearPresetDeepLink: useCallback(() => setPresetDeepLink(null), []),
    handleIncomingDeepLink,
  };
}
