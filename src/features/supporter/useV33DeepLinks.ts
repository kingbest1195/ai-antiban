import { useCallback, useEffect, useState } from "react";
import { classifyDeepLink, type DeepLinkRoute } from "../../shared/lib/deepLinkRouter";

export const SETUP_BUNDLE_OPEN_EVENT = "zastava:open-setup-bundle";
export const CONNECT_KEY_FOCUS_EVENT = "zastava:focus-connect-key";

export function requestSetupBundlePreview(codeOrLink: string): void {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent<string>(SETUP_BUNDLE_OPEN_EVENT, { detail: codeOrLink }));
}

export function requestConnectKeyFocus(): void {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent(CONNECT_KEY_FOCUS_EVENT));
}

export interface DeepLinkDispatchHandlers {
  onSupporterLink: (rawUrl: string) => void;
  onPresetLink: (rawUrl: string) => void;
  onSetupLink?: (rawUrl: string) => void;
  onRouteKey: (rawUrl: string) => void;
  onInvalidDeepLink?: (reason: string, rawUrl: string) => void;
}

/**
 * Pure pre-router dispatcher: routes `zastava://supporter/...`, `zastava://preset/...`,
 * and `zastava://setup/...` before `DeepLinkModal`, passing only valid `route_key` links through.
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
    case "setup":
      handlers.onSetupLink?.(route.rawUrl);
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
  const [setupDeepLink, setSetupDeepLink] = useState<string | null>(null);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onOpenSetup = (event: Event) => {
      const detail = (event as CustomEvent<string>).detail;
      if (typeof detail === "string" && detail.trim()) {
        setSetupDeepLink(detail.trim());
      }
    };
    window.addEventListener(SETUP_BUNDLE_OPEN_EVENT, onOpenSetup);
    return () => window.removeEventListener(SETUP_BUNDLE_OPEN_EVENT, onOpenSetup);
  }, []);

  const handleIncomingDeepLink = useCallback(
    (rawUrl: string) =>
      dispatchDeepLinkRoute(rawUrl, {
        onSupporterLink: (url) => setSupporterDeepLink(url),
        onPresetLink: (url) => setPresetDeepLink(url),
        onSetupLink: (url) => setSetupDeepLink(url),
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
    setupDeepLink,
    clearSetupDeepLink: useCallback(() => setSetupDeepLink(null), []),
    handleIncomingDeepLink,
  };
}
