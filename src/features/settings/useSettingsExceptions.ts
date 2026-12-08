import { useMemo, useState } from "react";
import type { FormEvent } from "react";
import type { ProviderId } from "../../types";
import type { ShowToast } from "../../shared/hooks";
import {
  addCustomAiDomain,
  clearTrustedExceptions,
  removeCustomAiDomain,
  removeTrustedException,
  setProviderMonitoring,
  setProxyGithubOauth,
  setProxyXOauth,
} from "../../utils/api";
import { providers as providerCopy, settings as copy } from "../../shared/copy/ru";
import { humanizeErrorText } from "../../shared/errors";
import { formatIp } from "../../shared/lib/format";

export const MONITORED_PROVIDERS: ProviderId[] = ["anthropic", "openai", "gemini", "antigravity"];

const errText = (err: unknown) => humanizeErrorText(err);

export function useSettingsExceptions({
  customDomains,
  setCustomDomains,
  disabledProviders,
  setDisabledProviders,
  trustedExceptions,
  setTrustedExceptions,
  hideIpMode = false,
  onStateUpdated,
  onToast,
}: {
  customDomains: string[];
  setCustomDomains: (domains: string[]) => void;
  disabledProviders: string[];
  setDisabledProviders: (providers: string[]) => void;
  trustedExceptions: Record<string, string[]>;
  setTrustedExceptions: (exceptions: Record<string, string[]>) => void;
  hideIpMode?: boolean;
  onStateUpdated?: () => Promise<unknown> | void;
  onToast?: ShowToast;
}) {
  const [monitoringBusy, setMonitoringBusy] = useState<ProviderId | null>(null);
  const [exceptionsBusy, setExceptionsBusy] = useState(false);
  const [newDomainInput, setNewDomainInput] = useState("");
  const [domainBusy, setDomainBusy] = useState(false);
  const [proxyGithubOauth, setProxyGithubOauthState] = useState(false);
  const [proxyGithubOauthBusy, setProxyGithubOauthBusy] = useState(false);
  const [proxyXOauth, setProxyXOauthState] = useState(false);
  const [proxyXOauthBusy, setProxyXOauthBusy] = useState(false);

  const disabledSet = useMemo(() => new Set(disabledProviders.map((p) => p.toLowerCase())), [disabledProviders]);

  const providerLabel = (provider: string): string => {
    const key = provider.toLowerCase() as ProviderId;
    return key in providerCopy ? providerCopy[key].name : provider;
  };

  const exceptionEntries = useMemo(
    () =>
      Object.entries(trustedExceptions)
        .flatMap(([provider, ips]) => (ips ?? []).map((ip) => ({ provider, ip })))
        .sort((a, b) => {
          const ia = MONITORED_PROVIDERS.indexOf(a.provider.toLowerCase() as ProviderId);
          const ib = MONITORED_PROVIDERS.indexOf(b.provider.toLowerCase() as ProviderId);
          const ra = ia >= 0 ? ia : 99;
          const rb = ib >= 0 ? ib : 99;
          if (ra !== rb) return ra - rb;
          if (a.provider !== b.provider) return a.provider.localeCompare(b.provider);
          return a.ip.localeCompare(b.ip);
        }),
    [trustedExceptions],
  );

  const handleAddDomain = async (e: FormEvent) => {
    e.preventDefault();
    const domain = newDomainInput
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//i, "")
      .replace(/\/.*$/, "")
      .replace(/:\d+$/, "")
      .trim();
    if (!domain) return;
    setDomainBusy(true);
    try {
      const updated = await addCustomAiDomain(domain);
      setCustomDomains(updated);
      setNewDomainInput("");
      onStateUpdated?.();
      onToast?.(copy.domains.addedTitle, copy.domains.addedText(domain), "success");
    } catch (err) {
      onToast?.(copy.domains.addError, errText(err), "warning");
    } finally {
      setDomainBusy(false);
    }
  };

  const handleRemoveDomain = async (domain: string) => {
    setDomainBusy(true);
    try {
      const updated = await removeCustomAiDomain(domain);
      setCustomDomains(updated);
      onStateUpdated?.();
      onToast?.(copy.domains.removedTitle, copy.domains.removedText(domain), "info");
    } catch (err) {
      onToast?.(copy.domains.removeError, errText(err), "warning");
    } finally {
      setDomainBusy(false);
    }
  };

  const handleToggleProviderMonitoring = async (providerId: ProviderId, enabled: boolean) => {
    if (monitoringBusy) return;
    setMonitoringBusy(providerId);
    const name = providerCopy[providerId].name;
    try {
      const updated = await setProviderMonitoring(providerId, enabled);
      setDisabledProviders(updated.disabled_providers ?? []);
      if (updated.trusted_exceptions) setTrustedExceptions(updated.trusted_exceptions);
      await onStateUpdated?.();
      if (enabled) onToast?.(copy.monitoring.toastOnTitle(name), copy.monitoring.toastOnText, "success");
      else onToast?.(copy.monitoring.toastOffTitle(name), copy.monitoring.toastOffText, "info");
    } catch (err) {
      onToast?.(copy.monitoring.error, errText(err), "warning");
    } finally {
      setMonitoringBusy(null);
    }
  };

  const handleRemoveTrustedException = async (provider: string, ip: string) => {
    if (exceptionsBusy) return;
    setExceptionsBusy(true);
    const label = providerLabel(provider);
    try {
      const updated = await removeTrustedException(provider, ip);
      setTrustedExceptions(updated.trusted_exceptions ?? {});
      await onStateUpdated?.();
      onToast?.(copy.trustedExceptions.removedTitle, copy.trustedExceptions.removedText(label, formatIp(ip, hideIpMode)), "info");
    } catch (err) {
      onToast?.(copy.trustedExceptions.error, errText(err), "warning");
    } finally {
      setExceptionsBusy(false);
    }
  };

  const handleClearTrustedExceptions = async () => {
    if (exceptionsBusy) return;
    setExceptionsBusy(true);
    try {
      const updated = await clearTrustedExceptions();
      setTrustedExceptions(updated.trusted_exceptions ?? {});
      await onStateUpdated?.();
      onToast?.(copy.trustedExceptions.clearedTitle, copy.trustedExceptions.clearedText, "info");
    } catch (err) {
      onToast?.(copy.trustedExceptions.error, errText(err), "warning");
    } finally {
      setExceptionsBusy(false);
    }
  };

  const runOauthToggle = async ({
    busy,
    setBusy,
    save,
    setState,
    enabled,
    toastOn,
    toastOff,
    toastErr,
  }: {
    busy: boolean;
    setBusy: (v: boolean) => void;
    save: (v: boolean) => Promise<boolean>;
    setState: (v: boolean) => void;
    enabled: boolean;
    toastOn: readonly [string, string];
    toastOff: readonly [string, string];
    toastErr: string;
  }) => {
    if (busy) return;
    setBusy(true);
    try {
      const saved = await save(enabled);
      setState(saved);
      await onStateUpdated?.();
      if (saved) onToast?.(toastOn[0], toastOn[1], "success");
      else onToast?.(toastOff[0], toastOff[1], "info");
    } catch (err) {
      onToast?.(toastErr, errText(err), "warning");
    } finally {
      setBusy(false);
    }
  };

  const handleToggleProxyGithubOauth = (enabled: boolean) =>
    runOauthToggle({
      busy: proxyGithubOauthBusy,
      setBusy: setProxyGithubOauthBusy,
      save: setProxyGithubOauth,
      setState: setProxyGithubOauthState,
      enabled,
      toastOn: [copy.domains.githubOauthToastOn, copy.domains.githubOauthToastTextOn],
      toastOff: [copy.domains.githubOauthToastOff, copy.domains.githubOauthToastTextOff],
      toastErr: copy.domains.githubOauthError,
    });

  const handleToggleProxyXOauth = (enabled: boolean) =>
    runOauthToggle({
      busy: proxyXOauthBusy,
      setBusy: setProxyXOauthBusy,
      save: setProxyXOauth,
      setState: setProxyXOauthState,
      enabled,
      toastOn: [copy.domains.xOauthToastOn, copy.domains.xOauthToastTextOn],
      toastOff: [copy.domains.xOauthToastOff, copy.domains.xOauthToastTextOff],
      toastErr: copy.domains.xOauthError,
    });

  return {
    customDomains,
    disabledSet,
    exceptionEntries,
    monitoringBusy,
    exceptionsBusy,
    newDomainInput,
    setNewDomainInput,
    domainBusy,
    proxyGithubOauth,
    setProxyGithubOauthState,
    proxyGithubOauthBusy,
    proxyXOauth,
    setProxyXOauthState,
    proxyXOauthBusy,
    providerLabel,
    handleAddDomain,
    handleRemoveDomain,
    handleToggleProviderMonitoring,
    handleToggleProxyGithubOauth,
    handleToggleProxyXOauth,
    handleRemoveTrustedException,
    handleClearTrustedExceptions,
  };
}
