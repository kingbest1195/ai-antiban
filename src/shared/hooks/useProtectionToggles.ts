import { useCallback, useEffect, useMemo, useState } from "react";
import {
  checkCliProtectionStatus,
  disableCliProtection,
  enableCliProtection,
  getNetworkKillswitchStatus,
  getSysproxyStatus,
  toggleNetworkKillswitch,
  toggleSysproxy,
  toggleSysproxyPrivileged,
} from "../../utils/api";
import { isTauri, tauriListen } from "../../utils/api/client";
import type { CliProtectionReport } from "../../types";
import { writeClipboard } from "../lib/clipboard";
import { toast as t } from "../copy/ru";
import { humanizeErrorText } from "../errors";
import type { ShowToast } from "./useToasts";

export const ADMIN_AUTH_PREFIX = "ADMIN_AUTH_REQUIRED:";
export const DISABLE_ADMIN_AUTH_PREFIX = "DISABLE_ADMIN_AUTH:";
export const TEMP_DNS_DEFERRED_PREFIX = "TEMP_DNS_DEFERRED:";
export const TEMP_DNS_DEFERRED_TOAST_TITLE = "Системный прокси ещё активен";
export const BROWSER_RUNNING_WARNING_TITLE = "Закройте открытый браузер";
export const BROWSER_RUNNING_WARNING_EVENT = "sysproxy://browser-running-warning";
export const OS_PAC_DEFERRED_CHANGED_EVENT = "sysproxy://os-pac-deferred-changed";

let deferredOsPacActive = false;
const deferredOsPacListeners = new Set<(val: boolean) => void>();

export function getOsPacDeferredState(): boolean {
  return deferredOsPacActive;
}

export function setOsPacDeferredState(val: boolean): void {
  if (deferredOsPacActive === val) return;
  deferredOsPacActive = val;
  for (const fn of deferredOsPacListeners) fn(val);
}

export function subscribeOsPacDeferred(fn: (val: boolean) => void): () => void {
  deferredOsPacListeners.add(fn);
  return () => {
    deferredOsPacListeners.delete(fn);
  };
}

/** Показывает честное предупреждение, если браузер был запущен и снятие PAC в его профиле отложено (`browser_running`). */
export function handleBrowserRunningWarning(showToast: ShowToast, detail?: string | null): void {
  const msg =
    detail?.trim() ||
    "Некоторые браузеры сейчас открыты — их настройки PAC снимутся после закрытия браузера (или перезапустите браузер).";
  showToast(BROWSER_RUNNING_WARNING_TITLE, msg, "warning");
}

/** Извлекает текст ошибки с заданным префиксом или возвращает null. */
function parsePrefixedError(err: unknown, prefix: string, fallback: string): string | null {
  const raw = typeof err === "string" ? err : (err as { message?: unknown } | null)?.message;
  if (typeof raw !== "string" || !raw.startsWith(prefix)) return null;
  const msg = raw.slice(prefix.length).trim();
  return msg || fallback;
}

/** Распознаёт ошибку нехватки прав macOS (префикс `ADMIN_AUTH_REQUIRED:`) и возвращает текст для пользователя. */
export function parseAdminAuthError(err: unknown): string | null {
  return parsePrefixedError(
    err,
    ADMIN_AUTH_PREFIX,
    "Для включения системного прокси требуются права администратора macOS.",
  );
}

/** Распознаёт запрос прав macOS при выключении системного прокси (`DISABLE_ADMIN_AUTH:`). */
export function parseDisableAdminAuthError(err: unknown): string | null {
  return parsePrefixedError(
    err,
    DISABLE_ADMIN_AUTH_PREFIX,
    "Защита остановлена, но система просит права администратора для снятия прокси.",
  );
}

/** Распознаёт отложенное восстановление DNS из-за активного VPN (префикс `TEMP_DNS_DEFERRED:`). */
export function parseTempDnsDeferredError(err: unknown): string | null {
  return parsePrefixedError(
    err,
    TEMP_DNS_DEFERRED_PREFIX,
    "Системный прокси (OS PAC) остаётся активным — временные настройки DNS удерживает активный VPN, они восстановятся после его отключения.",
  );
}

export interface CliToggleOptions {
  /** Без копирования shell-команды в буфер и без уведомления об успехе (онбординг). Ошибки показываются всегда. */
  quiet?: boolean;
}

/**
 * Явные «включить» и «выключить» защиты для кнопок в «Покрытии»: в отличие от переключателя повторный вызов
 * «включить» ничего не выключает. Ошибку показывают сами (тостом), успех описывает вызывающий по ответу команды.
 */
export interface ProtectionActions {
  /** Возвращает, включён ли системный прокси после команды. */
  enableSysproxy: () => Promise<boolean>;
  /** Повторное включение системного прокси через запрос прав администратора macOS. */
  enableSysproxyPrivileged: () => Promise<boolean>;
  /** Возвращает true (или `{ deferred }`, если DNS удерживает VPN), если прокси выключен. */
  disableSysproxy: () => Promise<boolean | { deferred: string }>;
  /** Ответ команды (что записано, заметки, ошибка) или null, если команда не выполнилась. */
  enableCli: () => Promise<CliProtectionReport | null>;
  /** Возвращает true, если выключена. */
  disableCli: () => Promise<boolean>;
  /** Сообщение об ошибке прав администратора macOS, если требуется повтор через osascript. */
  adminAuthMessage: string | null;
  /** Идёт запрос прав администратора macOS. */
  retryingAdminAuth: boolean;
  /** Скрыть баннер запроса прав администратора. */
  dismissAdminAuth: () => void;
  /** OS PAC остался активен после выключения из-за временного DNS активного VPN (`TEMP_DNS_DEFERRED`). */
  osPacDeferred?: boolean;
}

interface Options {
  sysproxyActive: boolean;
  setSysproxyActive: (value: boolean) => void;
  showToast: ShowToast;
  /** Застава ещё запускается в фоне: защита не включена до конца запуска, статус читать рано. */
  startupPending?: boolean;
}

/** Тумблеры защиты: системный прокси (PAC), защита редакторов и CLI, kill-switch «Остановить сеть». */
export function useProtectionToggles({ sysproxyActive, setSysproxyActive, showToast, startupPending = false }: Options) {
  const [cliProtected, setCliProtected] = useState<boolean>(false);
  const [killswitchFrozen, setKillswitchFrozen] = useState<boolean>(false);
  const [togglingSysproxy, setTogglingSysproxy] = useState<boolean>(false);
  const [adminAuthMessage, setAdminAuthMessage] = useState<string | null>(null);
  const [retryingAdminAuth, setRetryingAdminAuth] = useState<boolean>(false);
  const [osPacDeferred, setOsPacDeferred] = useState<boolean>(() => getOsPacDeferredState());

  useEffect(() => subscribeOsPacDeferred(setOsPacDeferred), []);

  useEffect(() => {
    if (!isTauri()) return;
    let active = true;
    const unlisteners: Array<() => void> = [];
    void Promise.all([
      tauriListen<boolean>(OS_PAC_DEFERRED_CHANGED_EVENT, (val) => {
        if (active) setOsPacDeferredState(Boolean(val));
      }),
      tauriListen<string>(BROWSER_RUNNING_WARNING_EVENT, (msg) => {
        if (active) handleBrowserRunningWarning(showToast, msg);
      }),
    ]).then((fns) => {
      if (!active) {
        for (const fn of fns) fn();
      } else {
        unlisteners.push(...fns);
      }
    });
    return () => {
      active = false;
      for (const fn of unlisteners) fn();
    };
  }, [showToast]);

  // Стартовое чтение: kill-switch.
  useEffect(() => {
    getNetworkKillswitchStatus()
      .then((frozen) => setKillswitchFrozen(frozen))
      .catch(() => {});
  }, []);

  const syncCliProtectionStatus = useCallback(async () => {
    try {
      const active = await checkCliProtectionStatus();
      setCliProtected(active);
    } catch {
      // ignore transient status read failures
    }
  }, []);

  const syncProtectionStatus = useCallback(async () => {
    try {
      const [sysActive, cliActive] = await Promise.all([
        getSysproxyStatus(),
        checkCliProtectionStatus(),
      ]);
      setSysproxyActive(sysActive);
      setCliProtected(cliActive);
    } catch {
      // ignore transient status read failures
    }
  }, [setSysproxyActive]);

  // Статус защиты CLI читаем, когда фоновый запуск закончен: раньше защита ещё не включена, ответ был бы ложным «выключено».
  useEffect(() => {
    if (startupPending) return;
    void syncCliProtectionStatus();
  }, [startupPending, syncCliProtectionStatus]);

  const handleToggleSysproxy = useCallback(async () => {
    if (startupPending || togglingSysproxy) return;
    setTogglingSysproxy(true);
    try {
      const next = !sysproxyActive;
      const res = await toggleSysproxy(next);
      setOsPacDeferredState(false);
      setSysproxyActive(res);
      setAdminAuthMessage(null);
      await syncProtectionStatus();
      showToast(res ? t.guard.onTitle : t.guard.offTitle, res ? t.guard.onText : t.guard.offText, res ? "success" : "info");
    } catch (err: any) {
      await syncProtectionStatus();
      const deferredMsg = parseTempDnsDeferredError(err);
      if (deferredMsg !== null) {
        setOsPacDeferredState(true);
        setSysproxyActive(false);
        setAdminAuthMessage(null);
        showToast(TEMP_DNS_DEFERRED_TOAST_TITLE, deferredMsg, "warning");
        return;
      }
      if (parseDisableAdminAuthError(err) !== null) {
        setAdminAuthMessage(null);
        showToast(t.guard.error, humanizeErrorText(err), "warning");
        return;
      }
      const adminMsg = parseAdminAuthError(err);
      if (adminMsg !== null) {
        setAdminAuthMessage(adminMsg);
        showToast(t.guard.error, adminMsg, "error", {
          label: t.sysproxy.allowWithPassword,
          onClick: () => void enableSysproxyPrivileged(),
        });
      } else {
        showToast(t.guard.error, humanizeErrorText(err), "error");
      }
    } finally {
      setTogglingSysproxy(false);
    }
  }, [startupPending, togglingSysproxy, sysproxyActive, setSysproxyActive, showToast, syncProtectionStatus]);

  const enableSysproxyPrivileged = useCallback(async () => {
    setRetryingAdminAuth(true);
    setTogglingSysproxy(true);
    try {
      const res = await toggleSysproxyPrivileged();
      setSysproxyActive(res);
      await syncProtectionStatus();
      if (res) {
        setOsPacDeferredState(false);
        setAdminAuthMessage(null);
        showToast(t.guard.onTitle, t.guard.onText, "success");
      }
      return res;
    } catch (err: any) {
      await syncProtectionStatus();
      const adminMsg = parseAdminAuthError(err);
      const msg = adminMsg ?? (err?.message || String(err));
      if (adminMsg !== null) {
        setAdminAuthMessage(adminMsg);
        showToast(t.guard.error, msg, "error", {
          label: t.sysproxy.allowWithPassword,
          onClick: () => void enableSysproxyPrivileged(),
        });
      } else {
        showToast(t.guard.error, msg, "error");
      }
      return false;
    } finally {
      setRetryingAdminAuth(false);
      setTogglingSysproxy(false);
    }
  }, [setSysproxyActive, showToast, syncProtectionStatus]);

  const handleToggleCliProtection = useCallback(async (options?: CliToggleOptions) => {
    // Switch.onChange может передать своё значение, поэтому смотрим строго на флаг.
    const quiet = options?.quiet === true;
    try {
      if (cliProtected) {
        await disableCliProtection();
        setCliProtected(false);
        if (!quiet) showToast(t.cli.offTitle, t.cli.offText, "info");
      } else {
        const report = await enableCliProtection();
        if (!quiet) {
          await writeClipboard(report.shell_command);
        }
        setCliProtected(true);
        if (!quiet) {
          const targets =
            report.configured_targets.length > 0 ? report.configured_targets.join(", ") : t.cli.onFallbackTargets;
          showToast(t.cli.onTitle, t.cli.onText(targets), "success");
        }
      }
    } catch (err: any) {
      showToast(t.cli.error, humanizeErrorText(err), "error");
    }
  }, [cliProtected, showToast]);

  const protection = useMemo<ProtectionActions>(
    () => ({
      enableSysproxy: async () => {
        setTogglingSysproxy(true);
        try {
          const res = await toggleSysproxy(true);
          if (res) setOsPacDeferredState(false);
          setSysproxyActive(res);
          setAdminAuthMessage(null);
          await syncProtectionStatus();
          return res;
        } catch (err: any) {
          await syncProtectionStatus();
          const adminMsg = parseAdminAuthError(err);
          if (adminMsg !== null) {
            setAdminAuthMessage(adminMsg);
            showToast(t.guard.error, adminMsg, "error", {
              label: t.sysproxy.allowWithPassword,
              onClick: () => void enableSysproxyPrivileged(),
            });
          } else {
            showToast(t.guard.error, humanizeErrorText(err), "error");
          }
          return false;
        } finally {
          setTogglingSysproxy(false);
        }
      },
      enableSysproxyPrivileged,
      disableSysproxy: async () => {
        setTogglingSysproxy(true);
        try {
          const res = await toggleSysproxy(false);
          setOsPacDeferredState(false);
          setSysproxyActive(res);
          setAdminAuthMessage(null);
          await syncProtectionStatus();
          return !res;
        } catch (err: any) {
          await syncProtectionStatus();
          const deferredMsg = parseTempDnsDeferredError(err);
          if (deferredMsg !== null) {
            setOsPacDeferredState(true);
            setSysproxyActive(false);
            setAdminAuthMessage(null);
            return { deferred: deferredMsg };
          }
          if (parseDisableAdminAuthError(err) !== null) {
            setAdminAuthMessage(null);
            showToast(t.guard.error, humanizeErrorText(err), "warning");
            return false;
          }
          showToast(t.guard.error, humanizeErrorText(err), "error");
          return false;
        } finally {
          setTogglingSysproxy(false);
        }
      },
      enableCli: async () => {
        try {
          const report = await enableCliProtection();
          setCliProtected(true);
          return report;
        } catch (err: any) {
          showToast(t.cli.error, humanizeErrorText(err), "error");
          return null;
        }
      },
      disableCli: async () => {
        try {
          await disableCliProtection();
          setCliProtected(false);
          return true;
        } catch (err: any) {
          showToast(t.cli.error, humanizeErrorText(err), "error");
          return false;
        }
      },
      adminAuthMessage,
      retryingAdminAuth,
      dismissAdminAuth: () => setAdminAuthMessage(null),
      osPacDeferred,
    }),
    [setSysproxyActive, showToast, enableSysproxyPrivileged, adminAuthMessage, retryingAdminAuth, syncCliProtectionStatus, osPacDeferred],
  );

  const handleToggleKillswitch = useCallback(async () => {
    try {
      const next = !killswitchFrozen;
      const isFrozen = await toggleNetworkKillswitch(next);
      setKillswitchFrozen(isFrozen);
      if (isFrozen) {
        showToast(t.killswitch.onTitle, t.killswitch.onText, "warning");
      } else {
        showToast(t.killswitch.offTitle, t.killswitch.offText, "success");
      }
    } catch (err: any) {
      showToast(t.killswitch.error, humanizeErrorText(err), "error");
    }
  }, [killswitchFrozen, showToast]);

  const notifyAdminAuthRequired = useCallback((message: string) => {
    setAdminAuthMessage(message);
  }, []);

  return {
    cliProtected,
    killswitchFrozen,
    togglingSysproxy,
    osPacDeferred,
    setKillswitchFrozen,
    syncProtectionStatus,
    handleToggleSysproxy,
    handleToggleCliProtection,
    protection,
    handleToggleKillswitch,
    notifyAdminAuthRequired,
  };
}
