export interface NavigatorLike {
  userAgent?: string;
  platform?: string;
}

function getNavigator(nav?: NavigatorLike): NavigatorLike | undefined {
  if (nav !== undefined) return nav;
  return typeof navigator !== "undefined" ? navigator : undefined;
}

/** Определяет, запущено ли приложение на Windows. В SSR/Node без `navigator` возвращает `false`. */
export function isWindowsPlatform(nav?: NavigatorLike): boolean {
  const n = getNavigator(nav);
  if (!n) return false;
  const probe = `${n.platform ?? ""} ${n.userAgent ?? ""}`;
  return /Win/i.test(probe);
}

/** Определяет, запущено ли приложение на macOS / iOS. В SSR/Node без `navigator` возвращает `true`. */
export function isMacPlatform(nav?: NavigatorLike): boolean {
  const n = getNavigator(nav);
  if (!n) return true;
  const probe = `${n.platform ?? ""} ${n.userAgent ?? ""}`;
  return /Mac|iPhone|iPad|iPod/i.test(probe);
}

/** Возвращает платформенную подпись сочетания клавиш: `Ctrl+K` на Windows, `⌘K` на macOS. */
export function cmdOrCtrlShortcut(key = "K", nav?: NavigatorLike): string {
  return isWindowsPlatform(nav) ? `Ctrl+${key}` : `⌘${key}`;
}

/** Список поддерживаемых браузеров без упоминания Safari на Windows. */
export function browserListSummary(nav?: NavigatorLike): string {
  return isWindowsPlatform(nav)
    ? "Chrome, Edge, Firefox, Яндекс"
    : "Chrome, Safari, Arc, Edge, Яндекс";
}
