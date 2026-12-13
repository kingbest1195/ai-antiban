import type { MenuItem } from "../../ui";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";

export interface OverviewIpMenuItem extends MenuItem {
  explainKey?: ExplainKey;
}

export interface BuildOverviewIpMenuParams {
  pinned: boolean;
  strictPin: boolean;
  canPin?: boolean;
  onCopyIp: () => void;
  onTogglePin: () => void;
  onToggleStrictPin: () => void;
}

/**
 * Собирает пункты меню `⋯` рядом с IP в карточке героя.
 * Инвариант: пункт строгого режима показывается строго только при `pinned === true`.
 */
export function buildOverviewIpMenuItems({
  pinned,
  strictPin,
  canPin = true,
  onCopyIp,
  onTogglePin,
  onToggleStrictPin,
}: BuildOverviewIpMenuParams): OverviewIpMenuItem[] {
  const items: OverviewIpMenuItem[] = [
    {
      id: "copy-ip",
      label: "Скопировать адрес",
      icon: "copy",
      onSelect: onCopyIp,
    },
    {
      id: "toggle-pin",
      label: pinned ? "Открепить адрес" : "Закрепить адрес",
      icon: pinned ? "key" : "lock",
      disabled: !pinned && !canPin,
      explainKey: "unpin",
      onSelect: onTogglePin,
    },
  ];

  if (pinned) {
    items.push({
      id: "toggle-strict",
      label: strictPin ? "Выключить строгий режим" : "Включить строгий режим",
      icon: "shield",
      explainKey: "pin",
      onSelect: onToggleStrictPin,
    });
  }

  return items;
}

export interface HeroPinBadgeInfo {
  label: string;
  tone: "ok" | "warn";
  icon: "lock" | "key";
  tooltip?: string;
}

/** Бейдж статуса закрепления адреса рядом с доверием к адресу. */
export function formatHeroPinBadge(pinned: boolean, strictPin: boolean): HeroPinBadgeInfo {
  if (!pinned) {
    return {
      label: "Адрес не закреплён",
      tone: "warn",
      icon: "key",
      tooltip:
        "Закрепите адрес, если IP постоянный — без этого Застава ставит ИИ на паузу при любой смене IP",
    };
  }
  if (strictPin) {
    return { label: "Закреплён · строгий", tone: "ok", icon: "lock" };
  }
  return { label: "Адрес закреплён", tone: "ok", icon: "lock" };
}
