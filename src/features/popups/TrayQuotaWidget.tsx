import { Icon, cx } from "../../ui";
import type { TrayQuotaItem } from "./trayQuotaModel";

export interface TrayQuotaWidgetProps {
  items: TrayQuotaItem[];
  onOpenQuotaCockpit: () => void;
}

/** Визуальный мини-виджет квот ИИ в поповере трея. */
export function TrayQuotaWidget({ items, onOpenQuotaCockpit }: TrayQuotaWidgetProps) {
  if (items.length === 0) {
    return (
      <button
        type="button"
        className="zp-row zp-row--action"
        data-testid="tray-quota-empty"
        onClick={onOpenQuotaCockpit}
      >
        <Icon name="pulse" size={16} />
        <div className="zp-row__b">
          <p className="zp-row__t">Квоты ИИ</p>
          <p className="zp-row__s">Появятся после первого запроса в ИИ</p>
        </div>
        <Icon name="chev" size={14} />
      </button>
    );
  }

  return (
    <button
      type="button"
      className="zp-row zp-row--action zp-quota-mini"
      data-testid="tray-quota-widget"
      onClick={onOpenQuotaCockpit}
    >
      <div className="zp-quota-mini__head">
        <span className="zp-quota-mini__title">
          <Icon name="pulse" size={14} />
          <span>Квоты ИИ</span>
        </span>
        <span className="zp-quota-mini__more">
          Обзор
          <Icon name="chev" size={13} />
        </span>
      </div>
      <div className="zp-quota-mini__list">
        {items.map((item) => (
          <div key={item.id} className="zp-quota-mini__item" data-testid={`tray-quota-item-${item.id}`}>
            <span className="zp-quota-mini__name">{item.name}</span>
            {item.remainingPct !== null ? (
              <span
                className="zp-quota-mini__track"
                role="progressbar"
                aria-label={`${item.name}: остаток`}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={item.remainingPct}
              >
                <span
                  className={cx("zp-quota-mini__fill", `zp-quota-mini__fill--${item.tone}`)}
                  style={{ width: `${item.remainingPct}%` }}
                />
              </span>
            ) : (
              <span className="zp-quota-mini__spacer" aria-hidden="true" />
            )}
            <span className="zp-quota-mini__val">{item.valueText}</span>
          </div>
        ))}
      </div>
    </button>
  );
}
