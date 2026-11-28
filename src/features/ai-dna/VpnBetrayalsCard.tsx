import { Badge, Button, Icon } from "../../ui";
import { WatchdogMascot } from "../mascot";
import type { VpnBetrayalsViewModel } from "./aiDnaModel";

export interface VpnBetrayalsCardProps {
  model: VpnBetrayalsViewModel;
  onExportPng?: () => void;
  onCopyImage?: () => void;
  onCopyText?: () => void;
  busy?: boolean;
}

/** Боевая карточка реальных перехватов: показывается строго при total_intercepted_leaks >= 2. */
export function VpnBetrayalsCard({
  model,
  onExportPng,
  onCopyImage,
  onCopyText,
  busy = false,
}: VpnBetrayalsCardProps) {
  if (!model.visible) return null;

  return (
    <section
      className="zs-aidna-card zs-aidna-card--betrayal"
      aria-label={model.title}
      data-testid="vpn-betrayals-card"
    >
      <div className="zs-aidna-card__head">
        <div className="zs-aidna-card__titles">
          <div className="zs-aidna-card__kicker">
            <Badge tone="danger" icon="alert">
              {model.hideVpn ? "Спасённые моменты" : "Чуть не спалился"}
            </Badge>
          </div>
          <h3 className="zs-aidna-card__title">{model.title}</h3>
          <p className="zs-aidna-card__sub">{model.subtitle}</p>
        </div>
        <WatchdogMascot state="alert" size={48} decorative />
      </div>

      <div className="zs-aidna-betrayal__hero">
        <span className="zs-aidna-betrayal__count">{model.totalInterceptedLeaks}</span>
        <p className="zs-aidna-betrayal__lead">{model.summaryLine}</p>
      </div>

      <ul className="zs-aidna-triggers">
        {model.triggers.map((trigger) => (
          <li key={trigger}>
            <Icon name="shield" size={14} />
            <span>{trigger}</span>
          </li>
        ))}
      </ul>

      <div className="zs-aidna-trust-row">
        <Badge tone="ok" icon="check">
          {model.trustBadge}
        </Badge>
      </div>

      <div className="zs-aidna-calm">
        <Icon name="shield" size={14} />
        <span>{model.calmFooter}</span>
      </div>

      {(onExportPng || onCopyImage || onCopyText) && (
        <div className="zs-aidna-actions">
          {onExportPng && (
            <Button size="sm" variant="primary" icon="download" disabled={busy} onClick={onExportPng}>
              Скачать PNG (4:5)
            </Button>
          )}
          {onCopyImage && (
            <Button size="sm" icon="copy" disabled={busy} onClick={onCopyImage}>
              Копировать картинку
            </Button>
          )}
          {onCopyText && (
            <Button size="sm" variant="quiet" icon="copy" disabled={busy} onClick={onCopyText}>
              Скопировать текст
            </Button>
          )}
        </div>
      )}
    </section>
  );
}
