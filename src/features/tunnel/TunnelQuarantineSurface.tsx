import type { ReactNode } from "react";
import { tunnel as copy } from "../../shared/copy/ru";
import { Badge, Button, Card, Icon } from "../../ui";

export interface TunnelQuarantineSurfaceProps {
  isQuarantine: boolean;
  failClosedActive: boolean;
  lastError?: string | null;
  busy: boolean;
  onFallbackCompat: () => void;
  supportDisclosure: ReactNode;
}

/** Единая поверхность (Single-Surface Rule) для блокировки компонента системой и критических сбоев. */
export function TunnelQuarantineSurface({
  isQuarantine,
  failClosedActive,
  lastError,
  busy,
  onFallbackCompat,
  supportDisclosure,
}: TunnelQuarantineSurfaceProps) {
  return (
    <Card>
      <div
        className="zt-quarantine"
        role="alert"
        data-testid="core-tunnel-quarantine-card"
      >
        <div className="zt-quarantine__head">
          <span className="zt-quarantine__icon">
            <Icon name="alert" />
          </span>
          <div className="zt-quarantine__body">
            <p className="zt-quarantine__title">
              {isQuarantine ? copy.quarantine.title : copy.errorSurface.title}
            </p>
            <p className="zt-quarantine__text">
              {isQuarantine ? copy.quarantine.body : copy.errorSurface.body}
            </p>
            {!isQuarantine && lastError && (
              <p className="zt-quarantine__text" data-testid="core-tunnel-last-error">
                {lastError}
              </p>
            )}
          </div>
        </div>
        <div className="zt-quarantine__actions">
          {failClosedActive && (
            <Badge tone="warn" icon="lock">
              {copy.quarantine.failClosedBadge}
            </Badge>
          )}
          <Button
            size="sm"
            variant="secondary"
            disabled={busy}
            onClick={onFallbackCompat}
          >
            {busy
              ? copy.quarantine.fallbackBusy
              : copy.quarantine.fallbackAction}
          </Button>
        </div>
        {supportDisclosure}
      </div>
    </Card>
  );
}
