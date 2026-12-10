import { Banner, Button, Card } from "../../ui";
import { sosCopy as copy } from "../../shared/copy/ru/sos";
import "./sos.css";

export interface SmsBranchProps {
  ctaVariant?: "primary" | "secondary";
  onNavigateToSmsGuide?: () => void;
}

/** Ветка 2 SOS: SMS на номер — предупреждение о VoIP и рекомендации по физической SIM/eSIM. */
export function SmsBranch({ ctaVariant = "secondary", onNavigateToSmsGuide }: SmsBranchProps) {
  const t = copy.sms;
  return (
    <Card title={t.title}>
      <Banner tone="warn" icon="alert" title={t.voipTitle}>
        {t.voipBody}
      </Banner>
      <div className="zs-sos__block">
        <p className="zs-t-heading">{t.guidanceTitle}</p>
        <ul className="zs-t-body zs-sos__list">
          {t.guidanceSteps.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ul>
      </div>
      {onNavigateToSmsGuide && (
        <div className="zs-sos__actions">
          <Button variant={ctaVariant} icon="arrow" onClick={onNavigateToSmsGuide}>
            {t.smsGuideBtn}
          </Button>
        </div>
      )}
    </Card>
  );
}
