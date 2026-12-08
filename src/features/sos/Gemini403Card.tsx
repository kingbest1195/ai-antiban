import { useState } from "react";
import { Banner, Button, Card, Link } from "../../ui";
import { sosCopy as copy } from "../../shared/copy/ru/sos";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import { cleanAntigravityAuthCache } from "../../utils/api/sos";
import { openExternal } from "../../utils/opener";
import "./sos.css";

export interface Gemini403CardProps {
  onToast?: ShowToast;
}

/** Компактный блок снятия гео-лока и 1-клик сброса локального кеша входа Gemini / Antigravity. */
export function Gemini403Card({ onToast }: Gemini403CardProps) {
  const t = copy.gemini403;
  const [cleaning, setCleaning] = useState(false);
  const [resultMsg, setResultMsg] = useState<string | null>(null);

  const handleClean = async () => {
    if (cleaning) return;
    setCleaning(true);
    try {
      const res = await cleanAntigravityAuthCache();
      setResultMsg(res.message);
      onToast?.(t.toastOkTitle, res.message, res.success ? "success" : "warning");
    } catch (err) {
      const msg = humanizeErrorText(err);
      onToast?.(t.toastErrTitle, msg, "error");
    } finally {
      setCleaning(false);
    }
  };

  return (
    <Card title={t.title}>
      <p className="zs-t-caption zs-sos__subtitle">{t.subtitle}</p>

      <ol className="zs-t-body zs-sos__list">
        <li>
          {t.steps.step1Prefix}
          <Link
            href={t.countryUrl}
            onClick={(e) => {
              e.preventDefault();
              void openExternal(t.countryUrl);
            }}
          >
            {t.countryLinkText}
          </Link>
          {t.steps.step1Suffix}
        </li>
        <li>{t.steps.step2}</li>
        <li>{t.steps.step3}</li>
      </ol>

      <div className="zs-sos__actions">
        <Button
          variant="secondary"
          size="sm"
          icon="shield"
          disabled={cleaning}
          onClick={() => void handleClean()}
        >
          {cleaning ? t.cleaningBtn : t.cleanBtn}
        </Button>
        {resultMsg && (
          <p className="zs-t-caption zs-sos__result" role="status">
            {resultMsg}
          </p>
        )}
      </div>

      <details className="zs-sos__details">
        <summary className="zs-sos__details-summary">{t.appealDetailsSummary}</summary>
        <div className="zs-sos__details-body">
          <Banner tone="warn" icon="alert" title={t.appealWarningTitle}>
            {t.appealWarningBody}
          </Banner>
          <ol className="zs-t-body zs-sos__list">
            <li>
              {t.appealSteps.connectionsPrefix}
              <Link
                href={t.connectionsUrl}
                onClick={(e) => {
                  e.preventDefault();
                  void openExternal(t.connectionsUrl);
                }}
              >
                {t.connectionsLinkText}
              </Link>
              {t.appealSteps.connectionsSuffix}
            </li>
            <li>{t.appealSteps.appealItem}</li>
          </ol>
        </div>
      </details>
    </Card>
  );
}
