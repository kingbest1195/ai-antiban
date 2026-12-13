import { sosCopy } from "../../shared/copy/ru/sos";
import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { Button, Card, Icon } from "../../ui";
import { openExternal } from "../../utils/opener";

/** Аккуратный блок «Настройка под ключ — 4 990 ₽» внизу экрана «Помощь при бане». */
export function TurnkeyHelpCard() {
  const t = sosCopy.turnkey;

  return (
    <Card>
      <div className="zs-row" style={{ padding: 0, border: 0 }}>
        <span className="zs-row__icon">
          <Icon name="key" />
        </span>
        <div className="zs-row__body">
          <p className="zs-row__title">{t.title}</p>
          <p className="zs-row__sub">{t.desc}</p>
          <p className="zs-row__sub" style={{ marginTop: 4 }}>{t.note}</p>
        </div>
        <Button
          size="sm"
          variant="secondary"
          onClick={() => void openExternal(V4_TARIFFS_COPY.deepLinks.conciergeSetup)}
        >
          {t.ctaBtn}
        </Button>
      </div>
    </Card>
  );
}
