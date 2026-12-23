import { useEffect, useRef } from "react";
import { Badge, Button, Card, cx } from "../../ui";
import { guides as copy } from "../../shared/copy/ru";
import { openExternal } from "../../utils/opener";
import { Rich } from "./Rich";

export interface GuidesV4SmsCardProps {
  focused?: boolean;
  focusKey?: number;
  onNavigateToCleanRoom?: (step?: number) => void;
}

/** Секция «Номер для SMS» во вкладке оплаты: какой номер подходит под задачу, чего не брать и CTA в Чистую комнату. */
export function GuidesV4SmsCard({
  focused = false,
  focusKey,
  onNavigateToCleanRoom,
}: GuidesV4SmsCardProps) {
  const cardRef = useRef<HTMLDivElement>(null);
  const t = copy.sms;

  useEffect(() => {
    if (!focused) return;
    cardRef.current?.scrollIntoView?.({ behavior: "smooth", block: "start" });
  }, [focused, focusKey]);

  return (
    <div id="guide-sms-section" ref={cardRef} className={cx(focused && "guides-sms--focused")}>
      <Card title={t.title} aside={<Badge tone="info">{t.badge}</Badge>}>
        <p className="za-lead">{t.lead}</p>

        <div className="guides-sms__section">
          <p className="guides-points__title">{t.suitableTitle}</p>
          <div className="guides-sms__scenarios">
            {t.suitable.map((item) => (
              <div
                key={item.id}
                className={cx(
                  "guides-sms__scenario",
                  item.featured && "guides-sms__scenario--featured",
                )}
              >
                <div className="guides-sms__tier-head">
                  <Badge tone={item.tone}>{item.badge}</Badge>
                  <span className="zs-row__title">
                    <Rich text={item.title} />
                  </span>
                </div>
                <p className="zs-row__sub guides-sms__text">
                  <Rich text={item.text} />
                </p>
                {"items" in item && item.items && (
                  <ul className="guides-points__list guides-sms__list">
                    {item.items.map((bullet) => (
                      <li key={bullet}>
                        <Rich text={bullet} />
                      </li>
                    ))}
                  </ul>
                )}
                {"links" in item && item.links && item.links.length > 0 && (
                  <div className="zs-guides-v4__actions zs-guides-v4__actions--row">
                    {item.links.map((link) => (
                      <Button
                        key={link.url}
                        size="sm"
                        variant="secondary"
                        onClick={() => openExternal(link.url)}
                      >
                        {link.label}
                      </Button>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>

        <div className="guides-sms__section">
          <p className="guides-points__title">{t.avoidTitle}</p>
          <div className="guides-sms__tier guides-sms__tier--avoid">
            <div className="guides-sms__tier-head">
              <Badge tone="danger">{t.avoid.badge}</Badge>
              <span className="zs-row__title">{t.avoid.title}</span>
            </div>
            <p className="zs-row__sub guides-sms__text">
              <Rich text={t.avoid.text} />
            </p>
          </div>
        </div>

        {onNavigateToCleanRoom && (
          <div className="zs-guides-v4__actions">
            <Button
              variant="secondary"
              icon="arrow"
              onClick={() => onNavigateToCleanRoom(2)}
            >
              {t.cleanRoomCta}
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
}
