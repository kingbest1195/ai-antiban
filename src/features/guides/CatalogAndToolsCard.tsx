import { useEffect, useState } from "react";
import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { Badge, Button, Card, Icon, Link, Row, Rows, cx } from "../../ui";
import type { IconName } from "../../ui";
import { getCatalogManifest, type CatalogItemV2 } from "../../utils/api/supporter";
import { openExternal } from "../../utils/opener";
import { ZASTAVA_GIFT_72H_URL, ZASTAVA_SITE_UTILITIES } from "../supporter";
import { OFFLINE_CATALOG_ITEMS } from "./providers";

interface DisplayCatalogItem {
  id: string;
  title: string;
  subtitle: string;
  badge: string;
  ctaLabel: string;
  url: string;
  priceHint?: string | null;
}

interface ActionStackItem {
  id: string;
  icon: IconName;
  tone?: "ok" | "neutral";
  title: string;
  sub: string;
  details?: ReadonlyArray<{ label: string; text: string }>;
  ctaLabel: string;
  url: string;
}

function toDisplayItems(manifestItems: CatalogItemV2[]): DisplayCatalogItem[] {
  const enabled = manifestItems.filter((item) => item.enabled);
  if (enabled.length === 0) {
    return OFFLINE_CATALOG_ITEMS.map((item) => ({
      id: item.id,
      title: item.title,
      subtitle: item.subtitle,
      badge: item.badge,
      ctaLabel: item.ctaLabel,
      url: item.url,
      priceHint: item.priceHint,
    }));
  }
  return enabled.map((item) => ({
    id: item.id,
    title: item.title_ru,
    subtitle: item.subtitle_ru,
    badge: item.badge_ru,
    ctaLabel: item.cta_label_ru,
    url: item.url,
    priceHint: item.price_hint_ru,
  }));
}

/** Карточка готовых маршрутов, подарка 5 дней Прокси для ИИ другу и веб-инструментов zastava.site в «Гайдах». */
export function CatalogAndToolsCard() {
  const [items, setItems] = useState<DisplayCatalogItem[]>(() => toDisplayItems([]));

  useEffect(() => {
    let active = true;
    getCatalogManifest()
      .then((manifest) => {
        if (active) setItems(toDisplayItems(manifest.items));
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const actionItems: ActionStackItem[] = [
    {
      id: "gift-72h",
      icon: "zap",
      tone: "ok",
      title: V4_TARIFFS_COPY.giftForFriend.title,
      sub: V4_TARIFFS_COPY.giftForFriend.summary,
      ctaLabel: V4_TARIFFS_COPY.giftForFriend.ctaLabel,
      url: ZASTAVA_GIFT_72H_URL,
    },
    ...items.map((item) => ({
      id: item.id,
      icon: "key" as const,
      title: item.title,
      sub: item.priceHint ? `${item.subtitle} · ${item.priceHint}` : item.subtitle,
      ctaLabel: item.ctaLabel,
      url: item.url,
    })),
  ];

  return (
    <>
      <Card
        title="Готовые маршруты и помощь"
        aside={<Badge tone="ok">5 дней Прокси для ИИ</Badge>}
      >
        <ul className="guides-catalog__list">
          {actionItems.map((entry) => (
            <li key={entry.id} className="guides-catalog__item">
              <span className={cx("zs-row__icon", entry.tone === "ok" && "zs-row__icon--ok")}>
                <Icon name={entry.icon} />
              </span>
              <div className="guides-catalog__body">
                <div className="guides-catalog__head">
                  <p className="zs-row__title">{entry.title}</p>
                </div>
                <p className="zs-row__sub">{entry.sub}</p>
                {entry.details?.map((detail) => (
                  <p key={detail.label} className="zs-row__sub">
                    <strong>{detail.label}</strong> {detail.text}
                  </p>
                ))}
                <div className="guides-catalog__actions">
                  <Button size="sm" variant="secondary" onClick={() => void openExternal(entry.url)}>
                    {entry.ctaLabel}
                  </Button>
                </div>
              </div>
            </li>
          ))}
        </ul>
      </Card>

      <Card title="Веб-инструменты zastava.site">
        <Rows>
          {ZASTAVA_SITE_UTILITIES.map((util) => (
            <Row
              key={util.id}
              icon="globe"
              title={util.title}
              sub={util.sub}
              trail={
                <Link
                  href={util.url}
                  chevron
                  onClick={(e) => {
                    e.preventDefault();
                    void openExternal(util.url);
                  }}
                >
                  Открыть
                </Link>
              }
            />
          ))}
        </Rows>
      </Card>
    </>
  );
}
