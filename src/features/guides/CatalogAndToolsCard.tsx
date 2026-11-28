import { useEffect, useState } from "react";
import { Badge, Button, Card, Link, Row, Rows } from "../../ui";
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

/** Карточка готовых маршрутов, подарка 72ч другу и веб-инструментов zastava.site в «Гайдах». */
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

  return (
    <>
      <Card
        title="Готовые маршруты и помощь"
        aside={<Badge tone="ok">3 дня VPN и помощь</Badge>}
      >
        <Rows>
          <Row
            icon="zap"
            tone="ok"
            title="Подарить другу 3 дня VPN для ИИ"
            sub="Готовый пропуск на 3 дня VPN для работы с ИИ через Telegram — сама Застава всегда бесплатна"
            trail={
              <Button size="sm" variant="secondary" onClick={() => void openExternal(ZASTAVA_GIFT_72H_URL)}>
                Подарить другу 3 дня VPN для ИИ
              </Button>
            }
          />
          {items.map((item) => (
            <Row
              key={item.id}
              icon="key"
              title={item.title}
              sub={item.priceHint ? `${item.subtitle} · ${item.priceHint}` : item.subtitle}
              trail={
                <Button size="sm" variant="secondary" onClick={() => void openExternal(item.url)}>
                  {item.ctaLabel}
                </Button>
              }
            />
          ))}
        </Rows>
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
