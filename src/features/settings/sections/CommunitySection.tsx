import { Badge, Button, Link, Row, Rows, Section } from "../../../ui";
import { openExternal } from "../../../utils/opener";
import { ZASTAVA_BOT_URL, ZASTAVA_SITE_UTILITIES } from "../../supporter";

export interface CommunitySectionProps {
  isGuardian?: boolean;
  onOpenAiRhythm?: () => void;
  onOpenSupporter?: () => void;
}

/** Секция настроек: «Твоя неделя в ИИ / AI-ритм», «Поддержать проект ❤️», «Страж Заставы» и ссылки на zastava.site. */
export function CommunitySection({
  isGuardian = false,
  onOpenAiRhythm,
  onOpenSupporter,
}: CommunitySectionProps) {
  return (
    <Section title="Итоги в ИИ, поддержка и сайт">
      <Rows>
        {onOpenAiRhythm && (
          <Row
            icon="pulse"
            title="Твоя неделя в ИИ / AI-ритм"
            sub="Локальная карточка ваших моделей и сработавшей защиты"
            trail={
              <Button size="sm" variant="secondary" onClick={onOpenAiRhythm}>
                Открыть
              </Button>
            }
          />
        )}
        {onOpenSupporter && (
          <Row
            icon="shield"
            tone={isGuardian ? "warn" : "neutral"}
            title="Поддержать проект ❤️"
            sub="✓ Цель #1 (Apple) собрана · Цель #2: подпись Windows · базовый щит бесплатен навсегда"
            trail={
              <div className="zs-settings__badges">
                {isGuardian && <Badge tone="warn">Страж Заставы</Badge>}
                <Button size="sm" variant="secondary" onClick={onOpenSupporter}>
                  Открыть
                </Button>
              </div>
            }
          />
        )}
        {ZASTAVA_SITE_UTILITIES.map((item) => (
          <Row
            key={item.id}
            icon="globe"
            title={item.title}
            sub={item.sub}
            trail={
              <Link
                href={item.url}
                chevron
                onClick={(e) => {
                  e.preventDefault();
                  void openExternal(item.url);
                }}
              >
                Открыть
              </Link>
            }
          />
        ))}
        <Row
          icon="zap"
          title="Telegram-бот @zastava_app_bot"
          sub="5 дней Прокси для ИИ, готовые маршруты и помощь с настройкой"
          trail={
            <Link
              href={ZASTAVA_BOT_URL}
              chevron
              onClick={(e) => {
                e.preventDefault();
                void openExternal(ZASTAVA_BOT_URL);
              }}
            >
              @zastava_app_bot
            </Link>
          }
        />
      </Rows>
    </Section>
  );
}
