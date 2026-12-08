import { Badge, Button, Link, Row, Rows } from "../../../ui";
import { APP_VERSION } from "../../../shared/version";
import { openExternal } from "../../../utils/opener";
import { ZASTAVA_BOT_URL, ZASTAVA_SITE_UTILITIES } from "../../supporter";

const GITHUB_RELEASES_URL = "https://github.com/kingbest1195/ai-antiban/releases/latest";

export interface CommunityV4SectionProps {
  appVersion?: string;
  isGuardian?: boolean;
  onOpenAiRhythm?: () => void;
  onOpenSupporter?: () => void;
  onOpenAbout: () => void;
}

/** Секция «Сообщество» DS v4: поддержка, GitHub, утилиты zastava.site, «О программе» и подпись о бесплатности. */
export function CommunityV4Section({
  appVersion = APP_VERSION,
  isGuardian = false,
  onOpenAiRhythm,
  onOpenSupporter,
  onOpenAbout,
}: CommunityV4SectionProps) {
  return (
    <section className="za-settings-group">
      <h2 className="zs-overline">Сообщество</h2>
      <div className="zs-card">
        <Rows>
          {onOpenSupporter && (
            <Row
              icon="shield"
              tone={isGuardian ? "warn" : "neutral"}
              title="Поддержать проект"
              sub="Цель — сертификат Apple, чтобы Mac не пугал при запуске · Застава всегда бесплатна"
              trail={
                <div className="zs-settings__badges">
                  {isGuardian && <Badge tone="warn">Страж Заставы</Badge>}
                  <Button size="sm" variant="secondary" onClick={onOpenSupporter}>
                    Поддержать
                  </Button>
                </div>
              }
            />
          )}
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
          <Row
            icon="info"
            title="GitHub"
            sub="Исходный код открыт — поставьте звезду"
            trail={
              <Link
                href={GITHUB_RELEASES_URL}
                chevron
                onClick={(e) => {
                  e.preventDefault();
                  void openExternal(GITHUB_RELEASES_URL);
                }}
              >
                Открыть
              </Link>
            }
          />
          <Row
            icon="zap"
            title="Поддержка в Telegram"
            sub="Готовые маршруты, подарок другу и помощь с настройкой"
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
            icon="shield"
            title={`Застава ${appVersion}`}
            sub="Застава бесплатна: чаты не читаются, трафик не уходит на наши серверы"
            trail={
              <Button size="sm" variant="quiet" onClick={onOpenAbout}>
                О программе
              </Button>
            }
          />
        </Rows>
      </div>
    </section>
  );
}
