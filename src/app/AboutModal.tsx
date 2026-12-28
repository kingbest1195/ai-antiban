import { Badge, Button, Card, Link, Modal, Mono, Row, Rows } from "../ui";
import { about as copy } from "../shared/copy/ru";
import { WatchdogMascot } from "../features/mascot";
import { ZASTAVA_BOT_URL, ZASTAVA_SITE_UTILITIES } from "../features/supporter";
import { openExternal } from "../utils/opener";

export interface AboutModalProps {
  open: boolean;
  onClose: () => void;
  version: string;
  onSupport: () => void;
  isGuardian?: boolean;
  onOpenAiRhythm?: () => void;
  onOpenSupporter?: () => void;
}

/** «О программе»: версия, статус Стража, AI-ритм, поддержка, полезные ссылки zastava.site и связь с поддержкой. */
export function AboutModal({
  open,
  onClose,
  version,
  onSupport,
  isGuardian = false,
  onOpenAiRhythm,
  onOpenSupporter,
}: AboutModalProps) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={copy.title}
      footer={
        <>
          <Button variant="quiet" onClick={onSupport}>
            {copy.support}
          </Button>
          <Button onClick={onClose}>{copy.close}</Button>
        </>
      }
    >
      <div className="zs-stack">
        <div className="zs-supporter-hero">
          <WatchdogMascot state="protected" size={48} guardian={isGuardian} decorative />
          <div className="zs-supporter-hero__body">
            <div className="zs-supporter-hero__title">
              <span className="zs-t-heading">
                {copy.version} <Mono>v{version}</Mono>
              </span>
              {isGuardian && <Badge tone="warn">Страж Заставы</Badge>}
            </div>
            <p className="zs-t-caption" style={{ color: "var(--ink-2)", margin: 0 }}>
              {copy.text}
            </p>
          </div>
        </div>

        <p className="zs-modal-text">{copy.privacy}</p>
        <p className="zs-t-caption" style={{ color: "var(--ink-3)", margin: 0 }}>
          Застава не связана с Anthropic, OpenAI и Google. Названия и знаки принадлежат их владельцам.
        </p>

        {(onOpenAiRhythm || onOpenSupporter) && (
          <Card>
            <Rows>
              {onOpenAiRhythm && (
                <Row
                  icon="pulse"
                  title="Ваша неделя в ИИ / AI-ритм"
                  sub="Локальная карточка вашего ритма и сработавших щитов"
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
                  title="Поддержать проект"
                  sub={
                    isGuardian
                      ? "Статус «Страж Заставы» активен на этом устройстве"
                      : "Цель 1 (Apple Developer) собрана · Цель 2: подпись Windows · всё бесплатно"
                  }
                  trail={
                    <Button size="sm" variant="secondary" onClick={onOpenSupporter}>
                      Открыть
                    </Button>
                  }
                />
              )}
            </Rows>
          </Card>
        )}

        <Card title="Веб-инструменты и Telegram">
          <Rows>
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
              sub="Готовые маршруты, подарок другу (Прокси для ИИ) и поддержка проекта"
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
        </Card>
      </div>
    </Modal>
  );
}
