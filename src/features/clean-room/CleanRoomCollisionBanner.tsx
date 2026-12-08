import { Banner, Button } from "../../ui";

export interface CleanRoomCollisionBannerProps {
  mode: "create" | "audit";
  conflictProfileLabel: string;
  exitIpLabel?: string | null;
  isUnusedDuplicate?: boolean;
  busy?: boolean;
  onOpenConflictRoom: () => void;
  onChooseOtherRoute: () => void;
  onDeleteUnusedDuplicate?: () => void;
}

/**
 * Понятная карточка коллизии Чистой комнаты (§11.4):
 * объясняет, какая комната держит IP/маршрут и что в ней уже работают все AI.
 */
export function CleanRoomCollisionBanner({
  mode,
  conflictProfileLabel,
  exitIpLabel,
  isUnusedDuplicate = false,
  busy = false,
  onOpenConflictRoom,
  onChooseOtherRoute,
  onDeleteUnusedDuplicate,
}: CleanRoomCollisionBannerProps) {
  const title =
    mode === "create"
      ? `Этот маршрут уже держит комната «${conflictProfileLabel}»`
      : `Адрес уже используется комнатой «${conflictProfileLabel}»`;

  const description =
    mode === "create"
      ? `В комнате «${conflictProfileLabel}»${exitIpLabel ? ` (${exitIpLabel})` : ""} уже работают все нейросети сразу (Claude, Gemini, ChatGPT). Откройте её или выберите другой маршрут для отдельного аккаунта.`
      : `1 комната = 1 личность браузера для всех AI сразу. В «${conflictProfileLabel}» уже можно запускать и Claude, и Gemini, и ChatGPT. Для второго аккаунта привяжите другой ключ/маршрут.`;

  return (
    <Banner tone="warn" title={title}>
      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        <p style={{ margin: 0, fontSize: 13, lineHeight: "18px" }}>{description}</p>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
          <Button size="sm" variant="primary" disabled={busy} onClick={onOpenConflictRoom}>
            Открыть комнату «{conflictProfileLabel}»
          </Button>
          <Button size="sm" variant="secondary" disabled={busy} onClick={onChooseOtherRoute}>
            {mode === "create" ? "Выбрать другой маршрут" : "Привязать другой маршрут"}
          </Button>
          {mode === "audit" && isUnusedDuplicate && onDeleteUnusedDuplicate && (
            <Button size="sm" variant="quiet" disabled={busy} onClick={onDeleteUnusedDuplicate}>
              Удалить неиспользованный дубликат
            </Button>
          )}
        </div>
      </div>
    </Banner>
  );
}
