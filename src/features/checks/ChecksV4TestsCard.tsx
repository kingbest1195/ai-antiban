import { Button, Card, Row, Rows } from "../../ui";
import { checks as copy } from "../../shared/copy/ru";
import type { ExplainTargetProps } from "../mascot";

export interface ChecksV4TestsCardProps {
  onOpenCrashTest?: () => void;
  onSimulate?: () => void;
  crashExplain: ExplainTargetProps | { "data-explain": "crash" };
}

/** Нижняя карточка экрана «Проверки» DS v4: тест обрыва VPN и демо-симуляция. */
export function ChecksV4TestsCard({
  onOpenCrashTest,
  onSimulate,
  crashExplain,
}: ChecksV4TestsCardProps) {
  return (
    <Card>
      <Rows>
        <Row
          icon="pulse"
          title="Тест обрыва VPN"
          sub="Покажем, как Застава остановит запросы, если VPN внезапно пропадёт. Сеть не трогаем."
          trail={
            <Button size="sm" onClick={onOpenCrashTest} {...crashExplain}>
              Показать
            </Button>
          }
        />
        <Row
          icon="shield"
          title={copy.tests.demoTitle}
          sub={copy.tests.demoSub}
          trail={
            <Button size="sm" variant="secondary" onClick={onSimulate} {...crashExplain}>
              Демо
            </Button>
          }
        />
      </Rows>
    </Card>
  );
}
