import { tunnel as copy } from "../../shared/copy/ru";
import type { TunnelProfileSummaryDto } from "../../types/tunnel";
import { Badge, Button, Collapse, Flag, Icon, Spinner, cx } from "../../ui";
import { formatServerCountRu } from "../tunnel/tunnelHelpers";
import { useArmedDelete, type ArmedDeleteController } from "./useArmedDelete";

function formatUpdatedLabel(updatedAt: number): string | null {
  if (!updatedAt || updatedAt <= 0) return null;
  const dt = new Date(updatedAt * 1000);
  if (dt.toDateString() === new Date().toDateString()) {
    return `обновлена в ${dt.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" })}`;
  }
  return `обновлена ${dt.toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit" })}`;
}

/** Пилюля задержки: от 200 мс — warn (жёлтый), ниже 200 мс — ok (зелёный). */
export function LatencyPill({ delayMs }: { delayMs?: number | null }) {
  if (typeof delayMs !== "number") {
    return <Badge tone="neutral" mono data-testid="tunnel-server-ping">—</Badge>;
  }
  return (
    <Badge tone={delayMs >= 200 ? "warn" : "ok"} mono data-testid="tunnel-server-ping">
      {copy.servers.pingMs(delayMs)}
    </Badge>
  );
}

/** Кнопка удаления с 2-клик подтверждением («Удалить?» на 4 с). */
export function ArmedDeleteButton({
  armed,
  disabled,
  ariaLabel,
  title,
  testId,
  onClick,
}: {
  armed: boolean;
  disabled?: boolean;
  ariaLabel: string;
  title: string;
  testId?: string;
  onClick: () => void;
}) {
  if (armed) {
    return (
      <button
        type="button"
        className="zc-arm-btn"
        disabled={disabled}
        aria-label={`Подтвердить: ${ariaLabel}`}
        title="Нажмите ещё раз для удаления"
        onClick={onClick}
        data-testid={testId}
        data-armed="true"
      >
        Удалить?
      </button>
    );
  }
  return (
    <Button
      size="sm"
      variant="quiet"
      iconOnly
      icon="x"
      aria-label={ariaLabel}
      title={title}
      disabled={disabled}
      onClick={onClick}
      data-testid={testId}
      data-armed="false"
    />
  );
}

/** Вспомогательный обработчик 2-клик удаления. */
export function runArmedDelete(armCtrl: ArmedDeleteController, id: string, onConfirm: () => void): void {
  if (armCtrl.isArmed(id)) {
    armCtrl.clear();
    onConfirm();
    return;
  }
  armCtrl.arm(id);
}

export interface SubscriptionGroupCardProps {
  profile: TunnelProfileSummaryDto;
  open: boolean;
  activeNode: string | null | undefined;
  isTunnelRunning: boolean;
  busyNode: boolean;
  busyPing: boolean;
  busyRefresh: boolean;
  busyDeleteKey: string | null;
  armedDelete?: ArmedDeleteController;
  onToggleOpen: () => void;
  onSelectNode: (profileId: string, nodeName: string) => void;
  onRefresh: () => void;
  onPing: () => void;
  onDeleteProfile: () => void;
  onDeleteNode: (nodeName: string) => void;
}

/** Сворачиваемая карточка подписки с 2-клик удалением, «Проверить» и SVG-флагами. */
export function SubscriptionGroupCard({
  profile,
  open,
  activeNode,
  isTunnelRunning,
  busyNode,
  busyPing,
  busyRefresh,
  busyDeleteKey,
  armedDelete,
  onToggleOpen,
  onSelectNode,
  onRefresh,
  onPing,
  onDeleteProfile,
  onDeleteNode,
}: SubscriptionGroupCardProps) {
  const localArmed = useArmedDelete();
  const armCtrl = armedDelete ?? localArmed;
  const updatedLabel = formatUpdatedLabel(profile.updated_at);
  const profileArmId = `profile:${profile.id}`;
  const deletingProfile = busyDeleteKey === profileArmId;
  const metaLabel = [formatServerCountRu(profile.nodes.length), updatedLabel].filter(Boolean).join(", ");

  return (
    <div className="zl-group zc-sub-group" data-testid={`subscription-group-${profile.id}`}>
      <div className="zl-group__head">
        <button
          type="button"
          className="zl-group__toggle"
          aria-expanded={open}
          title={updatedLabel ?? undefined}
          onClick={onToggleOpen}
          data-testid={`subscription-toggle-${profile.id}`}
        >
          <Icon name="chev" size={14} className={cx("zl-group__chev", open && "zl-group__chev--open")} />
          <span className="zc-sub-group__head-text">
            <span className="zl-group__title">{profile.name}</span>
            <span className="zl-group__updated">{metaLabel}</span>
          </span>
        </button>

        <div className="zl-group__actions">
          {profile.has_source_url && (
            <Button
              size="sm"
              variant="secondary"
              icon={busyRefresh ? undefined : "refresh"}
              disabled={busyRefresh || busyPing || deletingProfile}
              onClick={onRefresh}
              data-testid={`subscription-refresh-${profile.id}`}
              data-explain="tunnelNodeSelect"
            >
              {busyRefresh ? <Spinner size={12} /> : null}
              <span>Обновить</span>
            </Button>
          )}
          <Button
            size="sm"
            variant="secondary"
            icon={busyPing ? undefined : "pulse"}
            disabled={busyPing || busyRefresh || deletingProfile}
            onClick={onPing}
            data-testid={`subscription-ping-${profile.id}`}
            data-explain="tunnelNodeSelect"
          >
            {busyPing ? <Spinner size={12} /> : null}
            <span>Проверить</span>
          </Button>
          <ArmedDeleteButton
            armed={armCtrl.isArmed(profileArmId)}
            disabled={Boolean(busyDeleteKey)}
            ariaLabel={`Удалить подписку ${profile.name}`}
            title="Удалить подписку"
            testId={`subscription-delete-${profile.id}`}
            onClick={() => runArmedDelete(armCtrl, profileArmId, onDeleteProfile)}
          />
        </div>
      </div>

      <Collapse open={open}>
        <div className="zl-group__list" role="listbox" aria-label={profile.name}>
          {profile.nodes.map((node) => {
            const isSelected = activeNode === node.name || activeNode === node.display_name;
            const nodeArmId = `node:${profile.id}:${node.name}`;
            const deletingThis = busyDeleteKey === nodeArmId;
            const nodeTitle = node.display_name || node.name;
            return (
              <div
                key={node.name}
                className={cx("zl-row", "zl-row--node", isSelected && "zl-row--active", isSelected && isTunnelRunning && "zl-row--running")}
              >
                <button
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  disabled={busyNode || deletingThis}
                  className="zl-row__select"
                  onClick={() => onSelectNode(profile.id, node.name)}
                  data-testid="tunnel-server-row"
                  data-server-name={node.name}
                >
                  <span className="zl-row__main">
                    <Flag code={node.country_code} size="sm" />
                    <span className="zl-row__name">{nodeTitle}</span>
                  </span>
                </button>
                <div className="zl-row__trail">
                  <span
                    className="zl-row__meta"
                    onClick={() => { if (!busyNode && !deletingThis) onSelectNode(profile.id, node.name); }}
                  >
                    {node.protocol && <Badge tone="neutral" mono>{node.protocol}</Badge>}
                    <LatencyPill delayMs={node.latency_ms} />
                    <span className="zl-row__check" aria-hidden="true">
                      {isSelected && <Icon name="check" size={14} />}
                    </span>
                  </span>
                  <ArmedDeleteButton
                    armed={armCtrl.isArmed(nodeArmId)}
                    disabled={Boolean(busyDeleteKey)}
                    ariaLabel={`Удалить сервер ${nodeTitle}`}
                    title="Удалить сервер"
                    testId={`node-delete-${node.name}`}
                    onClick={() => runArmedDelete(armCtrl, nodeArmId, () => onDeleteNode(node.name))}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </Collapse>
    </div>
  );
}
