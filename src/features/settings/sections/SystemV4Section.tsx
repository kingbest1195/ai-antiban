import type { CliMode, OsTzSyncStatus } from "../../../types";
import { Banner, Button, Row, Rows, Segmented, Switch } from "../../../ui";
import type { SegmentedOption } from "../../../ui";
import { settings as copy } from "../../../shared/copy/ru";
import { useExplainProps, useShellV4Explain } from "../../shell-v4";

const CLI_MODE_OPTIONS: SegmentedOption<CliMode>[] = (
  ["ai_only", "global_terminal"] as const
).map((value) => ({
  value,
  label: copy.terminal.mode.options[value],
  explainKey: value === "global_terminal" ? "term" : undefined,
}));

export interface SystemV4SectionProps {
  cliMode: CliMode;
  terminalBusy: boolean;
  onCliModeChange: (next: CliMode) => void;
  editorTz: boolean;
  editorTzBusy: boolean;
  onToggleEditorTz: () => void;
  keepTzOnExit: boolean;
  keepTzBusy: boolean;
  onToggleKeepTzOnExit: () => void;
  osTzStatus: OsTzSyncStatus | null;
  osTzLoading: boolean;
  osTzError: string | null;
  onSyncOsTimezone: () => Promise<unknown>;
  onRestoreOsTimezone: () => Promise<unknown>;
  onOpenOsClock?: () => void;
  splitVpn: boolean;
  splitVpnBusy: boolean;
  onToggleSplitVpn: () => void;
  hideIpMode: boolean;
  onToggleHideIpMode?: () => void;
  cleaningProxy: boolean;
  proxyResult: { ok: boolean; text: string } | null;
  onRequestCleanProxy: () => void;
}

/** Секция «Компьютер и система» DS v4: TZ, keepTzOnExit, editorTz, splitVpn, hideIpMode, CLI, сброс прокси. */
export function SystemV4Section({
  cliMode,
  terminalBusy: _terminalBusy,
  onCliModeChange,
  editorTz,
  editorTzBusy,
  onToggleEditorTz,
  keepTzOnExit,
  keepTzBusy,
  onToggleKeepTzOnExit,
  osTzStatus,
  osTzLoading,
  osTzError,
  onSyncOsTimezone,
  onRestoreOsTimezone,
  onOpenOsClock,
  splitVpn,
  splitVpnBusy,
  onToggleSplitVpn,
  hideIpMode,
  onToggleHideIpMode,
  cleaningProxy,
  proxyResult,
  onRequestCleanProxy,
}: SystemV4SectionProps) {
  const shellExplain = useShellV4Explain();
  const proxyExplain = useExplainProps("proxy");

  const tzSub = osTzStatus?.synced
    ? `${copy.terminal.osTz.synced(osTzStatus.original_os_tz, osTzStatus.synced_target_tz)} — ${copy.terminal.osTz.restartHint}`
    : osTzStatus?.already_matches_target
      ? copy.terminal.osTz.alreadyMatches(osTzStatus.current_os_tz ?? osTzStatus.target_tz ?? null)
      : copy.terminal.osTz.notSynced(osTzStatus?.current_os_tz ?? null);

  return (
    <section className="za-settings-group">
      <h2 className="zs-overline">Компьютер и система</h2>
      <div className="zs-card">
        <Rows>
          <Row
            className="zs-row--wrap zs-settings__tz-row"
            icon="globe"
            title={copy.terminal.osTz.title}
            sub={tzSub}
            trail={
              <div className="zs-settings__tz-actions">
                {osTzStatus?.synced ? (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={osTzLoading}
                    onClick={() => void onRestoreOsTimezone()}
                  >
                    {osTzLoading ? copy.terminal.osTz.restoringAction : copy.terminal.osTz.restoreAction}
                  </Button>
                ) : osTzStatus?.already_matches_target ? null : (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={osTzLoading}
                    onClick={() => void onSyncOsTimezone()}
                  >
                    {osTzLoading ? copy.terminal.osTz.syncingAction : copy.terminal.osTz.syncAction}
                  </Button>
                )}
                {onOpenOsClock && (
                  <Button
                    size="sm"
                    variant="quiet"
                    onClick={onOpenOsClock}
                    title="Открыть системные настройки времени ОС"
                    data-explain="Открыть системные настройки времени ОС"
                  >
                    Настройки ОС
                  </Button>
                )}
              </div>
            }
          />
          {osTzError && (
            <Banner tone="warn" title="Ошибка синхронизации часового пояса">
              {osTzError}
            </Banner>
          )}

          <Row
            icon="lock"
            title="Сохранять пояс после выхода"
            sub="Не возвращать исходный часовой пояс, когда закрываете Заставу или выключаете защиту"
            trail={
              <Switch
                checked={keepTzOnExit}
                disabled={keepTzBusy}
                onChange={onToggleKeepTzOnExit}
                aria-label="Сохранять пояс после выхода"
              />
            }
          />

          <Row
            icon="term"
            title="Пояс и язык для редакторов и терминала"
            sub="Claude Code, Gemini CLI и редакторы получат пояс страны выхода; системные часы не трогаем"
            trail={
              <Switch
                checked={editorTz}
                disabled={editorTzBusy}
                onChange={onToggleEditorTz}
                aria-label="Пояс и язык для редакторов и терминала"
              />
            }
          />

          <Row
            icon="shield"
            title="Ваш VPN пропускает только выбранные программы"
            sub="Включите, если сайты и банки должны идти мимо VPN — добавьте Заставу в исключения VPN"
            trail={
              <Switch
                checked={splitVpn}
                disabled={splitVpnBusy}
                onChange={onToggleSplitVpn}
                aria-label="Ваш VPN пропускает только выбранные программы"
              />
            }
          />

          <Row
            icon="shield"
            title="Скрывать IP-адрес"
            sub="Маскирует адрес в интерфейсе и исключениях (синхронизировано с Обзором)"
            trail={
              <Switch
                checked={hideIpMode}
                disabled={!onToggleHideIpMode}
                onChange={() => onToggleHideIpMode?.()}
                aria-label="Скрывать IP-адрес"
              />
            }
          />
        </Rows>

        <div className="zs-settings__subsection">
          <p className="zs-settings__label zs-settings__label--flush">{copy.terminal.mode.title}</p>
          <Segmented
            aria-label={copy.terminal.mode.label}
            options={CLI_MODE_OPTIONS}
            value={cliMode}
            onChange={onCliModeChange}
            getExplainProps={shellExplain?.getExplainProps}
          />
          <p className="zs-settings__hint" aria-live="polite">
            {copy.terminal.mode.hints[cliMode]}
          </p>
        </div>

        <div className="zs-settings__subsection">
          <Rows>
            <Row
              icon="power"
              title={copy.proxy.section}
              sub={copy.proxy.text}
              trail={
                <div {...proxyExplain}>
                  <Button
                    variant="danger"
                    size="sm"
                    disabled={cleaningProxy}
                    onClick={onRequestCleanProxy}
                  >
                    {cleaningProxy ? copy.proxy.working : copy.proxy.action}
                  </Button>
                </div>
              }
            />
          </Rows>
        </div>

        {proxyResult && (
          <Banner
            className="zs-settings__result"
            tone={proxyResult.ok ? "ok" : "danger"}
            role={proxyResult.ok ? "status" : "alert"}
            title={proxyResult.ok ? copy.proxy.done : copy.proxy.failed}
          >
            {proxyResult.text}
          </Banner>
        )}
      </div>
    </section>
  );
}
