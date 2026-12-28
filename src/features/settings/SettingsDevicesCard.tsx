import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Badge, Button, Row, Rows } from "../../ui";
import type { ShowToast } from "../../shared/hooks";
import { isTauri } from "../../utils/api/client";
import {
  CLIENT_SIGNALS_UPDATED_EVENT,
  getClientSignals,
  type ClientSignalsResponse,
} from "../../utils/api/clientSignals";
import { PairIphoneModal } from "../connect/PairIphoneModal";

export interface SettingsDevicesCardProps {
  onToast?: ShowToast;
  /** Опциональный начальный снимок сигналов (для тестов и SSR). */
  initialSignals?: ClientSignalsResponse | null;
}

/**
 * Секция «Устройства» в Настройках.
 * СТРОГО СКРЫТА при `!signals?.signals.ios_app.enabled` (spec-v5.1.0.md §B4).
 */
export function SettingsDevicesCard({ onToast, initialSignals = null }: SettingsDevicesCardProps) {
  const [signals, setSignals] = useState<ClientSignalsResponse | null>(initialSignals);
  const [pairOpen, setPairOpen] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const loadSignals = () => {
      void getClientSignals()
        .then((res) => {
          if (!cancelled) setSignals(res);
        })
        .catch(() => {});
    };
    loadSignals();
    if (!isTauri()) {
      return () => {
        cancelled = true;
      };
    }
    let unlisten: (() => void) | undefined;
    void listen(CLIENT_SIGNALS_UPDATED_EVENT, () => loadSignals())
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, []);

  const iosSignal = signals?.signals.ios_app;
  if (!iosSignal?.enabled) return null;

  const badgeText = iosSignal.badge_ru?.trim() || "iOS";
  const minVer = iosSignal.min_ios_version?.trim();

  return (
    <section
      className="za-settings-group za5-settings-devices"
      data-testid="settings-devices-section"
      aria-label="Устройства"
    >
      <h2 className="zs-overline">Устройства</h2>
      <div className="zs-card">
        <Rows>
          <Row
            icon="key"
            tone="ok"
            title="Подключить iPhone"
            sub={
              minVer
                ? `Перенесите серверы и настройки по QR, Wi-Fi или файлу. iOS ${minVer}+`
                : "Перенесите серверы и настройки по QR, Wi-Fi или файлу"
            }
            trail={
              <div className="zs-settings__badges">
                <Badge tone="ok">{badgeText}</Badge>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setPairOpen(true)}
                >
                  Подключить
                </Button>
              </div>
            }
          />
        </Rows>
      </div>

      <PairIphoneModal
        open={pairOpen}
        onClose={() => setPairOpen(false)}
        appStoreUrl={iosSignal.app_store_url}
        minIosVersion={iosSignal.min_ios_version}
        onToast={onToast}
      />
    </section>
  );
}
