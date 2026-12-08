import type { FormEvent } from "react";
import type { CleanRoomProfile, DetectedBrowser, RouteView } from "../../types";
import { Button, Field, InfoTip, Segmented, Select } from "../../ui";
import type { SegmentedOption } from "../../ui";
import { cleanRoom as copy } from "../../shared/copy/ru/cleanRoom";
import { formatIp } from "../../shared/lib/format";
import { CleanRoomCollisionBanner } from "./CleanRoomCollisionBanner";
import {
  findRouteConflictForCreation,
  pickNextFreeRouteId,
  type RoomPurpose,
} from "./cleanRoomCollision";
import { DIRECT_VALUE, buildRouteSelectOptions } from "./sandboxProfileHelpers";

const PURPOSE_OPTIONS: SegmentedOption<RoomPurpose>[] = [
  { value: "primary", label: "Основная (все AI)" },
  { value: "separate", label: "Отдельный аккаунт (другой IP)" },
];

export interface CleanRoomV4CreateFormProps {
  profiles: readonly CleanRoomProfile[];
  routes: readonly RouteView[];
  browsers: readonly DetectedBrowser[];
  availableBrowsers: readonly DetectedBrowser[];
  hideIpMode: boolean;
  purpose: RoomPurpose;
  label: string;
  provider: string;
  engine: string;
  routeChoice: string;
  busy: boolean;
  onPurposeChange: (purpose: RoomPurpose) => void;
  onLabelChange: (val: string) => void;
  onProviderChange: (val: string) => void;
  onEngineChange: (val: string) => void;
  onRouteChoiceChange: (val: string) => void;
  onSelectConflictProfile: (profileId: string) => void;
  onNavigateToConnect?: () => void;
  onSubmit: (e: FormEvent) => void;
}

/** Форма создания комнаты DS v4 по модели §11.4 «1 комната = 1 личность / 1 IP для всех AI». */
export function CleanRoomV4CreateForm({
  profiles,
  routes,
  browsers,
  availableBrowsers,
  hideIpMode,
  purpose,
  label,
  provider,
  engine,
  routeChoice,
  busy,
  onPurposeChange,
  onLabelChange,
  onProviderChange,
  onEngineChange,
  onRouteChoiceChange,
  onSelectConflictProfile,
  onNavigateToConnect,
  onSubmit,
}: CleanRoomV4CreateFormProps) {
  const routeSelectOptions = buildRouteSelectOptions(
    routes,
    hideIpMode,
    copy.sandbox.form.directOption,
  );
  const conflict = findRouteConflictForCreation(routeChoice, profiles, routes, DIRECT_VALUE);
  const conflictIpLabel = conflict?.exitIp ? formatIp(conflict.exitIp, hideIpMode) : null;

  const handleChooseOtherRoute = () => {
    const nextFree = pickNextFreeRouteId(routeChoice, profiles, routes, DIRECT_VALUE);
    if (nextFree) {
      onRouteChoiceChange(nextFree);
    } else if (onNavigateToConnect) {
      onNavigateToConnect();
    }
  };

  return (
    <form className="cr-form" onSubmit={onSubmit}>
      <p className="cr-form__title">Новая комната</p>
      <p className="zs-t-caption" style={{ margin: 0, color: "var(--ink-2)" }}>
        1 комната = 1 IP и 1 личность браузера для всех нейросетей сразу (Claude, Gemini, ChatGPT).
        Вторая комната нужна только с отдельным ключом/IP — для второго аккаунта или переключения лимитов.
      </p>

      <Segmented<RoomPurpose>
        aria-label="Назначение комнаты"
        value={purpose}
        onChange={onPurposeChange}
        options={PURPOSE_OPTIONS}
      />

      <p className="zs-t-caption" style={{ margin: 0, color: "var(--ink-3)" }}>
        {purpose === "primary"
          ? "Основная комната: единый профиль браузера для всех AI на выбранном маршруте."
          : "Отдельный аккаунт: выберите свободный ключ или прокси с другим IP-адресом."}
      </p>

      <Field
        label={copy.sandbox.form.labelField}
        value={label}
        onChange={(e) => onLabelChange(e.target.value)}
        placeholder={purpose === "primary" ? "Например: Основная · все AI" : "Например: Второй аккаунт · US"}
      />

      <Select
        label={copy.sandbox.form.routeField}
        value={routeChoice}
        onChange={(e) => onRouteChoiceChange(e.target.value)}
        help={
          <span className="cr-row-inline">
            <InfoTip title={copy.sandbox.form.routeTipTitle} text={copy.sandbox.form.routeTipText} />
            <span>{routeChoice === DIRECT_VALUE ? copy.sandbox.form.directWarning : ""}</span>
          </span>
        }
        options={routeSelectOptions}
      />

      {conflict && (
        <CleanRoomCollisionBanner
          mode="create"
          conflictProfileLabel={conflict.conflictProfile.label}
          exitIpLabel={conflictIpLabel}
          onOpenConflictRoom={() => onSelectConflictProfile(conflict.conflictProfile.id)}
          onChooseOtherRoute={handleChooseOtherRoute}
        />
      )}

      {routeChoice === DIRECT_VALUE && !conflict && (
        <div className="cr-inline-note">
          <p className="zs-t-caption" style={{ margin: 0 }}>
            <strong>{copy.sandbox.profileCard.routeDirect}:</strong> {copy.sandbox.form.directWarning}
          </p>
        </div>
      )}

      <Select
        label={copy.sandbox.form.browserField}
        value={engine}
        onChange={(e) => onEngineChange(e.target.value)}
        options={(availableBrowsers.length > 0 ? availableBrowsers : browsers).map((b) => ({
          value: b.engine,
          label: b.available ? b.display_name : `${b.display_name} (не найден)`,
          disabled: !b.available,
        }))}
      />

      <Select
        label="Стартовый сервис (вторично)"
        value={provider}
        onChange={(e) => onProviderChange(e.target.value)}
        options={[
          { value: "anthropic", label: copy.sandbox.providers.anthropic },
          { value: "openai", label: copy.sandbox.providers.openai },
          { value: "gemini", label: copy.sandbox.providers.gemini },
          { value: "custom", label: copy.sandbox.providers.custom },
        ]}
      />

      <Button type="submit" variant="primary" disabled={busy}>
        {busy ? copy.sandbox.form.creating : copy.sandbox.form.submit}
      </Button>
    </form>
  );
}
