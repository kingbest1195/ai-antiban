import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import type { CleanRoomProfile, CleanRoomState, DetectedBrowser, RouteView } from "../../types";
import {
  createCleanProfile,
  deleteCleanProfile,
  discoverCleanBrowsers,
  getCleanRoomCdpTzFallback,
  launchCleanBrowser,
  markCleanProfileTainted,
  setCleanRoomCdpTzFallback,
  untaintCleanRoomIp,
  updateCleanProfileRoute,
} from "../../utils/api";
import { openExternal } from "../../utils/opener";
import { Button, Card, ConfirmModal, EmptyState, HintCard, InfoTip, Switch } from "../../ui";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import { cleanRoom as copy } from "../../shared/copy/ru/cleanRoom";
import { isWindowsPlatform } from "../../shared/lib/platform";
import { QuarantineOverrideModal } from "../subscription/QuarantineOverrideModal";
import { useQuarantineGuard } from "../subscription/useQuarantineGuard";
import { pickPreferredActiveRouteId } from "./auditRadarModel";
import { CleanRoomV4CreateForm } from "./CleanRoomV4CreateForm";
import { CleanRoomV4ProfileItem } from "./CleanRoomV4ProfileItem";
import { CleanRoomV4TaintedList } from "./CleanRoomV4TaintedList";
import type { RoomPurpose } from "./cleanRoomCollision";
import { DIRECT_VALUE, buildRouteSelectOptions } from "./sandboxProfileHelpers";

export interface CleanRoomV4SandboxCardProps {
  profiles: readonly CleanRoomProfile[];
  activeProfileId: string | null;
  routes?: readonly RouteView[];
  defaultRouteId?: string | null;
  taintedIps?: Record<string, number>;
  hideIpMode?: boolean;
  readyToLaunch: boolean;
  manualKillswitch?: boolean;
  initialBrowsers?: DetectedBrowser[];
  onSelectProfile: (profileId: string) => void;
  onProfilesChanged?: (nextState?: CleanRoomState) => Promise<unknown> | void;
  onProfileLaunched?: (profile: CleanRoomProfile) => void;
  onNavigateToConnect?: () => void;
  openCreateTrigger?: number;
  quarantineRefreshKey?: number;
  dismissedHints?: readonly string[];
  onDismissHint?: (hintId: string) => void;
  toast?: ShowToast;
}

/** Карточка DS v4 «Песочницы браузера»: 1 комната = 1 личность/IP (§11.4) + 100% функций v3.4.3 (§11.5 #17). */
export function CleanRoomV4SandboxCard({
  profiles,
  activeProfileId,
  routes = [],
  defaultRouteId = null,
  taintedIps = {},
  hideIpMode = false,
  readyToLaunch,
  manualKillswitch = false,
  initialBrowsers,
  onSelectProfile,
  onProfilesChanged,
  onProfileLaunched,
  onNavigateToConnect,
  openCreateTrigger = 0,
  quarantineRefreshKey = 0,
  dismissedHints,
  onDismissHint,
  toast,
}: CleanRoomV4SandboxCardProps) {
  const [browsers, setBrowsers] = useState<DetectedBrowser[]>(initialBrowsers ?? []);
  const [browsersLoaded, setBrowsersLoaded] = useState<boolean>(initialBrowsers !== undefined);
  const [showCreate, setShowCreate] = useState<boolean>(false);
  const [purpose, setPurpose] = useState<RoomPurpose>(profiles.length === 0 ? "primary" : "separate");
  const [label, setLabel] = useState<string>("");
  const [provider, setProvider] = useState<string>("anthropic");
  const [engine, setEngine] = useState<string>(initialBrowsers?.find((b) => b.available)?.engine ?? "chrome");
  const [manualRouteChoice, setManualRouteChoice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<CleanRoomProfile | null>(null);
  const [confirmTaint, setConfirmTaint] = useState<CleanRoomProfile | null>(null);
  const [taintExitIpOnDelete, setTaintExitIpOnDelete] = useState<boolean>(false);
  const [taintedOpen, setTaintedOpen] = useState<boolean>(false);
  const [cdpTzFallback, setCdpTzFallback] = useState<boolean>(false);
  const [cdpTzBusy, setCdpTzBusy] = useState<boolean>(false);
  const quarantine = useQuarantineGuard({ profileId: activeProfileId, refreshKey: quarantineRefreshKey });

  const loadBrowsers = useCallback(async () => {
    try {
      const list = await discoverCleanBrowsers();
      setBrowsers(list);
      const firstAvail = list.find((b) => b.available);
      if (firstAvail) {
        setEngine((prev) => (list.some((b) => b.engine === prev && b.available) ? prev : firstAvail.engine));
      }
    } finally {
      setBrowsersLoaded(true);
    }
  }, []);

  useEffect(() => {
    if (initialBrowsers === undefined) void loadBrowsers();
  }, [initialBrowsers, loadBrowsers]);

  useEffect(() => {
    let active = true;
    void getCleanRoomCdpTzFallback()
      .then((val) => {
        if (active) setCdpTzFallback(Boolean(val));
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const handleToggleCdpTz = async (next: boolean) => {
    if (cdpTzBusy) return;
    setCdpTzBusy(true);
    try {
      const saved = await setCleanRoomCdpTzFallback(next);
      setCdpTzFallback(saved);
      toast?.(
        "Настройка часового пояса песочницы обновлена",
        saved
          ? "CDP-подмена часового пояса включена для новых запусков."
          : "CDP-подмена часового пояса выключена (рекомендуется для Windows).",
        "info",
      );
    } catch (err) {
      toast?.(copy.sandbox.toast.error, humanizeErrorText(err), "error");
    } finally {
      setCdpTzBusy(false);
    }
  };

  useEffect(() => {
    if (openCreateTrigger > 0) setShowCreate(true);
  }, [openCreateTrigger]);

  const routeChoice =
    manualRouteChoice === DIRECT_VALUE ||
    (manualRouteChoice !== null && routes.some((r) => r.id === manualRouteChoice))
      ? manualRouteChoice
      : (pickPreferredActiveRouteId(routes, defaultRouteId) ?? DIRECT_VALUE);

  const availableBrowsers = browsers.filter((b) => b.available);
  const noBrowsers = browsersLoaded && availableBrowsers.length === 0;

  const runAction = async (key: string, fn: () => Promise<void>) => {
    if (busyId) return;
    setBusyId(key);
    try {
      await fn();
    } catch (err) {
      toast?.(copy.sandbox.toast.error, humanizeErrorText(err), "error");
    } finally {
      setBusyId(null);
    }
  };

  const handleCreate = (e: FormEvent) => {
    e.preventDefault();
    const defaultLabel =
      purpose === "primary" ? "Основная (все AI)" : `Аккаунт ${profiles.length + 1}`;
    const resolvedLabel = label.trim() || defaultLabel;
    const duplicate = profiles.some(
      (p) => p.label.trim().toLowerCase() === resolvedLabel.toLowerCase(),
    );
    if (duplicate) {
      toast?.(
        copy.sandbox.toast.error,
        "Профиль с таким названием уже существует. Выберите уникальное имя.",
        "error",
      );
      return;
    }
    void runAction("__create__", async () => {
      const created = await createCleanProfile({
        label: resolvedLabel,
        provider,
        browser_engine: engine,
        bound_route_id: routeChoice === DIRECT_VALUE ? null : routeChoice,
      });
      setLabel("");
      setManualRouteChoice(null);
      setShowCreate(false);
      onSelectProfile(created.id);
      toast?.(copy.sandbox.toast.created, created.label, "success");
      await onProfilesChanged?.();
    });
  };

  const handleDeleteConfirm = () => {
    if (!confirmDelete) return;
    const target = confirmDelete;
    const shouldTaint = taintExitIpOnDelete;
    void runAction("__delete__", async () => {
      const nextState = await deleteCleanProfile(target.id, shouldTaint);
      toast?.(copy.sandbox.toast.deleted, target.label, "info");
      setConfirmDelete(null);
      setTaintExitIpOnDelete(false);
      await onProfilesChanged?.(nextState);
    });
  };

  const handleChangeProfileRoute = (profileId: string, nextValue: string) => {
    const nextRouteId = nextValue === DIRECT_VALUE ? null : nextValue;
    quarantine.guardRouteSwitch(() =>
      runAction(`__route__:${profileId}`, async () => {
        await updateCleanProfileRoute(profileId, nextRouteId);
        toast?.(copy.sandbox.profileCard.routeUpdatedTitle, copy.sandbox.profileCard.routeUpdatedText, "success");
        await onProfilesChanged?.();
      }),
    );
  };

  const taintedEntries = Object.keys(taintedIps);
  const routeSelectOptions = buildRouteSelectOptions(routes, hideIpMode, copy.sandbox.form.directOption);

  return (
    <Card
      title={<span className="cr-title-inline"><span>{copy.sandbox.title}</span><InfoTip title={copy.sandbox.tipTitle} text={copy.sandbox.tipText} /></span>}
      aside={!noBrowsers ? <Button size="sm" variant={showCreate ? "quiet" : "secondary"} onClick={() => setShowCreate((v) => !v)}>{showCreate ? copy.sandbox.cancelBtn : copy.sandbox.createBtn}</Button> : undefined}
    >
      <p className="zs-t-caption cr-lead">
        1 комната = 1 IP и 1 личность браузера для всех AI сразу (Claude, Gemini, ChatGPT).
      </p>

      {noBrowsers ? (
        <EmptyState
          mascotState="sleep"
          mascotSize={64}
          title={copy.sandbox.noBrowsers.title}
          description={copy.sandbox.noBrowsers.text}
          primaryAction={
            <div className="cr-row-inline">
              {copy.sandbox.noBrowsers.downloads.map((d) => (
                <Button key={d.id} size="sm" icon="download" onClick={() => void openExternal(d.url)}>
                  {d.label}
                </Button>
              ))}
            </div>
          }
          secondaryAction={
            <Button size="sm" variant="quiet" icon="refresh" onClick={() => void loadBrowsers()}>
              {copy.sandbox.noBrowsers.refresh}
            </Button>
          }
        />
      ) : (
        <>
          {showCreate && (
            <CleanRoomV4CreateForm
              profiles={profiles}
              routes={routes}
              browsers={browsers}
              availableBrowsers={availableBrowsers}
              hideIpMode={hideIpMode}
              purpose={purpose}
              label={label}
              provider={provider}
              engine={engine}
              routeChoice={routeChoice}
              busy={busyId === "__create__"}
              onPurposeChange={setPurpose}
              onLabelChange={setLabel}
              onProviderChange={setProvider}
              onEngineChange={setEngine}
              onRouteChoiceChange={setManualRouteChoice}
              onSelectConflictProfile={(id) => {
                onSelectProfile(id);
                setShowCreate(false);
              }}
              onNavigateToConnect={onNavigateToConnect}
              onSubmit={handleCreate}
            />
          )}

          {profiles.length === 0 ? (
            <EmptyState
              icon="globe"
              title={copy.sandbox.emptyProfiles.title}
              description={copy.sandbox.emptyProfiles.text}
              primaryAction={
                <Button variant={showCreate ? "secondary" : "primary"} onClick={() => setShowCreate(true)}>
                  {copy.sandbox.emptyProfiles.cta}
                </Button>
              }
            />
          ) : (
            <ul className="cr-profile-list">
              {profiles.map((profile) => (
                <CleanRoomV4ProfileItem
                  key={profile.id}
                  profile={profile}
                  isActive={profile.id === activeProfileId}
                  showCreate={showCreate}
                  routeSelectOptions={routeSelectOptions}
                  directValue={DIRECT_VALUE}
                  hideIpMode={hideIpMode}
                  readyToLaunch={readyToLaunch}
                  manualKillswitch={manualKillswitch}
                  busyId={busyId}
                  onChangeRoute={handleChangeProfileRoute}
                  onLaunch={(target) =>
                    void runAction(target.id, async () => {
                      const res = await launchCleanBrowser(target.id);
                      toast?.(copy.sandbox.toast.launched, copy.sandbox.toast.launchedText(res.browser_engine, res.alias_port), "success");
                      onProfileLaunched?.(target);
                      await onProfilesChanged?.();
                    })
                  }
                  onSelectProfile={onSelectProfile}
                  onRequestTaint={setConfirmTaint}
                  onRequestDelete={(target) => {
                    setTaintExitIpOnDelete(false);
                    setConfirmDelete(target);
                  }}
                />
              ))}
            </ul>
          )}

          {isWindowsPlatform() && (
            <div className="cr-cdp-tz-row">
              <div className="cr-cdp-tz-row__info">
                <p className="cr-cdp-tz-row__title">Подмена часового пояса в браузере (CDP)</p>
                <p className="cr-cdp-tz-row__sub">
                  Только если системный пояс не помог (на Windows по умолчанию выкл., чтобы не триггерить Cloudflare)
                </p>
              </div>
              <Switch
                checked={cdpTzFallback}
                disabled={cdpTzBusy}
                aria-label="Подмена часового пояса в браузере (CDP)"
                onChange={(next) => void handleToggleCdpTz(next)}
              />
            </div>
          )}

          <HintCard
            hintId={copy.sandbox.chromeFlagHint.id}
            title={copy.sandbox.chromeFlagHint.title}
            body={copy.sandbox.chromeFlagHint.body}
            dismissedHints={dismissedHints}
            onDismiss={(id) => onDismissHint?.(id)}
            className="cr-sandbox-hint"
          />
          <p className="cr-honesty-note">{copy.audit.honestyNote}</p>

          <CleanRoomV4TaintedList
            taintedEntries={taintedEntries}
            hideIpMode={hideIpMode}
            open={taintedOpen}
            busyId={busyId}
            onToggle={() => setTaintedOpen((v) => !v)}
            onUntaint={(ip, displayIp) =>
              void runAction(`__untaint__:${ip}`, async () => {
                const nextState = await untaintCleanRoomIp(ip);
                toast?.(copy.audit.untaintToastTitle, copy.audit.untaintToastText(displayIp), "success");
                await onProfilesChanged?.(nextState);
              })
            }
          />
        </>
      )}

      <ConfirmModal
        open={confirmTaint !== null}
        title={copy.sandbox.profileCard.taintTitle}
        confirmLabel={copy.sandbox.profileCard.taintConfirm}
        busy={busyId === confirmTaint?.id}
        onConfirm={() => {
          if (!confirmTaint) return;
          const target = confirmTaint;
          void runAction(target.id, async () => {
            await markCleanProfileTainted(target.id, "marked_by_user");
            toast?.(copy.sandbox.toast.tainted, copy.sandbox.toast.taintedText, "warning");
            setConfirmTaint(null);
            await onProfilesChanged?.();
          });
        }}
        onCancel={() => setConfirmTaint(null)}
      >
        <p style={{ margin: 0 }}>{confirmTaint ? copy.sandbox.profileCard.taintText(confirmTaint.label) : ""}</p>
      </ConfirmModal>

      <ConfirmModal
        open={confirmDelete !== null}
        title={copy.sandbox.profileCard.deleteTitle}
        confirmLabel={copy.sandbox.profileCard.deleteConfirm}
        busy={busyId === "__delete__"}
        onConfirm={handleDeleteConfirm}
        onCancel={() => {
          setConfirmDelete(null);
          setTaintExitIpOnDelete(false);
        }}
      >
        <p style={{ margin: 0 }}>{confirmDelete ? copy.sandbox.profileCard.deleteText(confirmDelete.label) : ""}</p>
        {confirmDelete?.last_exit_ip && (
          <label className="cr-checkbox-label">
            <input type="checkbox" checked={taintExitIpOnDelete} onChange={(e) => setTaintExitIpOnDelete(e.target.checked)} />
            <span>{copy.sandbox.profileCard.deleteTaintCheckbox}</span>
          </label>
        )}
      </ConfirmModal>

      <QuarantineOverrideModal
        open={quarantine.overrideModalOpen}
        remainingHours={quarantine.quarantineStatus?.remainingHours ?? 72}
        busy={quarantine.overriding}
        onCancel={quarantine.cancelOverride}
        onConfirm={() => void quarantine.confirmOverrideAndRun()}
      />
    </Card>
  );
}
