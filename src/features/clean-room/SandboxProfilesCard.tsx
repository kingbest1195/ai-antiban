import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import type { CleanRoomProfile, CleanRoomState, DetectedBrowser, RouteView } from "../../types";
import {
  createCleanProfile, deleteCleanProfile, discoverCleanBrowsers, launchCleanBrowser,
  markCleanProfileTainted, untaintCleanRoomIp, updateCleanProfileRoute,
} from "../../utils/api";
import { openExternal } from "../../utils/opener";
import { Badge, Button, Card, ConfirmModal, EmptyState, ExpandRow, Field, HintCard, InfoTip, Mono, Rows, Select } from "../../ui";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import { cleanRoom as copy } from "../../shared/copy/ru/cleanRoom";
import { countryName } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import { QuarantineOverrideModal } from "../subscription/QuarantineOverrideModal";
import { useQuarantineGuard } from "../subscription/useQuarantineGuard";
import { QuotaProfileSwitcher } from "./QuotaProfileSwitcher";
import { pickPreferredActiveRouteId } from "./auditRadarModel";
import {
  DIRECT_VALUE, STATUS_TONE, buildRouteSelectOptions, nextScenarioLabel,
  providerLabel, resolveBoundRouteLabel, resolveSandboxBlockReason,
} from "./sandboxProfileHelpers";

export { resolveSandboxBlockReason };

export interface SandboxProfilesCardProps {
  profiles: readonly CleanRoomProfile[];
  activeProfileId: string | null;
  routes?: readonly RouteView[];
  defaultRouteId?: string | null;
  taintedIps?: Record<string, number>;
  hideIpMode?: boolean;
  readyToLaunch: boolean;
  manualKillswitch?: boolean;
  /** Предзагруженный список браузеров (для тестов и SSR). */
  initialBrowsers?: DetectedBrowser[];
  onSelectProfile: (profileId: string) => void;
  onProfilesChanged?: (nextState?: CleanRoomState) => Promise<unknown> | void;
  onProfileLaunched?: (profile: CleanRoomProfile) => void;
  openCreateTrigger?: number;
  quarantineRefreshKey?: number;
  dismissedHints?: readonly string[];
  onDismissHint?: (hintId: string) => void;
  toast?: ShowToast;
}

/** Карточка «Браузерная песочница (для веба)»: обнаружение Chromium, создание и запуск изолированных профилей. */
export function SandboxProfilesCard({
  profiles, activeProfileId, routes = [], defaultRouteId = null, taintedIps = {},
  hideIpMode = false, readyToLaunch, manualKillswitch = false, initialBrowsers,
  onSelectProfile, onProfilesChanged, onProfileLaunched, openCreateTrigger = 0,
  quarantineRefreshKey = 0, dismissedHints, onDismissHint, toast,
}: SandboxProfilesCardProps) {
  const [browsers, setBrowsers] = useState<DetectedBrowser[]>(initialBrowsers ?? []);
  const [browsersLoaded, setBrowsersLoaded] = useState<boolean>(initialBrowsers !== undefined);
  const [showCreate, setShowCreate] = useState<boolean>(false);
  const [label, setLabel] = useState<string>("");
  const [provider, setProvider] = useState<string>("anthropic");
  const [engine, setEngine] = useState<string>(initialBrowsers?.find((b) => b.available)?.engine ?? "chrome");
  const [manualRouteChoice, setManualRouteChoice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<CleanRoomProfile | null>(null);
  const [confirmTaint, setConfirmTaint] = useState<CleanRoomProfile | null>(null);
  const [taintExitIpOnDelete, setTaintExitIpOnDelete] = useState<boolean>(false);
  const [taintedOpen, setTaintedOpen] = useState<boolean>(false);
  const quarantine = useQuarantineGuard({
    profileId: activeProfileId,
    refreshKey: quarantineRefreshKey,
  });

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
    void runAction("__create__", async () => {
      const created = await createCleanProfile({
        label: label.trim() || providerLabel(provider),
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
      title={
        <span className="cr-title-inline">
          <span>{copy.sandbox.title}</span>
          <InfoTip title={copy.sandbox.tipTitle} text={copy.sandbox.tipText} />
        </span>
      }
      aside={
        !noBrowsers ? (
          <Button size="sm" variant={showCreate ? "quiet" : "secondary"} onClick={() => setShowCreate((v) => !v)}>
            {showCreate ? copy.sandbox.cancelBtn : copy.sandbox.createBtn}
          </Button>
        ) : undefined
      }
    >
      <p className="zs-t-caption cr-lead">{copy.sandbox.subtitle}</p>

      {noBrowsers ? (
        <EmptyState
          mascotState="sleep"
          mascotSize={64}
          title={copy.sandbox.noBrowsers.title}
          description={copy.sandbox.noBrowsers.text}
          primaryAction={
            <div className="cr-row-inline">
              {copy.sandbox.noBrowsers.downloads.map((d) => (
                <Button key={d.id} size="sm" icon="download" onClick={() => void openExternal(d.url)}>{d.label}</Button>
              ))}
            </div>
          }
          secondaryAction={
            <Button size="sm" variant="quiet" icon="refresh" onClick={() => void loadBrowsers()}>{copy.sandbox.noBrowsers.refresh}</Button>
          }
        />
      ) : (
        <>
          {showCreate && (
            <form className="cr-form" onSubmit={handleCreate}>
              <p className="cr-form__title">{copy.sandbox.form.title}</p>
              <div className="cr-scenario-pills" role="group" aria-label={copy.sandbox.form.scenarioTitle}>
                {(["anthropic", "gemini"] as const).map((sc) => (
                  <Button
                    key={sc}
                    type="button"
                    size="sm"
                    variant="secondary"
                    aria-pressed={provider === sc}
                    onClick={() => {
                      setProvider(sc);
                      setLabel((prev) => nextScenarioLabel(prev, sc));
                    }}
                  >
                    {sc === "gemini" ? copy.sandbox.form.scenarios.gemini.label : copy.sandbox.form.scenarios.claude.label}
                  </Button>
                ))}
              </div>
              {(provider === "anthropic" || provider === "gemini") && (
                <p className="zs-t-caption" style={{ margin: 0 }}>
                  {provider === "gemini"
                    ? copy.sandbox.form.scenarios.gemini.hint
                    : copy.sandbox.form.scenarios.claude.hint}
                </p>
              )}
              <Field label={copy.sandbox.form.labelField} value={label} onChange={(e) => setLabel(e.target.value)} placeholder={copy.sandbox.form.labelPlaceholder} />
              <Select
                label={copy.sandbox.form.providerField}
                value={provider}
                onChange={(e) => setProvider(e.target.value)}
                options={[
                  { value: "anthropic", label: copy.sandbox.providers.anthropic },
                  { value: "openai", label: copy.sandbox.providers.openai },
                  { value: "gemini", label: copy.sandbox.providers.gemini },
                  { value: "custom", label: copy.sandbox.providers.custom },
                ]}
              />
              <Select
                label={copy.sandbox.form.browserField}
                value={engine}
                onChange={(e) => setEngine(e.target.value)}
                options={(availableBrowsers.length > 0 ? availableBrowsers : browsers).map((b) => ({
                  value: b.engine,
                  label: b.available ? b.display_name : `${b.display_name} (не найден)`,
                  disabled: !b.available,
                }))}
              />
              <Select
                label={copy.sandbox.form.routeField}
                value={routeChoice}
                onChange={(e) => setManualRouteChoice(e.target.value)}
                help={
                  <span className="cr-row-inline">
                    <InfoTip title={copy.sandbox.form.routeTipTitle} text={copy.sandbox.form.routeTipText} />
                    <span>{routeChoice === DIRECT_VALUE ? copy.sandbox.form.directWarning : ""}</span>
                  </span>
                }
                options={routeSelectOptions}
              />
              {routeChoice === DIRECT_VALUE && (
                <div className="cr-inline-note">
                  <p className="zs-t-caption" style={{ margin: 0 }}>
                    <strong>{copy.sandbox.profileCard.routeDirect}:</strong> {copy.sandbox.form.directWarning}
                  </p>
                </div>
              )}
              <Button
                type="submit"
                variant="primary"
                disabled={busyId === "__create__"}
              >
                {busyId === "__create__" ? copy.sandbox.form.creating : copy.sandbox.form.submit}
              </Button>
            </form>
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
            <>
              <QuotaProfileSwitcher
                profiles={profiles}
                activeProfileId={activeProfileId}
                onSelectProfile={onSelectProfile}
                onQuickAddGemini={() => {
                  const nextIdx = profiles.filter((p) => p.provider === "gemini").length + 1;
                  setProvider("gemini");
                  setLabel(`Gemini · Квота ${nextIdx}`);
                  setShowCreate(true);
                }}
              />
              <ul className="cr-profile-list">
                {profiles.map((profile) => {
                  const isActive = profile.id === activeProfileId;
                  const blockReason = resolveSandboxBlockReason(profile, readyToLaunch, manualKillswitch);
                  const canLaunch = blockReason === null;
                  const maskedExitIp = profile.last_exit_ip ? formatIp(profile.last_exit_ip, hideIpMode) : null;
                  const exitCountryLabel = profile.last_exit_country
                    ? countryName(profile.last_exit_country) || profile.last_exit_country
                    : "";
                  const ipMeta = maskedExitIp
                    ? `${maskedExitIp}${exitCountryLabel ? ` (${exitCountryLabel})` : ""}`
                    : copy.sandbox.profileCard.neverOpened;
                  return (
                    <li
                      key={profile.id}
                      className={`cr-profile-card ${isActive ? "cr-profile-card--active" : ""} ${profile.status === "tainted" ? "cr-profile-card--tainted" : ""}`.trim()}
                    >
                      <div className="cr-row-between">
                        <p className="cr-profile-card__title">{profile.label}</p>
                        <Badge tone={STATUS_TONE[profile.status]} icon={profile.status === "tainted" ? "alert" : profile.status === "ready" ? "check" : undefined}>
                          {copy.sandbox.status[profile.status]}
                        </Badge>
                      </div>
                      <div className="cr-profile-card__meta">
                        <span>{providerLabel(profile.provider)}</span>
                        <Mono>{profile.browser_engine}</Mono>
                      </div>
                      <div className="cr-profile-card__meta">
                        <span>{copy.sandbox.profileCard.routeLabel}:</span>
                        <span>{resolveBoundRouteLabel(profile.bound_route_id, routes, hideIpMode)}</span>
                      </div>
                      <div className="cr-profile-card__meta">
                        <span>{copy.sandbox.profileCard.lastIp}</span>
                        <Mono>{ipMeta}</Mono>
                      </div>
                      <Select
                        label={copy.sandbox.profileCard.routeLabel}
                        value={profile.bound_route_id ?? DIRECT_VALUE}
                        disabled={busyId !== null}
                        onChange={(e) => handleChangeProfileRoute(profile.id, e.target.value)}
                        options={routeSelectOptions}
                      />
                      {blockReason && <p className="cr-blocked-reason">{blockReason}</p>}
                      <div className="cr-row-inline">
                        <Button
                          size="sm"
                          variant={isActive && !showCreate ? "primary" : "secondary"}
                          icon="shield"
                          disabled={!canLaunch || busyId !== null}
                          aria-disabled={!canLaunch ? "true" : undefined}
                          title={blockReason ?? undefined}
                          onClick={() =>
                            void runAction(profile.id, async () => {
                              const res = await launchCleanBrowser(profile.id);
                              toast?.(copy.sandbox.toast.launched, copy.sandbox.toast.launchedText(res.browser_engine, res.alias_port), "success");
                              onProfileLaunched?.(profile);
                              await onProfilesChanged?.();
                            })
                          }
                        >
                          {busyId === profile.id ? copy.sandbox.profileCard.launching : copy.sandbox.profileCard.launchBtn}
                        </Button>
                        {!isActive && (
                          <Button size="sm" variant="secondary" onClick={() => onSelectProfile(profile.id)}>
                            {copy.sandbox.profileCard.select}
                          </Button>
                        )}
                        {profile.status !== "tainted" && (
                          <Button size="sm" variant="quiet" disabled={busyId !== null} onClick={() => setConfirmTaint(profile)}>
                            {copy.sandbox.profileCard.taintBtn}
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="quiet"
                          disabled={busyId !== null}
                          onClick={() => {
                            setTaintExitIpOnDelete(false);
                            setConfirmDelete(profile);
                          }}
                        >
                          {copy.sandbox.profileCard.deleteBtn}
                        </Button>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </>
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

          {taintedEntries.length > 0 && (
            <Rows className="zs-settings__rows">
              <ExpandRow
                icon="alert"
                tone="warn"
                title={copy.sandbox.profileCard.taintedIpsTitle(taintedEntries.length)}
                sub={copy.sandbox.profileCard.taintedIpsHint}
                open={taintedOpen}
                onToggle={() => setTaintedOpen((v) => !v)}
              >
                <ul className="cr-tainted-list">
                  {taintedEntries.map((ip) => {
                    const displayIp = formatIp(ip, hideIpMode);
                    return (
                      <li key={ip} className="cr-tainted-row">
                        <Mono>{displayIp}</Mono>
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={busyId !== null}
                          onClick={() =>
                            void runAction(`__untaint__:${ip}`, async () => {
                              const nextState = await untaintCleanRoomIp(ip);
                              toast?.(copy.audit.untaintToastTitle, copy.audit.untaintToastText(displayIp), "success");
                              await onProfilesChanged?.(nextState);
                            })
                          }
                        >
                          {busyId === `__untaint__:${ip}` ? copy.audit.untaintingBtn : copy.audit.untaintBtn}
                        </Button>
                      </li>
                    );
                  })}
                </ul>
              </ExpandRow>
            </Rows>
          )}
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
