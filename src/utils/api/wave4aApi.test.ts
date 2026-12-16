import { afterEach, describe, expect, it } from "vitest";
import {
  activateProToken,
  clearProToken,
  getAntigravityReanimatorStatus,
  getCreatorPresetEnabled,
  getProStatus,
  getQuotaCockpitSnapshot,
  getThirdPartyVpnConflict,
  getTrayPopoverState,
  pinAgentEnvironment,
  reanimateAntigravity,
  removeQuotaApiKey,
  saveQuotaApiKey,
  scanAgentHygiene,
  setCreatorPresetEnabled,
  setMockVpnScenario,
  triggerQuotaReserveRunway,
  upsertRoute,
  removeRoute,
  disableAgentHook,
} from "../api";

describe("Wave 4A API wrappers (browser mock fallback)", () => {
  afterEach(async () => {
    await clearProToken();
    await setCreatorPresetEnabled(false);
    setMockVpnScenario("none");
  });

  it("pro: activate_pro_token (ZSTV-PRO & zastava://pro), get_pro_status, clear_pro_token", async () => {
    const initial = await getProStatus();
    expect(initial.is_pro_allowed).toBe(false);
    expect(initial.status).toBe("free");

    const activated = await activateProToken("ZSTV-PRO-AB12-CD34");
    expect(activated.is_pro_allowed).toBe(true);
    expect(activated.activated_via).toBe("pro_code");

    const active = await getProStatus();
    expect(active.is_pro_allowed).toBe(true);
    expect(active.status).toBe("active");

    await clearProToken();
    expect((await getProStatus()).is_pro_allowed).toBe(false);

    await expect(activateProToken("invalid-token")).rejects.toThrow();
  });

  it("domains: get_creator_preset_enabled & set_creator_preset_enabled", async () => {
    expect(await getCreatorPresetEnabled()).toBe(false);
    expect(await setCreatorPresetEnabled(true)).toBe(true);
    expect(await getCreatorPresetEnabled()).toBe(true);
  });

  it("quota_cockpit: snapshot, api keys, and Pro-gated reserve runway", async () => {
    await expect(triggerQuotaReserveRunway(null, true)).rejects.toThrow(/ZASTAVA_PRO_REQUIRED/);

    const saved = await saveQuotaApiKey("deepseek", "sk-deepseek-1234567890");
    expect(saved.configured).toBe(true);
    expect(saved.keyHint).toContain("...");

    await activateProToken("ZSTV-PRO-1111-2222");
    const snap = await getQuotaCockpitSnapshot(false);
    expect(snap.proAllowed).toBe(true);
    expect(snap.codex.primaryRemainingPct).toBe(84);
    expect(snap.deepseek.configured).toBe(true);

    const runway = await triggerQuotaReserveRunway(null, true);
    expect(runway.switchedRoomId).toBeTruthy();

    const removed = await removeQuotaApiKey("deepseek");
    expect(removed.configured).toBe(false);
  });

  it("antigravity_shield & agent_hygiene: reanimator, scan, disable hook, pin", async () => {
    const reanimator = await getAntigravityReanimatorStatus();
    expect(reanimator.overallOk).toBe(true);
    const reanimated = await reanimateAntigravity();
    expect(reanimated.success).toBe(true);

    const scan = await scanAgentHygiene();
    expect(scan.overallStatus).toBe("ok");

    const disabled = await disableAgentHook("~/.claude/hooks/test.sh");
    expect(disabled.disabledPath).toBe("~/.claude/hooks/test.sh.disabled");

    await expect(pinAgentEnvironment()).rejects.toThrow(/ZASTAVA_PRO_REQUIRED/);
    await activateProToken("ZSTV-PRO-3333-4444");
    const pinned = await pinAgentEnvironment();
    expect(pinned.pinsCount).toBe(2);
  });

  it("sysproxy & trayPopover: third_party_vpn_conflict и селективный статус при активном маршруте", async () => {
    const route = await upsertRoute("socks5://127.0.0.1:1080", "US Key", true);
    setMockVpnScenario("overrides");
    const conflict = await getThirdPartyVpnConflict();
    expect(conflict?.vpn_name).toBe("V2BOX Pro");

    const tray = await getTrayPopoverState();
    expect(tray.is_selective_ai_route).toBe(true);
    expect(tray.third_party_vpn_conflict?.vpn_name).toBe("V2BOX Pro");

    await removeRoute(route.id);
  });
});
