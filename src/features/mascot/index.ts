export { WatchdogMascot, MASCOT_REACTIONS, resolveMascotReactions } from "./WatchdogMascot";
export {
  GUARDIAN_CLOAK_CHANGED_EVENT,
  GUARDIAN_CLOAK_STORAGE_KEY,
  readStoredGuardianCloak,
} from "./mascotModel";
export type {
  GuardianCloak,
  MascotBadgeTone,
  MascotExpressiveMood,
  MascotReaction,
  MascotSize,
  MascotState,
  WatchdogMascotProps,
} from "./WatchdogMascot";
export {
  EXPLAIN_HIDE_DELAY_MS,
  EXPLAIN_SHOW_DELAY_MS,
  GUARDIAN_EASTER_REPLIES,
  GUARDIAN_REPLY_DURATION_MS,
  MascotSayBubble,
  createExplainController,
  getGuardianEasterReply,
  useMascotExplain,
} from "./mascotExplain";
export type {
  ExplainController,
  ExplainControllerOptions,
  ExplainTargetProps,
  ExplainTimerApi,
  MascotSayBubbleProps,
  UseMascotExplainResult,
} from "./mascotExplain";
export { useMascotPause, shouldPauseMascot } from "./useMascotPause";
export type { MascotPauseInput } from "./useMascotPause";
export { SplitRoutingAnim } from "./SplitRoutingAnim";
export type { SplitRoutingAnimProps } from "./SplitRoutingAnim";
export { KillSwitchAnim } from "./KillSwitchAnim";
export type { KillSwitchAnimProps } from "./KillSwitchAnim";
export { CleanRoomRadarAnim, isMacPlatform } from "./CleanRoomRadarAnim";
export type { CleanRoomRadarAnimProps, RadarLayerItem, RadarLayerStatus } from "./CleanRoomRadarAnim";
export { SmartScreenGuide } from "./SmartScreenGuide";
export type { GuidePlatform, SmartScreenGuideProps } from "./SmartScreenGuide";
