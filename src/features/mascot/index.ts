export { WatchdogMascot, MASCOT_REACTIONS, resolveMascotReactions } from "./WatchdogMascot";
export { WatchdogPaws, WatchdogV51Svg } from "./WatchdogV51Svg";
export type { WatchdogPawsProps, WatchdogV51SvgProps } from "./WatchdogV51Svg";
export type { MascotMoodV51 } from "../shell-v4/types";
export {
  GUARDIAN_CLOAK_CHANGED_EVENT,
  GUARDIAN_CLOAK_STORAGE_KEY,
  formatMascotProtectionStatus,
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
  ACTIVE_APP_STATUS_EXPLAIN_KEY,
  EXPLAIN_HIDE_DELAY_MS,
  EXPLAIN_SHOW_DELAY_MS,
  GUARDIAN_EASTER_REPLIES,
  GUARDIAN_REPLY_DURATION_MS,
  MascotSayBubble,
  createExplainController,
  getActiveAppExplainProps,
  getActiveAppStatusExplainKey,
  getFeatureMascotHint,
  getGuardianEasterReply,
  useMascotExplain,
} from "./mascotExplain";
export type {
  ActiveAppPillStatus,
  ExplainController,
  ExplainControllerOptions,
  ExplainTargetProps,
  ExplainTimerApi,
  MascotSayBubbleProps,
  MascotV42FeatureKey,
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
export { TelegramGuardModal } from "./TelegramGuardModal";
export type { TelegramGuardModalProps } from "./TelegramGuardModal";
export { useGuardBridge, DEFAULT_GUARD_BRIDGE_STATUS } from "./useGuardBridge";
export type { UseGuardBridgeOptions } from "./useGuardBridge";
