// Библиотека примитивов дизайн-системы «Застава». Стили — src/styles/*.css, значения — токены.
export { cx } from "./cx";
export { Icon, ICONS, ICON_NAMES } from "./Icon";
export type { IconName, IconProps } from "./Icon";
export { Button, Kbd } from "./Button";
export type { ButtonProps, ButtonVariant, ButtonSize } from "./Button";
export { Badge } from "./Badge";
export type { BadgeProps, BadgeTone, Tone } from "./Badge";
export { Switch } from "./Switch";
export type { SwitchProps } from "./Switch";
export { Tabs, TabPanel } from "./Tabs";
export type { TabsProps, TabItem, TabPanelProps } from "./Tabs";
export { Banner } from "./Banner";
export type { BannerProps, BannerTone } from "./Banner";
export { Card } from "./Card";
export type { CardProps } from "./Card";
export { Rows, Row } from "./Row";
export type { RowProps, RowTone } from "./Row";
export { Stat, Stats } from "./Stat";
export type { StatProps } from "./Stat";
export { StatusHero, TrustRing, toneForScore } from "./StatusHero";
export type { StatusHeroProps, TrustRingProps, HeroTone } from "./StatusHero";
export { Field } from "./Field";
export type { FieldProps } from "./Field";
export { Dialog } from "./Dialog";
export type { DialogProps, DialogAction, DialogPreviousRoute } from "./Dialog";
export { Steps } from "./Steps";
export type { StepItem, StepStatus, StepsProps } from "./Steps";
export { ExpandRow } from "./ExpandRow";
export type { ExpandRowProps } from "./ExpandRow";
export { CopyBlock } from "./CopyBlock";
export type { CopyBlockProps } from "./CopyBlock";
export { ConfirmModal } from "./ConfirmModal";
export type { ConfirmModalProps } from "./ConfirmModal";
export { Mono, Link, Section } from "./Text";
export type { LinkProps, SectionProps } from "./Text";
export { Menu } from "./Menu";
export type { MenuProps, MenuEntry, MenuItem, MenuSeparator } from "./Menu";
export { Toast, ToastViewport } from "./Toast";
export type { ToastProps, ToastTone } from "./Toast";
export { Modal } from "./Modal";
export type { ModalProps } from "./Modal";
export { Segmented, computeSegmentedThumbFallback } from "./Segmented";
export type { SegmentedProps, SegmentedOption } from "./Segmented";
export { Sheet } from "./Sheet";
export type { SheetProps } from "./Sheet";
export { Palette, filterPaletteItems } from "./Palette";
export type { PaletteProps, PaletteItem } from "./Palette";
export { Collapse } from "./Collapse";
export type { CollapseProps } from "./Collapse";
export { RiskRing, RISK_RING_CIRCUMFERENCE, riskToneForScore, computeRiskDash } from "./RiskRing";
export type { RiskRingProps, RiskTone } from "./RiskRing";
export { Progress } from "./Progress";
export type { ProgressProps } from "./Progress";
export { Skeleton } from "./Skeleton";
export { Spinner } from "./Spinner";
export type { SpinnerProps } from "./Spinner";
export type { SkeletonProps } from "./Skeleton";
export { EmptyState } from "./EmptyState";
export type { EmptyStateProps } from "./EmptyState";
export { AppHeader } from "./AppHeader";
export type { AppHeaderProps } from "./AppHeader";
export { Select } from "./Select";
export type { SelectProps, SelectOption } from "./Select";
export { Tip, InfoTip, clampTooltipPosition } from "./Tooltip";
export type { TipProps, InfoTipProps, TooltipBounds } from "./Tooltip";
export { HintCard, isHintDismissed } from "./HintCard";
export type { HintCardProps, HintCardAction } from "./HintCard";
export { ErrorBoundary } from "./ErrorBoundary";
export type { ErrorBoundaryProps } from "./ErrorBoundary";
export { Flag, resolveFlagUrl, FLAG_ASSET_COUNT } from "./Flag";
export type { FlagProps, FlagSize } from "./Flag";
export { AiMark, resolveAiMark } from "./AiMark";
export type {
  AiMarkId,
  AiMarkSize,
  AiManifestEntry,
  AiManifest,
  ResolvedAiMark,
  AiMarkProps,
} from "./AiMark";
