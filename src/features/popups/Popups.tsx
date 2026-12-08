import type { RiskInterceptPayload } from "../../types";
import type { ToastItem } from "../../shared/hooks";
import { AlertWindow } from "../alert/AlertWindow";
import { CheckoutAlertView } from "../alert/CheckoutAlertView";
import { CrashTestV4Modal, type CrashTestV4ModalProps } from "./CrashTestV4Modal";
import { DeepLinkV4Modal, type DeepLinkV4ModalProps } from "./DeepLinkV4Modal";
import { QuitModal, ShutdownModal, type QuitModalProps, type ShutdownModalProps } from "./QuitShutdownModals";
import { ErrorLevelsView, ToastsOverlay, type ErrorLevelsViewProps } from "./ToastsAndErrorsViews";
import { TrayPopoverWindow, type TrayPopoverWindowProps } from "./TrayPopoverWindow";
import { UpdateModal, WhatsNewModal, type UpdateModalProps } from "./UpdateWhatsNewModals";

export type PopupKind =
  | "alert"
  | "checkout"
  | "tray"
  | "update"
  | "whatsnew"
  | "toasts"
  | "errors"
  | "quit"
  | "deeplink"
  | "crashtest"
  | "shutdown";

export interface PopupsProps {
  kind: PopupKind;
  hideIpMode?: boolean;
  onClose?: () => void;
  alertPayload?: RiskInterceptPayload;
  checkoutPayload?: RiskInterceptPayload;
  trayProps?: TrayPopoverWindowProps;
  updateProps?: UpdateModalProps;
  quitProps?: QuitModalProps;
  shutdownProps?: ShutdownModalProps;
  deepLinkProps?: Omit<DeepLinkV4ModalProps, "hideIpMode" | "onClose">;
  crashTestProps?: Omit<CrashTestV4ModalProps, "onClose">;
  toasts?: ToastItem[];
  onDismissToast?: (id: string) => void;
  onClearAllToasts?: () => void;
  errorLevelsProps?: Omit<ErrorLevelsViewProps, "hideIpMode">;
}

const DEFAULT_CHECKOUT_PAYLOAD: RiskInterceptPayload = {
  id: "checkout-preview",
  provider: "anthropic",
  host: "claude.ai",
  scope: "checkout",
  detected_at_ms: 0,
  phase: "ready",
  ttl_seconds: 60,
  is_simulation: true,
  checkout_risk: {
    domain: "claude.ai",
    score: 42,
    tier: "yellow",
    reason: "Карта и страна подключения не совпадают.",
    blockers: [],
    warnings: [],
  },
};

/** Единая точка рендера 11 типов всплывающих окон DS v4 (`Popups`). */
export function Popups({
  kind,
  hideIpMode = false,
  onClose,
  alertPayload,
  checkoutPayload,
  trayProps,
  updateProps,
  quitProps,
  shutdownProps,
  deepLinkProps,
  crashTestProps,
  toasts = [],
  onDismissToast,
  onClearAllToasts,
  errorLevelsProps,
}: PopupsProps) {
  switch (kind) {
    case "alert":
      return <AlertWindow initialPayload={alertPayload} hideIpMode={hideIpMode} onResolved={() => onClose?.()} />;
    case "checkout":
      return (
        <CheckoutAlertView
          payload={checkoutPayload ?? DEFAULT_CHECKOUT_PAYLOAD}
          hideIpMode={hideIpMode}
          onResolved={() => onClose?.()}
        />
      );
    case "tray":
      return <TrayPopoverWindow {...trayProps} />;
    case "update":
      return <UpdateModal onClose={onClose} {...updateProps} />;
    case "whatsnew":
      return <WhatsNewModal onClose={onClose} />;
    case "toasts":
      return <ToastsOverlay toasts={toasts} onDismiss={onDismissToast} onClearAll={onClearAllToasts} inline />;
    case "errors":
      return <ErrorLevelsView hideIpMode={hideIpMode} {...errorLevelsProps} />;
    case "quit":
      return <QuitModal onCancel={onClose} {...quitProps} />;
    case "deeplink":
      return (
        <DeepLinkV4Modal
          deepLinkUrl={deepLinkProps?.deepLinkUrl ?? "zastava://demo-key"}
          hideIpMode={hideIpMode}
          onClose={onClose}
          {...deepLinkProps}
        />
      );
    case "crashtest":
      return <CrashTestV4Modal onClose={onClose} {...crashTestProps} />;
    case "shutdown":
      return <ShutdownModal {...shutdownProps} />;
  }
}
