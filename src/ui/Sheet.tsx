import { useEffect, useId, useRef } from "react";
import type { KeyboardEvent, ReactNode } from "react";
import { createPortal } from "react-dom";
import { Icon } from "./Icon";
import { cx } from "./cx";
import { trapTab } from "./dom";

export interface SheetProps {
  open: boolean;
  /** Закрытие по Esc, кнопке ✕ и клику по подложке. */
  onClose?: () => void;
  /** Необязательный заголовок в шапке листа; без него передавайте aria-label. */
  title?: ReactNode;
  "aria-label"?: string;
  /** Широкий лист (`.za-sheet--wide`, до 720px). */
  wide?: boolean;
  /** Центрировать лист по вертикали (`.za-scrim--center`). По умолчанию true. */
  center?: boolean;
  /** Закрывать по клику на затемнение. По умолчанию true. */
  closeOnBackdrop?: boolean;
  /** Закрывать по Esc. По умолчанию true. */
  closeOnEscape?: boolean;
  /** Показывать кнопку ✕ в шапке при наличии title. По умолчанию true, если есть title и onClose. */
  showCloseButton?: boolean;
  /** Рендерить через portal в document.body. По умолчанию false (рендер внутри .za-win). */
  portal?: boolean;
  children: ReactNode;
  className?: string;
  scrimClassName?: string;
}

/** Всплывающий лист DS v4 (`.za-scrim` + `.za-sheet`) с фокус-ловушкой и закрытием по Esc/клику. */
export function Sheet({
  open,
  onClose,
  title,
  "aria-label": ariaLabel,
  wide = false,
  center = true,
  closeOnBackdrop = true,
  closeOnEscape = true,
  showCloseButton,
  portal = false,
  children,
  className,
  scrimClassName,
}: SheetProps) {
  const panelRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    if (!open || typeof document === "undefined") return;
    if (typeof window !== "undefined" && typeof CustomEvent === "function") {
      window.dispatchEvent(new CustomEvent("zastava:modal-open"));
    }
    const previous = document.activeElement as HTMLElement | null;
    panelRef.current?.focus();
    return () => {
      previous?.focus?.();
    };
  }, [open]);

  useEffect(() => {
    if (!open || !closeOnEscape || typeof document === "undefined") return;
    const onDocKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.stopPropagation();
      closeRef.current?.();
    };
    document.addEventListener("keydown", onDocKeyDown);
    return () => document.removeEventListener("keydown", onDocKeyDown);
  }, [open, closeOnEscape]);

  if (!open) return null;

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape" && closeOnEscape) {
      e.stopPropagation();
      closeRef.current?.();
    } else if (panelRef.current) {
      trapTab(e, panelRef.current);
    }
  };

  const hasCloseBtn = showCloseButton ?? Boolean(title && onClose);

  const content = (
    <div
      className={cx("za-scrim", center && "za-scrim--center", scrimClassName)}
      onMouseDown={(e) => {
        if (closeOnBackdrop && e.target === e.currentTarget) closeRef.current?.();
      }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={title ? titleId : undefined}
        aria-label={title ? undefined : ariaLabel}
        tabIndex={-1}
        className={cx("za-sheet", wide && "za-sheet--wide", className)}
        onKeyDown={onKeyDown}
        onClick={(e) => e.stopPropagation()}
      >
        {(title || hasCloseBtn) && (
          <div className="za-sheet__head" style={{ display: "flex", alignItems: "flex-start", gap: "12px", marginBottom: "16px" }}>
            {title && (
              <h2 id={titleId} className="za-hero__title" style={{ flex: 1 }}>
                {title}
              </h2>
            )}
            {hasCloseBtn && onClose && (
              <button type="button" className="za-iconbtn" aria-label="Закрыть" onClick={onClose}>
                <Icon name="x" />
              </button>
            )}
          </div>
        )}
        {children}
      </div>
    </div>
  );

  if (portal && typeof document !== "undefined") {
    return createPortal(<div className="zs-root zs-layer">{content}</div>, document.body);
  }

  return content;
}
