import type { ReactNode } from "react";
import { cx } from "./cx";

export interface CollapseProps {
  open: boolean;
  children: ReactNode;
  id?: string;
  role?: string;
  "aria-label"?: string;
  /** Блокировать фокус и взаимодействие внутри скрытой области. По умолчанию true. */
  inertWhenClosed?: boolean;
  className?: string;
  innerClassName?: string;
}

/** Плавное раскрытие/сворачивание DS v4 (`grid-template-rows: 0fr -> 1fr`). */
export function Collapse({
  open,
  children,
  id,
  role,
  "aria-label": ariaLabel,
  inertWhenClosed = true,
  className,
  innerClassName,
}: CollapseProps) {
  return (
    <div
      id={id}
      role={role}
      aria-label={ariaLabel}
      aria-hidden={!open || undefined}
      inert={inertWhenClosed && !open ? true : undefined}
      className={cx("za-collapse", open && "za-collapse--open", className)}
    >
      <div className={innerClassName}>{children}</div>
    </div>
  );
}
