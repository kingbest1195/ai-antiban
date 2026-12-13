import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { createPortal } from "react-dom";
import { rankPaletteItems } from "../features/shell-v4/searchEngine";
import { Button } from "./Button";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";
import { cx } from "./cx";

export interface PaletteItem {
  id: string;
  label: string;
  /** Раздел или контекст справа (`.za-palette__where`). */
  where?: string;
  icon?: IconName;
  /** Дополнительные ключевые слова для поиска. */
  keywords?: string;
  /** Разговорные фразы и алиасы намерений для контекстного поиска. */
  phrases?: readonly string[];
  /** Короткая человеческая подсказка «почему найдено / куда ведёт». */
  matchHint?: string;
  /** Приоритет релевантности для точных быстрых действий. */
  intentBoost?: number;
  disabled?: boolean;
  onSelect: () => void;
}

export interface PaletteProps {
  open: boolean;
  onClose: () => void;
  /** Вызывается по глобальному хоткею `⌘K` / `Ctrl+K`, если передан. */
  onToggle?: () => void;
  items: PaletteItem[];
  placeholder?: string;
  emptyText?: string;
  "aria-label"?: string;
  /** Включить глобальный хоткей `⌘K` / `Ctrl+K`. По умолчанию true. */
  shortcut?: boolean;
  /** Рендерить через portal в document.body. По умолчанию false. */
  portal?: boolean;
  className?: string;
}

/** Фильтрует и ранжирует команды палитры по намерению, стемам, транслиту и опечаткам. */
export function filterPaletteItems(items: PaletteItem[], query: string): PaletteItem[] {
  if (!query.trim()) return items;
  return rankPaletteItems(items, query).map(({ item, matchHint }) =>
    matchHint && matchHint !== item.matchHint ? { ...item, matchHint } : item,
  );
}

/** Командная палитра DS v4 (`.za-palette` / `.za-pal`) с `⌘K`/`Ctrl+K`, фильтрацией и навигацией стрелками. */
export function Palette({
  open,
  onClose,
  onToggle,
  items,
  placeholder = "Что сделать? Например, «добавить сайт»",
  emptyText = "Ничего не нашлось. Попробуйте «сайт», «бэкап» или «часовой пояс».",
  "aria-label": ariaLabel = "Найти действие",
  shortcut = true,
  portal = false,
  className,
}: PaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listId = useId();
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  const toggleRef = useRef(onToggle);
  toggleRef.current = onToggle;

  const filtered = useMemo(() => filterPaletteItems(items, query), [items, query]);
  const enabledIndices = useMemo(
    () => filtered.map((item, idx) => (item.disabled ? -1 : idx)).filter((idx) => idx >= 0),
    [filtered],
  );

  // Сброс поиска и фокус при открытии.
  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIndex(0);
    if (typeof window !== "undefined") {
      const id = window.requestAnimationFrame(() => inputRef.current?.focus());
      return () => window.cancelAnimationFrame(id);
    }
  }, [open]);

  // Держим activeIndex в границах отфильтрованного списка.
  useEffect(() => {
    if (enabledIndices.length === 0) {
      setActiveIndex(-1);
      return;
    }
    if (!enabledIndices.includes(activeIndex)) {
      setActiveIndex(enabledIndices[0]);
    }
  }, [enabledIndices, activeIndex]);

  // Глобальный хоткей ⌘K / Ctrl+K и Esc при открытой палитре.
  useEffect(() => {
    if (typeof document === "undefined") return;
    const onDocKeyDown = (e: globalThis.KeyboardEvent) => {
      if (shortcut && (e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (toggleRef.current) {
          toggleRef.current();
        } else if (open) {
          closeRef.current();
        }
        return;
      }
      if (open && e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        closeRef.current();
      }
    };
    document.addEventListener("keydown", onDocKeyDown);
    return () => document.removeEventListener("keydown", onDocKeyDown);
  }, [open, shortcut]);

  if (!open) return null;

  const runItem = (item: PaletteItem) => {
    if (item.disabled) return;
    closeRef.current();
    item.onSelect();
  };

  const moveSelection = (delta: number) => {
    if (enabledIndices.length === 0) return;
    const pos = enabledIndices.indexOf(activeIndex);
    const nextPos = pos < 0 ? 0 : (pos + delta + enabledIndices.length) % enabledIndices.length;
    setActiveIndex(enabledIndices[nextPos]);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      moveSelection(1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      moveSelection(-1);
    } else if (e.key === "Home") {
      e.preventDefault();
      if (enabledIndices.length > 0) setActiveIndex(enabledIndices[0]);
    } else if (e.key === "End") {
      e.preventDefault();
      if (enabledIndices.length > 0) setActiveIndex(enabledIndices[enabledIndices.length - 1]);
    } else if (e.key === "Enter") {
      const active = activeIndex >= 0 ? filtered[activeIndex] : undefined;
      if (active && !active.disabled) {
        e.preventDefault();
        runItem(active);
      }
    } else if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      closeRef.current();
    }
  };

  const activeItem = activeIndex >= 0 ? filtered[activeIndex] : undefined;

  const content = (
    <div
      className="za-scrim"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) closeRef.current();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={ariaLabel}
        className={cx("za-palette", "za-pal", className)}
        onKeyDown={onKeyDown}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="za-palette__input">
          <svg
            className="zs-ic"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth={1.75}
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
            focusable="false"
          >
            <circle cx="11" cy="11" r="8" />
            <path d="m21 21-4.3-4.3" />
          </svg>
          <input
            ref={inputRef}
            type="text"
            value={query}
            placeholder={placeholder}
            aria-label="Поиск действия"
            aria-controls={listId}
            aria-activedescendant={activeItem ? `${listId}-${activeItem.id}` : undefined}
            onChange={(e) => setQuery(e.target.value)}
          />
          <Button variant="quiet" size="sm" onClick={() => closeRef.current()}>
            Esc
          </Button>
        </div>
        <div id={listId} role="listbox" aria-label={ariaLabel} className="za-palette__list">
          {filtered.length === 0 ? (
            <p className="za-palette__empty">{emptyText}</p>
          ) : (
            filtered.map((item, idx) => {
              const isActive = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  id={`${listId}-${item.id}`}
                  type="button"
                  role="option"
                  aria-selected={isActive}
                  disabled={item.disabled}
                  className={cx("za-palette__item", isActive && "za-palette__item--active")}
                  onMouseEnter={() => {
                    if (!item.disabled) setActiveIndex(idx);
                  }}
                  onClick={() => runItem(item)}
                >
                  {item.icon && <Icon name={item.icon} />}
                  <span className="za-palette__body">
                    <span className="za-palette__label">{item.label}</span>
                    {query.trim().length > 0 && item.matchHint && (
                      <span className="za-palette__hint">{item.matchHint}</span>
                    )}
                  </span>
                  {item.where && <span className="za-palette__where">{item.where}</span>}
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );

  if (portal && typeof document !== "undefined") {
    return createPortal(<div className="zs-root zs-layer">{content}</div>, document.body);
  }

  return content;
}
