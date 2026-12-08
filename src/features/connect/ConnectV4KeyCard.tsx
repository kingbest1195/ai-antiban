import { useState } from "react";
import { connect as copy } from "../../shared/copy/ru";
import { Button, Collapse, Icon, Segmented } from "../../ui";
import type { SegmentedOption } from "../../ui";
import { useExplainProps } from "../shell-v4/ShellV4Layout";
import type { AddKeyScope } from "./RouteListSection";

const ADD_SCOPE_OPTIONS: SegmentedOption<AddKeyScope>[] = [
  { value: "all", label: copy.key.scopeOptions.all },
  { value: "save_only", label: copy.key.scopeOptions.save_only },
];

export interface ConnectV4KeyCardProps {
  inputKey: string;
  addScope: AddKeyScope;
  error: string | null;
  connecting: boolean;
  onInputKeyChange: (val: string) => void;
  onAddScopeChange: (scope: AddKeyScope) => void;
  onAddKey: () => void;
}

/** Складная карточка DS v4 «Уже есть ключ или прокси» (zastava://, socks5://, host:port:user:pass). */
export function ConnectV4KeyCard({
  inputKey,
  addScope,
  error,
  connecting,
  onInputKeyChange,
  onAddScopeChange,
  onAddKey,
}: ConnectV4KeyCardProps) {
  const [open, setOpen] = useState<boolean>(Boolean(error));
  const keyExplain = useExplainProps("key");

  return (
    <section className="zs-card">
      <div className="zs-row" style={{ padding: 0, border: 0 }}>
        <span className="zs-row__icon">
          <Icon name="key" />
        </span>
        <div className="zs-row__body">
          <p className="zs-row__title">Уже есть ключ или прокси</p>
          <p className="zs-row__sub">zastava://, socks5://, host:port:user:pass и другие форматы</p>
        </div>
        <Button
          size="sm"
          variant="secondary"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
        >
          {open ? "Свернуть" : "Ввести ключ"}
        </Button>
      </div>

      <Collapse open={open}>
        <div style={{ display: "flex", flexDirection: "column", gap: 10, paddingTop: 12 }}>
          <div>
            <span className="zs-t-label text-ink-2" style={{ display: "block", marginBottom: 6 }}>
              {copy.key.scopeLabel}
            </span>
            <Segmented<AddKeyScope>
              aria-label={copy.key.scopeLabel}
              options={ADD_SCOPE_OPTIONS}
              value={addScope}
              onChange={onAddScopeChange}
            />
          </div>

          <div className="za-addrow" style={{ marginTop: 0 }}>
            <label
              style={{ position: "absolute", width: 1, height: 1, overflow: "hidden" }}
              htmlFor="za-key"
            >
              {copy.key.fieldLabel}
            </label>
            <input
              className="zs-input"
              id="za-key"
              placeholder={copy.key.placeholder}
              value={inputKey}
              onChange={(e) => onInputKeyChange(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") onAddKey();
              }}
              autoComplete="off"
              spellCheck={false}
            />
            <Button onClick={onAddKey} disabled={connecting} {...keyExplain}>
              {connecting ? copy.key.connecting : copy.key.connect}
            </Button>
          </div>

          {error && (
            <p className="zs-t-caption" style={{ color: "var(--danger-text)", margin: 0 }}>
              {error}
            </p>
          )}
          <p className="zs-row__sub" style={{ margin: 0 }}>
            {copy.key.caption}
          </p>
        </div>
      </Collapse>
    </section>
  );
}
