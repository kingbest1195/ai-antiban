import { useEffect, useRef, useState } from "react";
import { connect as copy } from "../../shared/copy/ru";
import { Button, Collapse, Icon, Segmented } from "../../ui";
import type { SegmentedOption } from "../../ui";
import type { ProActivationResult } from "../../utils/api";
import { isSetupBundleInput, normalizeSetupBundleInput } from "../../utils/api/setupBundle";
import { CONNECT_KEY_FOCUS_EVENT, requestSetupBundlePreview } from "../supporter/useV33DeepLinks";
import { useExplainProps } from "../shell-v4/ShellV4Layout";
import { classifyConnectInput } from "./keyInputDetection";
import { KeyInputSmartHint } from "./KeyInputSmartHint";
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
  onSetupBundleCode?: (codeOrLink: string) => void;
  onSwitchToUserVpn?: () => void;
  switchingToUserVpn?: boolean;
  proActivation?: ProActivationResult | null;
  focusKeySeq?: number;
}

/** Складная карточка DS v4 «Уже есть ключ или код настройки» (ZSTV-XXXX-XXXX, ZSTV-PRO-, zastava://, socks5://). */
export function ConnectV4KeyCard({
  inputKey,
  addScope,
  error,
  connecting,
  onInputKeyChange,
  onAddScopeChange,
  onAddKey,
  onSetupBundleCode,
  onSwitchToUserVpn,
  switchingToUserVpn = false,
  proActivation = null,
  focusKeySeq,
}: ConnectV4KeyCardProps) {
  const [open, setOpen] = useState<boolean>(Boolean(error || proActivation));
  const inputRef = useRef<HTMLInputElement>(null);
  const lastAutoSetupRef = useRef<string | null>(null);
  const inputKind = classifyConnectInput(inputKey);
  const isSetupCode = inputKind === "setup_bundle" || isSetupBundleInput(inputKey);
  const keyExplain = useExplainProps(isSetupCode ? "setupCode" : "key");

  const openAndFocus = () => {
    setOpen(true);
    if (typeof window === "undefined") return;
    window.requestAnimationFrame(() => {
      inputRef.current?.scrollIntoView?.({ behavior: "smooth", block: "center" });
      inputRef.current?.focus();
    });
  };

  useEffect(() => {
    if (!focusKeySeq) return;
    openAndFocus();
  }, [focusKeySeq]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onFocusReq = () => openAndFocus();
    window.addEventListener(CONNECT_KEY_FOCUS_EVENT, onFocusReq);
    return () => window.removeEventListener(CONNECT_KEY_FOCUS_EVENT, onFocusReq);
  }, []);

  const triggerSetupPreview = (raw: string) => {
    const clean = normalizeSetupBundleInput(raw);
    if (onSetupBundleCode) onSetupBundleCode(clean);
    else requestSetupBundlePreview(clean);
  };

  useEffect(() => {
    if (!isSetupCode) {
      lastAutoSetupRef.current = null;
      return;
    }
    const clean = normalizeSetupBundleInput(inputKey);
    if (lastAutoSetupRef.current !== clean) {
      lastAutoSetupRef.current = clean;
      triggerSetupPreview(clean);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isSetupCode, inputKey]);

  const handleSubmit = () => {
    if (isSetupCode) {
      triggerSetupPreview(inputKey);
      return;
    }
    onAddKey();
  };

  return (
    <section className="zs-card zc-panel">
      <div className="zs-row" style={{ padding: 0, border: 0 }}>
        <span className="zs-row__icon">
          <Icon name="key" />
        </span>
        <div className="zs-row__body">
          <p className="zs-row__title">Уже есть ключ или код настройки</p>
          <p className="zs-row__sub">ZSTV-XXXX-XXXX, ZSTV-PRO-XXXX-XXXX, zastava://, socks5://</p>
        </div>
        <Button
          size="sm"
          variant="secondary"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
        >
          {open ? "Свернуть" : "Ввести ключ или код"}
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
              ref={inputRef}
              className="zs-input"
              id="za-key"
              placeholder="ZSTV-XXXX-XXXX, ZSTV-PRO-…, zastava://… или host:port:user:pass"
              value={inputKey}
              onChange={(e) => onInputKeyChange(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") handleSubmit();
              }}
              autoComplete="off"
              spellCheck={false}
            />
            <Button
              onClick={handleSubmit}
              disabled={connecting || inputKind === "full_vpn_sub"}
              {...keyExplain}
            >
              {isSetupCode
                ? "Проверить код"
                : inputKind === "pro_token"
                  ? connecting
                    ? "Активируем…"
                    : "Активировать Pro"
                  : connecting
                    ? copy.key.connecting
                    : copy.key.connect}
            </Button>
          </div>

          <KeyInputSmartHint
            inputKind={inputKind}
            proActivation={proActivation}
            switchingToUserVpn={switchingToUserVpn}
            onSwitchToUserVpn={onSwitchToUserVpn}
          />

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
