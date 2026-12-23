import { useState } from "react";
import { Badge, Button, Card, Mono, Row, Rows, Segmented, cx } from "../../ui";
import { guides as copy } from "../../shared/copy/ru";
import { formatIp } from "../../shared/lib/format";
import { openExternal } from "../../utils/opener";
import { CopyBlock } from "./CopyBlock";
import {
  AMNEZIA_DOWNLOAD_URL,
  CMD_3XUI_IPV6,
  CMD_3XUI_VLESS,
  CMD_SSH,
  CMD_VLESS_AUTO,
  CMD_XRAY_CASCADE,
  CMD_XRAY_CORE,
  XHTTP_SETTINGS_LINES,
} from "./commands";
import { useGuide } from "./context";
import { METHOD_CONTENT, type GuideMethodTab } from "./guidesV4Data";
import { Rich } from "./Rich";

export interface GuidesV4MethodCardProps {
  method: GuideMethodTab;
  onMethodChange: (method: GuideMethodTab) => void;
  onNavigateToConnect?: () => void;
}

function PinIpButton() {
  const { currentIp, onPinIp } = useGuide();
  if (!onPinIp) return null;
  return (
    <div className="zs-guides-v4__actions">
      <Button size="sm" variant="primary" onClick={() => onPinIp(currentIp)}>
        {copy.actions.pinIp}
      </Button>
    </div>
  );
}

function VpsClientLinksNote({ onNavigateToConnect }: { onNavigateToConnect?: () => void }) {
  return (
    <div className="guides-alt zs-guides-v4__actions">
      <p className="guides-alt__text">
        <Rich text={copy.vps.clientHint} />
      </p>
      <div className="zs-guides-v4__actions zs-guides-v4__actions--row">
        {onNavigateToConnect && (
          <Button size="sm" variant="secondary" onClick={onNavigateToConnect}>
            Открыть «Подключение»
          </Button>
        )}
        {copy.vps.clientLinks.map((link) => (
          <Button
            key={link.url}
            size="sm"
            variant="secondary"
            onClick={() => openExternal(link.url)}
          >
            {link.label}
          </Button>
        ))}
      </div>
    </div>
  );
}

/** Карточка «Свой VPN» в DS v4 с полными командами, загрузкой Amnezia и закреплением IP. */
export function GuidesV4MethodCard({
  method,
  onMethodChange,
  onNavigateToConnect,
}: GuidesV4MethodCardProps) {
  const activeMethod = METHOD_CONTENT[method];

  return (
    <Card>
      <div className="zs-card__head">
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <h3 className="zs-card__title">Свой сервер (VPS)</h3>
          <Badge tone="ok">Бесплатно</Badge>
        </div>
        {method === "vless_one_cmd" && <Badge tone="neutral">{copy.vps.vless.os}</Badge>}
        {method === "cascade" && <Badge tone="neutral">{copy.vps.cascade.step2Text}</Badge>}
      </div>
      <Segmented<GuideMethodTab>
        aria-label={copy.vps.methodLabel}
        value={method}
        onChange={onMethodChange}
        options={[
          { value: "amnezia", label: copy.vps.methods.amnezia },
          { value: "vless_one_cmd", label: copy.vps.methods.vless },
          { value: "cascade", label: copy.vps.methods.cascade },
          { value: "nocode", label: "Без кода" },
        ]}
      />
      <p className="za-lead zs-guides-v4__lead">{activeMethod.lead}</p>

      {method === "amnezia" && <AmneziaV4Steps onMethodChange={onMethodChange} />}
      {method === "vless_one_cmd" && <VlessV4Steps onNavigateToConnect={onNavigateToConnect} />}
      {method === "cascade" && <CascadeV4Steps onNavigateToConnect={onNavigateToConnect} />}
      {(method === "nocode" || method === "terminal") && (
        <>
          <ol className="za-numlist">
            {activeMethod.steps.map(([title, text], idx) => (
              <li key={title}>
                <span className={cx("za-num", idx === 0 && "za-num--on")}>{idx + 1}</span>
                <div className="zs-guides-v4__step-body">
                  <p className="zs-row__title zs-guides-v4__step-title">{title}</p>
                  <p className="za-lead">{text}</p>
                </div>
              </li>
            ))}
          </ol>
          {method === "nocode" && onNavigateToConnect && (
            <div className="zs-guides-v4__actions">
              <Button size="sm" variant="primary" onClick={onNavigateToConnect}>
                Открыть «Подключение»
              </Button>
            </div>
          )}
        </>
      )}
    </Card>
  );
}

function AmneziaV4Steps({ onMethodChange }: { onMethodChange: (method: GuideMethodTab) => void }) {
  const { currentIp, hideIpMode } = useGuide();
  const displayIp = formatIp(currentIp, hideIpMode);
  const t = copy.vps.amnezia;

  return (
    <>
      <ol className="za-numlist">
        <li>
          <span className="za-num za-num--on">1</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">{t.step1Title}</p>
            <p className="za-lead">{t.step1Text}</p>
            <div className="guides-mail">
              <div className="guides-mail__head">
                <span className="guides-label">{t.mailTitle}</span>
                <Badge tone="ok" icon="check">
                  {t.mailReady}
                </Badge>
              </div>
              <Rows>
                <Row as="li" title={t.mailIp} trail={<Mono>{t.mailIpValue}</Mono>} />
                <Row as="li" title={t.mailLogin} trail={<Mono>{t.mailLoginValue}</Mono>} />
                <Row as="li" title={t.mailPassword} trail={<Mono>{t.mailPasswordValue}</Mono>} />
              </Rows>
            </div>
          </div>
        </li>
        <li>
          <span className="za-num">2</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">{t.step2Title}</p>
            <div className="zs-guides-v4__actions">
              <Button size="sm" variant="secondary" icon="arrow" onClick={() => openExternal(AMNEZIA_DOWNLOAD_URL)}>
                {t.download}
              </Button>
            </div>
            <Rows className="guides-screens">
              {t.screens.map((screen) => (
                <Row key={screen.title} title={screen.title} sub={<Rich text={screen.text} />} />
              ))}
            </Rows>
          </div>
        </li>
        <li>
          <span className="za-num">3</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">{t.step3Title}</p>
            <p className="za-lead">
              <Rich text={t.step3Text(displayIp)} />
            </p>
            <PinIpButton />
          </div>
        </li>
      </ol>
      <Rows className="guides-fallback">
        <Row
          icon="alert"
          tone="warn"
          title={t.fallbackTitle}
          sub={t.fallbackText}
          onClick={() => onMethodChange("vless_one_cmd")}
        />
      </Rows>
    </>
  );
}

function VlessV4Steps({ onNavigateToConnect }: { onNavigateToConnect?: () => void }) {
  const { currentIp, hideIpMode } = useGuide();
  const displayIp = formatIp(currentIp, hideIpMode);
  const t = copy.vps.vless;

  return (
    <>
      <p className="guides-note">
        <Rich text={t.intro} />
      </p>
      <ol className="za-numlist">
        <li>
          <span className="za-num za-num--on">1</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">{t.step1Title}</p>
            <p className="za-lead">
              <Rich text={t.step1Text} />
            </p>
            <CopyBlock id={CMD_SSH.id} lines={[CMD_SSH.command]} label={CMD_SSH.label} />
          </div>
        </li>
        <li>
          <span className="za-num">2</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">{t.step2Title}</p>
            <p className="guides-label">{t.variantA}</p>
            <CopyBlock id={CMD_VLESS_AUTO.id} lines={[CMD_VLESS_AUTO.command]} label={CMD_VLESS_AUTO.label} />
            <p className="guides-label">{t.variantB}</p>
            <CopyBlock id={CMD_3XUI_VLESS.id} lines={[CMD_3XUI_VLESS.command]} label={CMD_3XUI_VLESS.label} />
          </div>
        </li>
        <li>
          <span className="za-num">3</span>
          <div className="zs-guides-v4__step-body">
            <p className="zs-row__title zs-guides-v4__step-title">{t.step3Title}</p>
            <p className="za-lead">
              <Rich text={t.step3Text(displayIp)} />
            </p>
            <PinIpButton />
            <VpsClientLinksNote onNavigateToConnect={onNavigateToConnect} />
          </div>
        </li>
      </ol>
    </>
  );
}

function CascadeV4Steps({ onNavigateToConnect }: { onNavigateToConnect?: () => void }) {
  const { currentIp, hideIpMode } = useGuide();
  const displayIp = formatIp(currentIp, hideIpMode);
  const t = copy.vps.cascade;
  const [way, setWay] = useState<1 | 2 | 3>(1);

  return (
    <ol className="za-numlist">
      <li>
        <span className="za-num za-num--on">1</span>
        <div className="zs-guides-v4__step-body">
          <p className="zs-row__title zs-guides-v4__step-title">{t.step1Title}</p>
          <p className="za-lead">
            {t.step1Text} · Timeweb Cloud (РФ) + HostVDS / Vultr (зарубежный узел) из списка выше.
          </p>
        </div>
      </li>
      <li>
        <span className="za-num">2</span>
        <div className="zs-guides-v4__step-body">
          <p className="zs-row__title zs-guides-v4__step-title">{t.step2Title}</p>
          <Rows>
            {t.blurbs.map((b) => (
              <Row key={b.title} title={b.title} sub={b.text} />
            ))}
          </Rows>
          <div className="zs-guides-v4__actions">
            <Segmented<"1" | "2" | "3">
              aria-label={t.waysLabel}
              value={String(way) as "1" | "2" | "3"}
              onChange={(v) => setWay(Number(v) as 1 | 2 | 3)}
              options={[
                { value: "1", label: t.ways[0] },
                { value: "2", label: t.ways[1] },
                { value: "3", label: t.ways[2] },
              ]}
            />
          </div>
          <p className="guides-note">{t.waysHints[way - 1]}</p>
          {way === 1 && (
            <div className="guides-way">
              <p className="guides-lead">
                <Rich text={t.way1.intro} />
              </p>
              <p className="guides-label">{t.way1.s21}</p>
              <CopyBlock id={CMD_XRAY_CORE.id} lines={[CMD_XRAY_CORE.command]} label={CMD_XRAY_CORE.label} />
              <p className="guides-label">{t.way1.s22}</p>
              <CopyBlock id={CMD_XRAY_CASCADE.id} lines={[CMD_XRAY_CASCADE.command]} label={CMD_XRAY_CASCADE.label} />
              <p className="guides-lead">
                <Rich text={t.way1.s23} />
              </p>
              <VpsClientLinksNote onNavigateToConnect={onNavigateToConnect} />
            </div>
          )}
          {way === 2 && (
            <div className="guides-way">
              <p className="guides-lead">
                <Rich text={t.way2.intro} />
              </p>
              <ol className="guides-list">
                {t.way2.items.map((item) => (
                  <li key={item}>
                    <Rich text={item} />
                  </li>
                ))}
              </ol>
              <CopyBlock id="cmd-xhttp-settings" lines={XHTTP_SETTINGS_LINES} label="Настройки xhttpSettings" />
            </div>
          )}
          {way === 3 && (
            <div className="guides-way">
              <p className="guides-lead">
                <Rich text={t.way3.intro} />
              </p>
              <p className="guides-label">{t.way3.install}</p>
              <CopyBlock id={CMD_3XUI_IPV6.id} lines={[CMD_3XUI_IPV6.command]} label={CMD_3XUI_IPV6.label} />
              <p className="guides-lead">
                <Rich text={t.way3.outro} />
              </p>
            </div>
          )}
        </div>
      </li>
      <li>
        <span className="za-num">3</span>
        <div className="zs-guides-v4__step-body">
          <p className="zs-row__title zs-guides-v4__step-title">{t.step3Title}</p>
          <p className="za-lead">
            <Rich text={t.step3Text(displayIp)} />
          </p>
          <PinIpButton />
        </div>
      </li>
    </ol>
  );
}
