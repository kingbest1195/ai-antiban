import { useEffect, useState } from "react";
import type { RoutesSnapshot } from "../../types";
import { Button, Card, Icon, Row, Rows, Section, Switch } from "../../ui";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import {
  addCustomAiDomain,
  getCreatorPresetEnabled,
  getCustomAiDomains,
  getProxyGithubOauth,
  getProxyPerplexity,
  getProxyXOauth,
  removeCustomAiDomain,
  setCreatorPresetEnabled,
  setProxyGithubOauth,
  setProxyPerplexity,
  setProxyXOauth,
} from "../../utils/api";
import { CREATOR_PRESET_DOMAINS, resolveCreatorPresetRoute } from "./creatorPresetRoute";
import "./coverage.css";

export interface ProgramsCustomRulesCardProps {
  initialDomains?: string[];
  initialCreatorPreset?: boolean;
  initialGithubOauth?: boolean;
  initialXOauth?: boolean;
  initialPerplexity?: boolean;
  routesSnapshot?: RoutesSnapshot | null;
  sysproxyActive?: boolean;
  vpnConnected?: boolean;
  disabledProviders?: readonly string[] | null;
  onRefreshState?: () => Promise<unknown> | void;
  onToast?: ShowToast;
}

function normalizeDomainInput(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "");
}

/**
 * Секции «Свои сайты через защиту», «Пресет: AI-Креатор» и «Вход через другие сайты» (OAuth GitHub/X + Perplexity)
 * для раздела «Программы» DS v4.
 */
export function ProgramsCustomRulesCard({
  initialDomains,
  initialCreatorPreset,
  initialGithubOauth,
  initialXOauth,
  initialPerplexity,
  routesSnapshot = null,
  sysproxyActive = true,
  vpnConnected = false,
  disabledProviders,
  onRefreshState,
  onToast,
}: ProgramsCustomRulesCardProps) {
  const [domains, setDomains] = useState<string[]>(initialDomains ?? []);
  const [draft, setDraft] = useState("");
  const [domainBusy, setDomainBusy] = useState(false);

  const [creatorPreset, setCreatorPreset] = useState(Boolean(initialCreatorPreset));
  const [githubOauth, setGithubOauth] = useState(Boolean(initialGithubOauth));
  const [xOauth, setXOauth] = useState(Boolean(initialXOauth));
  const [perplexity, setPerplexity] = useState(Boolean(initialPerplexity));
  const [busyToggle, setBusyToggle] = useState<"creator" | "gh" | "x" | "pplx" | null>(null);

  useEffect(() => {
    if (initialCreatorPreset !== undefined) {
      setCreatorPreset(Boolean(initialCreatorPreset));
    }
  }, [initialCreatorPreset]);

  useEffect(() => {
    let alive = true;
    void Promise.all([
      getCustomAiDomains().catch(() => null),
      getCreatorPresetEnabled().catch(() => null),
      getProxyGithubOauth().catch(() => null),
      getProxyXOauth().catch(() => null),
      getProxyPerplexity().catch(() => null),
    ]).then(([d, creator, gh, x, pplx]) => {
      if (!alive) return;
      if (d !== null) setDomains(d);
      if (creator !== null) setCreatorPreset(creator);
      if (gh !== null) setGithubOauth(gh);
      if (x !== null) setXOauth(x);
      if (pplx !== null) setPerplexity(pplx);
    });
    return () => {
      alive = false;
    };
  }, []);

  const creatorRoute = resolveCreatorPresetRoute({
    routesSnapshot,
    disabledProviders,
    vpnConnected,
  });

  const handleAddDomain = async () => {
    const clean = normalizeDomainInput(draft);
    if (!clean || !clean.includes(".") || domains.includes(clean) || domainBusy) return;
    setDomainBusy(true);
    try {
      const updated = await addCustomAiDomain(clean);
      setDomains(updated);
      setDraft("");
      onToast?.(`${clean} теперь открывается через защиту`, undefined, "success");
    } catch (err) {
      onToast?.("Не удалось добавить сайт", humanizeErrorText(err), "error");
    } finally {
      setDomainBusy(false);
    }
  };

  const handleRemoveDomain = async (domain: string) => {
    if (domainBusy) return;
    setDomainBusy(true);
    try {
      const updated = await removeCustomAiDomain(domain);
      setDomains(updated);
    } catch (err) {
      onToast?.("Не удалось убрать сайт", humanizeErrorText(err), "error");
    } finally {
      setDomainBusy(false);
    }
  };

  const toggleFlag = async (
    kind: "creator" | "gh" | "x" | "pplx",
    next: boolean,
    save: (v: boolean) => Promise<boolean>,
    apply: (v: boolean) => void,
  ) => {
    if (busyToggle) return;
    setBusyToggle(kind);
    try {
      const saved = await save(next);
      apply(saved);
      await Promise.resolve(onRefreshState?.()).catch(() => undefined);
      if (kind === "creator") {
        if (saved) {
          onToast?.(
            `Пресет «AI-Креатор» включён: 7 доменов (Midjourney, Higgsfield, Suno, Runway, Kling) → ${creatorRoute.toastTarget}`,
            !sysproxyActive
              ? "Защита сейчас выключена — включите её, чтобы маршрутизация доменов заработала."
              : undefined,
            !sysproxyActive ? "warning" : "success",
          );
        } else {
          onToast?.(
            "Пресет «AI-Креатор» выключен (ваши ручные сайты сохранены)",
            undefined,
            "info",
          );
        }
      }
    } catch (err) {
      onToast?.("Не удалось изменить настройку", humanizeErrorText(err), "error");
    } finally {
      setBusyToggle(null);
    }
  };

  return (
    <>
      <section className="za-section">
        <div className="za-section__head">
          <h2 className="zs-overline">Свои сайты через защиту</h2>
          <span className="zs-card__aside">
            {domains.length ? `${domains.length} своих` : "своих пока нет"}
          </span>
        </div>
        <Card>
          <p className="za-lead">
            Встроенного списка хватает для Claude, ChatGPT, Gemini, Cursor, Copilot, DeepSeek, Grok и OpenRouter.
            Добавьте сайт, если его нет в списке.
          </p>
          {domains.length > 0 && (
            <div className="za-chips" style={{ marginTop: 12 }}>
              {domains.map((name) => (
                <span key={name} className="za-chip">
                  {name}
                  <button
                    type="button"
                    aria-label={`Убрать ${name}`}
                    disabled={domainBusy}
                    onClick={() => void handleRemoveDomain(name)}
                  >
                    <Icon name="x" size={12} />
                  </button>
                </span>
              ))}
            </div>
          )}
          <div className="za-addrow">
            <label
              style={{ position: "absolute", width: 1, height: 1, overflow: "hidden" }}
              htmlFor="za-domain"
            >
              Адрес сайта
            </label>
            <input
              className="zs-input"
              id="za-domain"
              placeholder="например, v0.dev"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  void handleAddDomain();
                }
              }}
              autoComplete="off"
            />
            <Button disabled={domainBusy} onClick={() => void handleAddDomain()}>
              Добавить
            </Button>
          </div>
        </Card>
      </section>

      <Section title="Пресет и вход через другие сайты">
        <Card>
          <Rows>
            <li className="zs-row zs-creator-row" data-testid="creator-preset-row">
              <span className={creatorPreset ? "zs-row__icon zs-row__icon--ok" : "zs-row__icon"}>
                <Icon name="zap" />
              </span>
              <div className="zs-row__body">
                <p className="zs-row__title">Пресет: AI-Креатор</p>
                <p className="zs-row__sub">
                  {creatorPreset
                    ? "Включён: Midjourney · Higgsfield · Suno · Runway · Kling, свои сайты сохраняются"
                    : "Midjourney · Higgsfield · Suno · Runway · Kling — не затрагивает ваши добавленные сайты"}
                </p>
              </div>
              <div className="zs-row__trail">
                <Switch
                  checked={creatorPreset}
                  disabled={busyToggle === "creator"}
                  aria-label="Пресет: AI-Креатор"
                  onChange={(next) =>
                    void toggleFlag("creator", next, setCreatorPresetEnabled, setCreatorPreset)
                  }
                />
              </div>
              {creatorPreset && (
                <div className="zs-creator-row__detail" data-testid="creator-preset-details">
                  <p className="zs-creator-row__route" data-testid="creator-preset-route">
                    {creatorRoute.rowSummary}
                    {!sysproxyActive ? " · Защита выключена — включите её в Обзоре" : ""}
                  </p>
                  <div className="zs-creator-row__chips" aria-label="Домены пресета AI-Креатор">
                    {CREATOR_PRESET_DOMAINS.map((domain) => (
                      <span key={domain} className="zs-creator-row__chip">
                        {domain}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </li>
            <Row
              icon="term"
              title="Вход GitHub для VS Code и Copilot"
              sub={
                githubOauth
                  ? "github.com идёт через защиту — git clone станет медленнее"
                  : "Выключено: git clone и GitHub идут напрямую, на полной скорости"
              }
              trail={
                <Switch
                  checked={githubOauth}
                  disabled={busyToggle === "gh"}
                  aria-label="Вход GitHub через защиту"
                  onChange={(next) =>
                    void toggleFlag("gh", next, setProxyGithubOauth, setGithubOauth)
                  }
                />
              }
            />
            <Row
              icon="globe"
              title="Вход через X для Grok"
              sub={
                xOauth
                  ? "x.com идёт через защиту, лента тоже"
                  : "Выключено: лента X открывается напрямую"
              }
              trail={
                <Switch
                  checked={xOauth}
                  disabled={busyToggle === "x"}
                  aria-label="Вход X через защиту"
                  onChange={(next) => void toggleFlag("x", next, setProxyXOauth, setXOauth)}
                />
              }
            />
            <Row
              icon="zap"
              title="Маршрутизировать Perplexity / Comet"
              sub={
                perplexity
                  ? "perplexity.ai и pplx.ai идут через защиту Заставы"
                  : "Выключено по умолчанию: Perplexity и Comet работают напрямую без блокировки Anthropic"
              }
              trail={
                <Switch
                  checked={perplexity}
                  disabled={busyToggle === "pplx"}
                  aria-label="Маршрутизировать Perplexity / Comet"
                  onChange={(next) =>
                    void toggleFlag("pplx", next, setProxyPerplexity, setPerplexity)
                  }
                />
              }
            />
          </Rows>
        </Card>
      </Section>
    </>
  );
}
