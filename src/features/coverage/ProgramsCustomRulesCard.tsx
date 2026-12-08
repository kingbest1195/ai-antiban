import { useEffect, useState } from "react";
import { Button, Card, Icon, Row, Rows, Section, Switch } from "../../ui";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import {
  addCustomAiDomain,
  getCustomAiDomains,
  getProxyGithubOauth,
  getProxyPerplexity,
  getProxyXOauth,
  removeCustomAiDomain,
  setProxyGithubOauth,
  setProxyPerplexity,
  setProxyXOauth,
} from "../../utils/api";

export interface ProgramsCustomRulesCardProps {
  initialDomains?: string[];
  initialGithubOauth?: boolean;
  initialXOauth?: boolean;
  initialPerplexity?: boolean;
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
 * Секции «Свои сайты через защиту» и «Вход через другие сайты» (OAuth GitHub/X + Perplexity B1-4)
 * для раздела «Программы» DS v4.
 */
export function ProgramsCustomRulesCard({
  initialDomains,
  initialGithubOauth,
  initialXOauth,
  initialPerplexity,
  onToast,
}: ProgramsCustomRulesCardProps) {
  const [domains, setDomains] = useState<string[]>(initialDomains ?? []);
  const [draft, setDraft] = useState("");
  const [domainBusy, setDomainBusy] = useState(false);

  const [githubOauth, setGithubOauth] = useState(Boolean(initialGithubOauth));
  const [xOauth, setXOauth] = useState(Boolean(initialXOauth));
  const [perplexity, setPerplexity] = useState(Boolean(initialPerplexity));
  const [busyToggle, setBusyToggle] = useState<"gh" | "x" | "pplx" | null>(null);

  useEffect(() => {
    let alive = true;
    void Promise.all([
      getCustomAiDomains().catch(() => null),
      getProxyGithubOauth().catch(() => null),
      getProxyXOauth().catch(() => null),
      getProxyPerplexity().catch(() => null),
    ]).then(([d, gh, x, pplx]) => {
      if (!alive) return;
      if (d !== null) setDomains(d);
      if (gh !== null) setGithubOauth(gh);
      if (x !== null) setXOauth(x);
      if (pplx !== null) setPerplexity(pplx);
    });
    return () => {
      alive = false;
    };
  }, []);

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
    kind: "gh" | "x" | "pplx",
    next: boolean,
    save: (v: boolean) => Promise<boolean>,
    apply: (v: boolean) => void,
  ) => {
    if (busyToggle) return;
    setBusyToggle(kind);
    try {
      const saved = await save(next);
      apply(saved);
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
              placeholder="например, v0.dev — протокол и путь уберём сами"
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

      <Section title="Вход через другие сайты и Perplexity">
        <Card>
          <Rows>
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
