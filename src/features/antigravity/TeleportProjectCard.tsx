import { useEffect, useState } from "react";
import { Badge, Banner, Button, Card, Collapse, Field, Icon, Segmented } from "../../ui";
import type { SegmentedOption } from "../../ui";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import { writeClipboard } from "../../shared/lib/clipboard";
import type { BidirectionalTeleportResult, ContextDirection } from "../../types";
import {
  discoverTeleportProjects,
  pickProjectFolder,
  restoreProjectContextBackup,
  teleportProjectContext,
} from "../../utils/api/antigravityShield";
import type { DiscoveredProject } from "../../utils/api/antigravityShield";
import type { ExplainTargetProps } from "../mascot";

const IS_WINDOWS =
  typeof navigator !== "undefined" && /Win/i.test(navigator.platform || navigator.userAgent || "");

const PROJECT_DIR_PRESETS: ReadonlyArray<{ label: string; path: string }> = IS_WINDOWS
  ? [
      { label: "C:\\projects", path: "C:\\projects" },
      { label: "Desktop", path: "%USERPROFILE%\\Desktop" },
    ]
  : [
      { label: "~/projects", path: "~/projects" },
      { label: "~/Desktop", path: "~/Desktop" },
    ];

const DIRECTION_OPTIONS: SegmentedOption<ContextDirection>[] = [
  { value: "claude_to_agents", label: "Claude → Antigravity / Codex" },
  { value: "agents_to_claude", label: "Antigravity / Codex → Claude" },
];

export interface TeleportProjectCardProps {
  onToast?: ShowToast;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

function projectMarkerLabel(p: DiscoveredProject): string {
  if (p.hasClaudeMd) return "CLAUDE.md";
  if (p.hasAgentsMd) return "AGENTS.md";
  return ".gemini/GEMINI.md";
}

/** Двусторонний переезд контекста проекта `CLAUDE.md ↔ AGENTS.md / .gemini/GEMINI.md` в 1 клик. */
export function TeleportProjectCard({ onToast, getExplainProps }: TeleportProjectCardProps) {
  const [direction, setDirection] = useState<ContextDirection>("claude_to_agents");
  const [projectDir, setProjectDir] = useState("");
  const [discovered, setDiscovered] = useState<DiscoveredProject[]>([]);
  const [busy, setBusy] = useState<"write" | "copy" | "restore" | "pick" | null>(null);
  const [result, setResult] = useState<BidirectionalTeleportResult | null>(null);
  const [hasBackup, setHasBackup] = useState(false);
  const [techOpen, setTechOpen] = useState(false);

  useEffect(() => {
    let alive = true;
    discoverTeleportProjects()
      .then((list) => {
        if (alive && Array.isArray(list)) {
          setDiscovered(list);
        }
      })
      .catch(() => {
        // Silent fallback to manual input / folder picker
      });
    return () => {
      alive = false;
    };
  }, []);

  const handlePickFolder = async () => {
    if (busy) return;
    setBusy("pick");
    try {
      const picked = await pickProjectFolder();
      if (picked) {
        setProjectDir(picked);
      }
    } catch (err) {
      onToast?.(
        "Не удалось открыть выбор папки",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setBusy(null);
    }
  };

  const runTeleport = async (writeToProject: boolean) => {
    if (busy) return;
    const trimmedDir = projectDir.trim();
    if (writeToProject && !trimmedDir) {
      onToast?.("Укажите папку проекта", "Выберите или вставьте путь к папке проекта.", "warning");
      return;
    }

    setBusy(writeToProject ? "write" : "copy");
    try {
      const res = await teleportProjectContext(
        direction,
        trimmedDir || null,
        writeToProject,
        !writeToProject,
      );
      setResult(res);
      if (res.backupFiles.length > 0) {
        setHasBackup(true);
      }
      await writeClipboard(res.primaryMarkdown);

      const redactedNote =
        res.secretsRedactedCount > 0 ? ` · Вырезано ключей: ${res.secretsRedactedCount} ([REDACTED])` : "";
      if (writeToProject) {
        onToast?.(
          "Правила перенесены в проект",
          `Файлов: ${res.filesWritten.length}${redactedNote}. Копия в буфере.`,
          "success",
        );
      } else {
        onToast?.("Контекст скопирован", `Готово к вставке${redactedNote}.`, "success");
      }
    } catch (err) {
      onToast?.(
        "Не удалось перенести правила",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setBusy(null);
    }
  };

  const handleRestoreBackup = async () => {
    const trimmedDir = projectDir.trim();
    if (busy || !trimmedDir) return;
    setBusy("restore");
    try {
      const res = await restoreProjectContextBackup(trimmedDir);
      setHasBackup(false);
      onToast?.(
        "Файлы проекта восстановлены",
        `Откат из .zastava-backup: ${res.restoredFiles.length} ф.`,
        "success",
      );
    } catch (err) {
      onToast?.(
        "Не удалось откатить проект",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setBusy(null);
    }
  };

  const restoreExplain = getExplainProps ? getExplainProps("restore") : { "data-explain": "restore" as const };

  return (
    <Card
      data-tour="antigravity-teleport"
      title="Перенос инструкций между ИИ-редакторами"
      aside={<Badge tone="neutral">1 клик</Badge>}
    >
      <p className="za-lead">
        Переносит правила вашего проекта между Claude Code и Antigravity / Codex, чтобы второй
        редактор работал с тем же контекстом. Секретные ключи удаляются автоматически, а старый
        файл сохраняется в резервную копию.
      </p>

      <div style={{ marginTop: 12 }}>
        <Segmented
          aria-label="Направление переноса правил"
          options={DIRECTION_OPTIONS}
          value={direction}
          onChange={(next) => {
            setDirection(next);
            setResult(null);
          }}
        />
      </div>

      <div style={{ marginTop: 12 }}>
        <Field
          label="Папка проекта"
          placeholder={IS_WINDOWS ? "C:\\projects\\my-app" : "~/projects/my-app"}
          value={projectDir}
          onChange={(e) => setProjectDir(e.target.value)}
          action={
            <Button
              type="button"
              icon="folder"
              disabled={busy !== null}
              onClick={() => void handlePickFolder()}
            >
              {busy === "pick" ? "Выбор…" : "Выбрать папку…"}
            </Button>
          }
        />
        <div className="za-svc" style={{ marginTop: 8 }}>
          {discovered.length > 0
            ? discovered.map((proj) => (
                <button
                  key={proj.path}
                  type="button"
                  className="za-tag"
                  aria-pressed={projectDir === proj.path}
                  onClick={() => setProjectDir(proj.path)}
                >
                  {`${proj.name} · ${projectMarkerLabel(proj)}`}
                </button>
              ))
            : PROJECT_DIR_PRESETS.map((preset) => (
                <button
                  key={preset.path}
                  type="button"
                  className="za-tag"
                  aria-pressed={projectDir === preset.path}
                  onClick={() => setProjectDir(preset.path)}
                >
                  {preset.label}
                </button>
              ))}
        </div>
      </div>

      <div style={{ display: "flex", gap: 8, marginTop: 12, flexWrap: "wrap" }}>
        <Button
          variant="primary"
          disabled={busy !== null || !projectDir.trim()}
          onClick={() => void runTeleport(true)}
        >
          {busy === "write" ? "Переносим…" : "Перенести в 1 клик"}
        </Button>
        <Button
          icon="copy"
          disabled={busy !== null}
          onClick={() => void runTeleport(false)}
        >
          {busy === "copy" ? "Копируем…" : "Скопировать текст"}
        </Button>
        <Button
          variant="quiet"
          disabled={busy !== null || (!hasBackup && !projectDir.trim())}
          onClick={() => void handleRestoreBackup()}
          {...restoreExplain}
        >
          {busy === "restore" ? "Возвращаем…" : "Вернуть старый файл"}
        </Button>
      </div>

      <div style={{ marginTop: 10 }}>
        <button
          type="button"
          className="za-disclosure"
          aria-expanded={techOpen}
          onClick={() => setTechOpen((prev) => !prev)}
        >
          <Icon name="chev" size={14} />
          Технические детали
        </button>
        <Collapse open={techOpen}>
          <p className="zs-row__sub" style={{ marginTop: 6 }}>
            Переносит инструкции между <code>CLAUDE.md</code> и{" "}
            <code>AGENTS.md / .gemini/GEMINI.md</code>. Токены и ключи заменяются на{" "}
            <code>[REDACTED]</code>, а оригинальные файлы сохраняются в папке{" "}
            <code>.zastava-backup</code>.
          </p>
        </Collapse>
      </div>

      {result && (
        <Banner
          tone="ok"
          icon="check"
          title={
            result.filesWritten.length > 0
              ? `Записано файлов: ${result.filesWritten.length}`
              : "Инструкции подготовлены и скопированы"
          }
          className="zs-bunker__block"
        >
          <span>
            Источники: {result.sourcesUsed.join(", ") || "—"}
            {result.secretsRedactedCount > 0
              ? ` · Удалено ключей: ${result.secretsRedactedCount}`
              : " · Ключей не найдено"}
            {result.backupFiles.length > 0
              ? ` · Резервные копии: ${result.backupFiles.length}`
              : ""}
          </span>
        </Banner>
      )}
    </Card>
  );
}
