import { useState } from "react";
import { Button } from "../../ui";
import { maskIpsInText } from "../lib/format";
import { writeClipboard } from "../lib/clipboard";

export interface ErrorDetailsSpoilerProps {
  rawDetail: string;
  hideIpMode?: boolean;
  title?: string;
}

/**
 * Скрытый по умолчанию спойлер технических деталей ошибки (§8.2):
 * «Детали для поддержки ▾» + кнопка «Скопировать для поддержки» с маскированием IP при `hideIpMode`.
 */
export function ErrorDetailsSpoiler({
  rawDetail,
  hideIpMode = false,
  title,
}: ErrorDetailsSpoilerProps) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState<"idle" | "done" | "fail">("idle");

  const sanitized = maskIpsInText(rawDetail, hideIpMode);

  const handleCopy = async () => {
    const lines = [
      title ? `Ошибка: ${title}` : null,
      `Детали: ${sanitized}`,
      `Время: ${new Date().toISOString()}`,
    ]
      .filter(Boolean)
      .join("\n");
    const ok = await writeClipboard(lines);
    setCopied(ok ? "done" : "fail");
    window.setTimeout(() => setCopied("idle"), 2400);
  };

  return (
    <div className="zs-error-spoiler">
      <button
        type="button"
        className="zs-error-spoiler__toggle"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
      >
        {open ? "Детали для поддержки ▴" : "Детали для поддержки ▾"}
      </button>
      {open && (
        <div className="zs-error-spoiler__body">
          <pre className="zs-error-spoiler__code">{sanitized}</pre>
          <Button
            size="sm"
            variant="secondary"
            icon={copied === "done" ? "check" : "copy"}
            onClick={() => void handleCopy()}
          >
            {copied === "done"
              ? "Скопировано"
              : copied === "fail"
                ? "Не удалось скопировать"
                : "Скопировать для поддержки"}
          </Button>
        </div>
      )}
    </div>
  );
}
