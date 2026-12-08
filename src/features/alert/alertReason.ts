/**
 * Очищает техническую причину перехвата (`gate_reason`) от кодов и англоязычного жаргона
 * для отображения пользователю (исходное значение сохраняется в ErrorDetailsSpoiler).
 */
export function sanitizeGateReason(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/^[A-Z0-9_]+:\s*/, "")
    .replace(/\bStrict\s+Pinning\b/gi, "строгий режим IP")
    .replace(/\bVPS\b/gi, "VPN-сервер")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned;
}

function normalizeForComparison(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Проверяет, не дублирует ли `gateReason` основной текст `textBody`.
 */
export function isRedundantAlertReason(gateReason: string, textBody: string): boolean {
  const normGate = normalizeForComparison(gateReason);
  const normBody = normalizeForComparison(textBody);
  if (!normGate || !normBody) return false;
  if (normGate === normBody) return true;
  if (normGate.length >= 12 && (normBody.includes(normGate) || normGate.includes(normBody))) {
    return true;
  }
  const gateWords = normGate.split(" ").filter((w) => w.length > 2);
  const bodyWords = new Set(normBody.split(" ").filter((w) => w.length > 2));
  if (gateWords.length >= 3 && bodyWords.size >= 3) {
    const overlap = gateWords.filter((w) => bodyWords.has(w)).length;
    if (overlap / gateWords.length >= 0.75) return true;
  }
  return false;
}
