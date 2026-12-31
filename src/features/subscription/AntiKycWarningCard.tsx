import { Banner, Button, Card } from "../../ui";
import { subscription } from "../../shared/copy/ru";

const copy = subscription.antiKyc;

export interface AntiKycWarningCardProps {
  /** Прямой переход в Бункер 2.0 / к экспорту веб-чатов. */
  onNavigateToBunker?: () => void;
  /** Если true — рендерится компактным блоком без внешней Card (внутри другой карточки). */
  embedded?: boolean;
}

function triggerBunkerFallback(): void {
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
    if (typeof CustomEvent === "function") {
      window.dispatchEvent(new CustomEvent("zastava:open-bunker"));
    }
  }
  if (typeof document !== "undefined") {
    document.getElementById("bunker-section")?.scrollIntoView?.({
      behavior: "smooth",
      block: "start",
    });
  }
}

/** Антикризисная памятка при запросе проверки личности (KYC): запрет документов РФ и быстрый переход в Бункер 2.0. */
export function AntiKycWarningCard({
  onNavigateToBunker,
  embedded = false,
}: AntiKycWarningCardProps) {
  const handleOpenBunker = () => {
    if (onNavigateToBunker) {
      onNavigateToBunker();
      return;
    }
    triggerBunkerFallback();
  };

  const banner = (
    <Banner
      tone="danger"
      icon="alert"
      role="alert"
      title={embedded ? copy.title : undefined}
      action={
        <Button
          size="sm"
          variant="secondary"
          icon="folder"
          onClick={handleOpenBunker}
        >
          {copy.cta}
        </Button>
      }
    >
      {copy.warning}
    </Banner>
  );

  if (embedded) {
    return <div className="subs-block-gap">{banner}</div>;
  }

  return <Card title={copy.title}>{banner}</Card>;
}
