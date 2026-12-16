import { Component } from "react";
import type { ErrorInfo, ReactNode } from "react";
import { Banner } from "./Banner";
import { Button } from "./Button";
import { Card } from "./Card";

export interface ErrorBoundaryProps {
  children?: ReactNode;
  /** При смене ключа ошибка автоматически сбрасывается (например, при переключении вкладки). */
  resetKey?: string | number;
  title?: string;
  description?: string;
  onReload?: () => void;
  onGoOverview?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string | null;
  lastResetKey?: string | number;
}

/** Перехватывает ошибки рендера раздела или окна, не допуская чёрного экрана. */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
      errorMessage: null,
      lastResetKey: props.resetKey,
    };
  }

  static getDerivedStateFromError(error: unknown): Partial<ErrorBoundaryState> {
    const message = error instanceof Error ? error.message : String(error ?? "");
    return {
      hasError: true,
      errorMessage: message.trim() || null,
    };
  }

  static getDerivedStateFromProps(
    props: ErrorBoundaryProps,
    state: ErrorBoundaryState,
  ): Partial<ErrorBoundaryState> | null {
    if (props.resetKey !== state.lastResetKey) {
      return {
        hasError: false,
        errorMessage: null,
        lastResetKey: props.resetKey,
      };
    }
    return null;
  }

  componentDidCatch(error: unknown, info: ErrorInfo) {
    console.error("[ErrorBoundary] Ошибка рендера:", error, info.componentStack);
  }

  private handleReload = () => {
    this.setState({ hasError: false, errorMessage: null });
    this.props.onReload?.();
  };

  private handleGoOverview = () => {
    this.setState({ hasError: false, errorMessage: null });
    this.props.onGoOverview?.();
  };

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const title = this.props.title ?? "Экран временно недоступен";
    const description =
      this.props.description ??
      "Возникла непредвиденная ошибка интерфейса. Остальные разделы и защита продолжают работать.";

    return (
      <div
        className="za-page"
        data-testid="error-boundary-fallback"
        style={{ padding: "var(--space-5)", maxWidth: 560, margin: "0 auto" }}
      >
        <Card title={title}>
          <Banner tone="danger" icon="alert" title="Ошибка отображения" role="alert">
            <span>{description}</span>
            {this.state.errorMessage && (
              <span
                style={{
                  display: "block",
                  marginTop: "var(--space-2)",
                  fontFamily: "var(--font-mono)",
                  fontSize: 12,
                  color: "var(--ink-3)",
                  overflowWrap: "anywhere",
                }}
              >
                {this.state.errorMessage}
              </span>
            )}
          </Banner>
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              gap: "var(--space-2)",
              marginTop: "var(--space-4)",
            }}
          >
            <Button variant="primary" icon="refresh" onClick={this.handleReload}>
              Перезагрузить экран
            </Button>
            {this.props.onGoOverview && (
              <Button variant="secondary" icon="back" onClick={this.handleGoOverview}>
                На Обзор
              </Button>
            )}
          </div>
        </Card>
      </div>
    );
  }
}
