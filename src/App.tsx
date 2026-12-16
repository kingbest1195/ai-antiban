import { useEffect, useState } from "react";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import { isTauri } from "@tauri-apps/api/core";
import { AppShell } from "./app/AppShell";
import { AlertWindowPage } from "./features/alert";
import { TrayPopoverPage } from "./features/popups";
import { ErrorBoundary } from "./ui";
import "./App.css";

/** Окна alert-popup и tray-popover по URL известны сразу: главное окно в них не монтируем. */
function labelFromUrl(): string {
  const winParam = new URLSearchParams(window.location.search).get("window");
  const isAlert =
    winParam === "alert-popup" ||
    winParam === "alert" ||
    window.location.hash === "#alert-popup" ||
    window.location.hash === "#alert";
  if (isAlert) return "alert-popup";
  const isTray = winParam === "tray-popover" || window.location.hash === "#tray-popover";
  return isTray ? "tray-popover" : "main";
}

function App() {
  const [windowLabel, setWindowLabel] = useState<string>(labelFromUrl);

  useEffect(() => {
    // 1. Параметры URL / hash (например, ?window=alert-popup, ?window=tray-popover)
    const params = new URLSearchParams(window.location.search);
    const winParam = params.get("window");
    if (
      winParam === "alert-popup" ||
      winParam === "alert" ||
      window.location.hash === "#alert-popup" ||
      window.location.hash === "#alert"
    ) {
      setWindowLabel("alert-popup");
      return;
    }
    if (winParam === "tray-popover" || window.location.hash === "#tray-popover") {
      setWindowLabel("tray-popover");
      return;
    }

    // 2. В Tauri смотрим метку окна
    if (isTauri()) {
      try {
        const win = getCurrentWebviewWindow();
        setWindowLabel(win.label);
      } catch (err) {
        console.warn("Could not determine Tauri window label, defaulting to main:", err);
        setWindowLabel("main");
      }
    } else {
      setWindowLabel("main");
    }
  }, []);

  useEffect(() => {
    const isAlert =
      windowLabel === "alert-popup" ||
      window.location.hash === "#alert" ||
      window.location.hash === "#alert-popup";
    const isTray =
      windowLabel === "tray-popover" || window.location.hash === "#tray-popover";
    const isTransparent = isAlert || isTray;
    document.documentElement.classList.toggle("za-transparent-win", isTransparent);
    document.body.classList.toggle("za-transparent-win", isTransparent);
    document.documentElement.classList.toggle("is-alert-popup", isAlert);
    document.body.classList.toggle("is-alert-popup", isAlert);
  }, [windowLabel]);

  const content =
    windowLabel === "alert-popup" ? (
      <AlertWindowPage />
    ) : windowLabel === "tray-popover" ? (
      <TrayPopoverPage />
    ) : (
      <AppShell />
    );

  return (
    <ErrorBoundary
      resetKey={windowLabel}
      onGoOverview={
        windowLabel === "main"
          ? () => {
              if (typeof window !== "undefined") window.location.hash = "";
            }
          : undefined
      }
    >
      {content}
    </ErrorBoundary>
  );
}

export default App;
