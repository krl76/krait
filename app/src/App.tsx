import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "./api/tauri";
import { ConfirmModal } from "./components/ConfirmModal";
import { MacOsFdaBanner } from "./components/MacOsFdaBanner";
import { Sidebar } from "./components/Sidebar";
import { SUPPORTED_LOCALES, formatLocalizedText, i18n } from "./i18n";
import type {
  ApiError,
  AppSettings,
  LocaleCode,
  NavSection,
  ThemeMode,
} from "./types/krait";

function isApiError(value: unknown): value is ApiError {
  return (
    typeof value === "object" &&
    value !== null &&
    "code" in value &&
    typeof (value as ApiError).code === "string" &&
    "message" in value &&
    typeof (value as ApiError).message === "object" &&
    (value as ApiError).message !== null &&
    "key" in (value as ApiError).message &&
    typeof (value as ApiError).message.key === "string"
  );
}

const DEFAULT_SETTINGS: AppSettings = {
  locale: "en",
  theme: "System",
  stale_days_threshold: 30,
  large_file_min_mb: 100,
  duplicate_min_mb: 1,
};

const SECTION_TITLES: Record<NavSection, string> = {
  overview: "nav.overview",
  storage: "nav.storage",
  processes: "nav.processes",
  startup: "nav.startup",
  hardware: "nav.health",
  settings: "nav.settings",
};

function applyTheme(theme: ThemeMode): void {
  let useDark = false;
  if (theme === "Dark") {
    useDark = true;
  } else if (theme === "System" && typeof window.matchMedia === "function") {
    useDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  }
  document.documentElement.classList.toggle("dark", useDark);
}

export function App() {
  const { t } = useTranslation();
  const [activeSection, setActiveSection] = useState<NavSection>("overview");
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [fdaStatus, setFdaStatus] = useState<boolean | null>(null);
  const [frozenExitPids, setFrozenExitPids] = useState<number[] | null>(null);
  const [frozenExitError, setFrozenExitError] = useState<string | null>(null);
  const [frozenExitNeedsElevation, setFrozenExitNeedsElevation] =
    useState(false);

  useEffect(() => {
    let active = true;

    void kraitApi
      .getSettings()
      .then((loaded) => {
        if (!active) {
          return;
        }
        setSettings(loaded);
        void i18n.changeLanguage(loaded.locale);
        applyTheme(loaded.theme);
      })
      .catch(() => {
        applyTheme(DEFAULT_SETTINGS.theme);
      });

    void kraitApi
      .getMacosFdaStatus()
      .then((status) => {
        if (active) {
          setFdaStatus(status);
        }
      })
      .catch(() => {
        if (active) {
          setFdaStatus(null);
        }
      });

    let unlisten: (() => void) | undefined;
    void kraitApi
      .onConfirmExitFrozen((payload) => {
        if (active && payload.pids.length > 0) {
          setFrozenExitError(null);
          setFrozenExitNeedsElevation(false);
          setFrozenExitPids(payload.pids);
        }
      })
      .then((fn) => {
        if (active) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  useEffect(() => {
    applyTheme(settings.theme);
    if (
      settings.theme !== "System" ||
      typeof window.matchMedia !== "function"
    ) {
      return;
    }
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = () => applyTheme("System");
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, [settings.theme]);

  const updateSettings = async (next: AppSettings) => {
    setSettings(next);
    void i18n.changeLanguage(next.locale);
    applyTheme(next.theme);
    try {
      await kraitApi.saveSettings(next);
    } catch {
      // Keep UI responsive; Task 9 Settings view surfaces inline errors.
    }
  };

  const handleUnfreezeAndQuit = async (allowElevation: boolean) => {
    setFrozenExitError(null);
    try {
      await kraitApi.unfreezeAllAndQuit(allowElevation);
    } catch (err) {
      const detail = isApiError(err)
        ? formatLocalizedText(err.message)
        : err instanceof Error && err.message
          ? err.message
          : t("error.unknown");
      setFrozenExitError(t("processes.unfreeze_quit_failed", { detail }));
      setFrozenExitNeedsElevation(true);
    }
  };

  const closeFrozenExitModal = () => {
    setFrozenExitPids(null);
    setFrozenExitError(null);
    setFrozenExitNeedsElevation(false);
  };

  return (
    <div className="flex h-full min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <Sidebar active={activeSection} onSelect={setActiveSection} />

      <main className="flex-1 overflow-y-auto px-8 py-7">
        <div className="mx-auto max-w-5xl">
          <MacOsFdaBanner
            status={fdaStatus}
            onOpenSettings={() => kraitApi.openMacosFdaSettings()}
          />

          <header className="mb-6">
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
              {t(SECTION_TITLES[activeSection])}
            </h1>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              {t("app.tagline")}
            </p>
          </header>

          {activeSection === "settings" ? (
            <section className="space-y-6 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
              <div className="grid gap-6 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="krait-language-select"
                    className="block text-sm font-medium text-slate-700 dark:text-slate-200"
                  >
                    {t("settings.language")}
                  </label>
                  <select
                    id="krait-language-select"
                    value={settings.locale}
                    onChange={(event) =>
                      void updateSettings({
                        ...settings,
                        locale: event.target.value as LocaleCode,
                      })
                    }
                    className="mt-2 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                  >
                    {SUPPORTED_LOCALES.map((loc) => (
                      <option key={loc.code} value={loc.code}>
                        {loc.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="krait-theme-select"
                    className="block text-sm font-medium text-slate-700 dark:text-slate-200"
                  >
                    {t("settings.theme")}
                  </label>
                  <select
                    id="krait-theme-select"
                    value={settings.theme}
                    onChange={(event) =>
                      void updateSettings({
                        ...settings,
                        theme: event.target.value as ThemeMode,
                      })
                    }
                    className="mt-2 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                  >
                    <option value="System">{t("settings.theme_system")}</option>
                    <option value="Light">{t("settings.theme_light")}</option>
                    <option value="Dark">{t("settings.theme_dark")}</option>
                  </select>
                </div>
              </div>

              <div className="rounded-xl bg-slate-50 p-4 dark:bg-slate-800/60">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                  {t("settings.about_title")}
                </h2>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
                  {t("settings.about_body")}
                </p>
              </div>
            </section>
          ) : (
            <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
              <p className="text-sm text-slate-600 dark:text-slate-300">
                {t("overview.zero_background")}
              </p>
            </section>
          )}
        </div>
      </main>

      <ConfirmModal
        open={frozenExitPids !== null}
        title={t("app.name")}
        body={t("processes.quit_frozen_warning")}
        errorMessage={frozenExitError}
        confirmLabel={
          frozenExitNeedsElevation
            ? t("processes.unfreeze_and_quit_elevated")
            : t("processes.unfreeze_and_quit")
        }
        secondaryLabel={t("processes.quit_anyway")}
        cancelLabel={t("common.cancel")}
        onConfirm={() => void handleUnfreezeAndQuit(frozenExitNeedsElevation)}
        onSecondary={() => void kraitApi.forceQuitApp()}
        onCancel={closeFrozenExitModal}
      />
    </div>
  );
}
