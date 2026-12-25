import {
  FolderPlus,
  Info,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "../api/tauri";
import { SUPPORTED_LOCALES, i18n } from "../i18n";
import type {
  AppDataInfo,
  AppSettings,
  LocaleCode,
  ThemeMode,
} from "../types/krait";
import { formatErrorDetail } from "../utils/format";

interface SettingsPageProps {
  settings: AppSettings;
  macosFdaStatus: boolean | null;
  onSettingsChange: (next: AppSettings) => Promise<void> | void;
  onOpenMacosFdaSettings: () => Promise<void> | void;
}

const MAX_STALE_DAYS = 36_500;
const MAX_FILE_MIN_MB = 1_000_000;

function parsePositiveInt(raw: string, max: number): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const value = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(value) || value < 1 || value > max) {
    return null;
  }
  return value;
}

export function SettingsPage({
  settings,
  macosFdaStatus,
  onSettingsChange,
  onOpenMacosFdaSettings,
}: SettingsPageProps) {
  const { t } = useTranslation();
  const [staleDaysInput, setStaleDaysInput] = useState(
    String(settings.stale_days_threshold),
  );
  const [largeMbInput, setLargeMbInput] = useState(
    String(settings.large_file_min_mb),
  );
  const [dupMbInput, setDupMbInput] = useState(
    String(settings.duplicate_min_mb),
  );
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [settingsSaved, setSettingsSaved] = useState(false);

  const [exclusions, setExclusions] = useState<string[]>([]);
  const [manualExclusion, setManualExclusion] = useState("");
  const [exclusionsError, setExclusionsError] = useState<string | null>(null);
  const [exclusionsBusy, setExclusionsBusy] = useState(false);

  const [appDataInfo, setAppDataInfo] = useState<AppDataInfo | null>(null);
  const [appInfoError, setAppInfoError] = useState<string | null>(null);

  useEffect(() => {
    setStaleDaysInput(String(settings.stale_days_threshold));
    setLargeMbInput(String(settings.large_file_min_mb));
    setDupMbInput(String(settings.duplicate_min_mb));
  }, [
    settings.stale_days_threshold,
    settings.large_file_min_mb,
    settings.duplicate_min_mb,
  ]);

  useEffect(() => {
    let active = true;

    void kraitApi
      .listExclusions()
      .then((list) => {
        if (active) {
          setExclusions(list);
        }
      })
      .catch((err) => {
        if (active) {
          setExclusionsError(
            i18n.t("settings.exclusions_failed", {
              detail: formatErrorDetail(err, i18n.t("error.unknown")),
            }),
          );
        }
      });

    void kraitApi
      .getAppDataInfo()
      .then((info) => {
        if (active) {
          setAppDataInfo(info);
        }
      })
      .catch((err) => {
        if (active) {
          setAppInfoError(
            i18n.t("settings.about_load_failed", {
              detail: formatErrorDetail(err, i18n.t("error.unknown")),
            }),
          );
        }
      });

    return () => {
      active = false;
    };
  }, []);

  const persistSettings = async (next: AppSettings, showSavedBanner: boolean) => {
    setSettingsError(null);
    setSettingsSaved(false);
    try {
      await onSettingsChange(next);
      if (showSavedBanner) {
        setSettingsSaved(true);
      }
    } catch (err) {
      setSettingsError(
        t("settings.save_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const handleSaveThresholds = async (event: React.FormEvent) => {
    event.preventDefault();
    const staleDays = parsePositiveInt(staleDaysInput, MAX_STALE_DAYS);
    const largeMb = parsePositiveInt(largeMbInput, MAX_FILE_MIN_MB);
    const dupMb = parsePositiveInt(dupMbInput, MAX_FILE_MIN_MB);

    if (staleDays === null || largeMb === null || dupMb === null) {
      setSettingsSaved(false);
      setValidationError(
        t("settings.validation_range", {
          max:
            staleDays === null
              ? String(MAX_STALE_DAYS)
              : String(MAX_FILE_MIN_MB),
        }),
      );
      return;
    }

    setValidationError(null);
    await persistSettings(
      {
        ...settings,
        stale_days_threshold: staleDays,
        large_file_min_mb: largeMb,
        duplicate_min_mb: dupMb,
      },
      true,
    );
  };

  const handleAddExclusionPath = async (rawPath: string) => {
    const trimmed = rawPath.trim();
    if (!trimmed) {
      return;
    }
    setExclusionsBusy(true);
    setExclusionsError(null);
    try {
      await kraitApi.addExclusion(trimmed);
      setExclusions((prev) =>
        prev.includes(trimmed) ? prev : [...prev, trimmed],
      );
      setManualExclusion("");
    } catch (err) {
      setExclusionsError(
        t("settings.exclusions_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setExclusionsBusy(false);
    }
  };

  const handlePickExclusionFolder = async () => {
    setExclusionsError(null);
    try {
      const picked = await kraitApi.pickDirectory();
      if (picked) {
        await handleAddExclusionPath(picked);
      }
    } catch (err) {
      setExclusionsError(
        t("settings.exclusions_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const handleRemoveExclusion = async (path: string) => {
    setExclusionsBusy(true);
    setExclusionsError(null);
    try {
      await kraitApi.removeExclusion(path);
      setExclusions((prev) => prev.filter((item) => item !== path));
    } catch (err) {
      setExclusionsError(
        t("settings.exclusions_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setExclusionsBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {settingsError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
        >
          <span>{settingsError}</span>
          <button
            type="button"
            onClick={() => setSettingsError(null)}
            className="text-xs font-medium underline hover:no-underline"
          >
            {t("common.dismiss")}
          </button>
        </div>
      ) : null}

      {/* Language & Theme */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          {t("settings.appearance_title")}
        </h2>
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
                void persistSettings(
                  {
                    ...settings,
                    locale: event.target.value as LocaleCode,
                  },
                  false,
                )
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
                void persistSettings(
                  {
                    ...settings,
                    theme: event.target.value as ThemeMode,
                  },
                  false,
                )
              }
              className="mt-2 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            >
              <option value="System">{t("settings.theme_system")}</option>
              <option value="Light">{t("settings.theme_light")}</option>
              <option value="Dark">{t("settings.theme_dark")}</option>
            </select>
          </div>
        </div>
      </section>

      {/* Scan Defaults */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          {t("settings.scan_defaults_title")}
        </h2>

        <form
          noValidate
          onSubmit={(event) => void handleSaveThresholds(event)}
          className="space-y-4"
        >
          <div className="grid gap-4 sm:grid-cols-3">
            <div>
              <label
                htmlFor="krait-stale-days"
                className="block text-xs font-medium text-slate-700 dark:text-slate-200"
              >
                {t("settings.stale_days")}
              </label>
              <input
                id="krait-stale-days"
                type="number"
                min={1}
                max={MAX_STALE_DAYS}
                step={1}
                value={staleDaysInput}
                onChange={(event) => {
                  setStaleDaysInput(event.target.value);
                  setSettingsSaved(false);
                }}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm tabular-nums text-slate-900 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div>
              <label
                htmlFor="krait-large-file-mb"
                className="block text-xs font-medium text-slate-700 dark:text-slate-200"
              >
                {t("settings.large_file_mb")}
              </label>
              <input
                id="krait-large-file-mb"
                type="number"
                min={1}
                max={MAX_FILE_MIN_MB}
                step={1}
                value={largeMbInput}
                onChange={(event) => {
                  setLargeMbInput(event.target.value);
                  setSettingsSaved(false);
                }}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm tabular-nums text-slate-900 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div>
              <label
                htmlFor="krait-duplicate-mb"
                className="block text-xs font-medium text-slate-700 dark:text-slate-200"
              >
                {t("settings.duplicate_mb")}
              </label>
              <input
                id="krait-duplicate-mb"
                type="number"
                min={1}
                max={MAX_FILE_MIN_MB}
                step={1}
                value={dupMbInput}
                onChange={(event) => {
                  setDupMbInput(event.target.value);
                  setSettingsSaved(false);
                }}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm tabular-nums text-slate-900 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>
          </div>

          {validationError ? (
            <p
              role="alert"
              className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {validationError}
            </p>
          ) : null}

          {settingsSaved ? (
            <p
              role="status"
              className="text-xs font-medium text-emerald-700 dark:text-emerald-300"
            >
              {t("settings.saved_notice")}
            </p>
          ) : null}

          <button
            type="submit"
            className="rounded-lg bg-brand-700 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-brand-800"
          >
            {t("settings.save_scan_defaults")}
          </button>
        </form>
      </section>

      {/* Exclusions Manager */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              {t("settings.exclusions")}
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {t("settings.exclusions_desc")}
            </p>
          </div>
          <button
            type="button"
            disabled={exclusionsBusy}
            onClick={() => void handlePickExclusionFolder()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <FolderPlus className="h-3.5 w-3.5" aria-hidden="true" />
            {t("settings.exclusions_add_folder")}
          </button>
        </div>

        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={manualExclusion}
            disabled={exclusionsBusy}
            placeholder={t("settings.exclusions_placeholder")}
            onChange={(event) => setManualExclusion(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                event.preventDefault();
                void handleAddExclusionPath(manualExclusion);
              }
            }}
            className="min-w-[220px] flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          />
          <button
            type="button"
            disabled={exclusionsBusy || manualExclusion.trim().length === 0}
            onClick={() => void handleAddExclusionPath(manualExclusion)}
            className="rounded-lg border border-slate-300 bg-slate-100 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-200 disabled:opacity-45 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            {t("settings.exclusions_add")}
          </button>
        </div>

        {exclusionsError ? (
          <p
            role="alert"
            className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
          >
            {exclusionsError}
          </p>
        ) : null}

        {exclusions.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {t("settings.exclusions_empty")}
          </p>
        ) : (
          <ul className="space-y-2">
            {exclusions.map((path) => (
              <li
                key={path}
                className="flex items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2 text-xs dark:border-slate-800 dark:bg-slate-800/50"
              >
                <span className="truncate font-mono text-slate-800 dark:text-slate-200">
                  {path}
                </span>
                <button
                  type="button"
                  disabled={exclusionsBusy}
                  aria-label={t("settings.exclusions_remove_aria", { path })}
                  onClick={() => void handleRemoveExclusion(path)}
                  className="inline-flex items-center rounded-md p-1 text-slate-500 hover:bg-slate-200 hover:text-rose-700 disabled:opacity-50 dark:text-slate-400 dark:hover:bg-slate-700 dark:hover:text-rose-300"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* macOS Permissions card — rendered ONLY when macosFdaStatus !== null */}
      {macosFdaStatus !== null ? (
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center gap-2">
            <ShieldCheck
              className="h-5 w-5 text-brand-600 dark:text-brand-400"
              aria-hidden="true"
            />
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              {t("settings.macos_permissions_title")}
            </h2>
          </div>
          <p className="text-sm font-medium text-slate-800 dark:text-slate-100">
            {t("macos.fda_title")}
          </p>
          <p className="text-xs text-slate-600 dark:text-slate-300">
            {t("macos.fda_body")}
          </p>
          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <span
              className={`rounded-full px-2.5 py-1 text-xs font-medium ${
                macosFdaStatus
                  ? "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200"
                  : "bg-amber-100 text-amber-900 dark:bg-amber-900/40 dark:text-amber-200"
              }`}
            >
              {macosFdaStatus
                ? t("macos.fda_granted")
                : t("macos.fda_not_granted")}
            </span>
            <button
              type="button"
              onClick={() => void onOpenMacosFdaSettings()}
              className="rounded-lg bg-brand-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-brand-800"
            >
              {t("macos.fda_open_settings")}
            </button>
          </div>
        </section>
      ) : null}

      {/* About & Clean Uninstall Transparency */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2">
          <Info
            className="h-5 w-5 text-brand-600 dark:text-brand-400"
            aria-hidden="true"
          />
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            {t("settings.about_title")}
          </h2>
        </div>

        <p className="text-sm text-slate-600 dark:text-slate-300">
          {t("settings.about_body")}
        </p>

        {appInfoError ? (
          <p
            role="alert"
            className="text-xs text-amber-800 dark:text-amber-200"
          >
            {appInfoError}
          </p>
        ) : null}

        {appDataInfo ? (
          <div className="space-y-3 rounded-xl bg-slate-50 p-4 text-xs dark:bg-slate-800/60">
            <dl className="grid gap-3 sm:grid-cols-2">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">
                  {t("settings.about_version")}
                </dt>
                <dd className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white">
                  {appDataInfo.version}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">
                  {t("settings.about_data_dir")}
                </dt>
                <dd className="mt-0.5 break-all font-mono font-semibold text-slate-900 dark:text-white">
                  {appDataInfo.data_dir}
                </dd>
              </div>
            </dl>
            <div className="flex flex-wrap gap-x-6 gap-y-1.5 border-t border-slate-200/80 pt-3 font-medium text-slate-800 dark:border-slate-700/80 dark:text-slate-200">
              <span>
                {t("settings.about_background_services", {
                  count: appDataInfo.background_service_installed ? "1" : "0",
                })}
              </span>
              <span>{t("settings.about_telemetry")}</span>
            </div>
          </div>
        ) : null}
      </section>
    </div>
  );
}
