import {
  FolderPlus,
  Info,
  Shield,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "../api/tauri";
import { ConfirmModal } from "../components/ConfirmModal";
import { SUPPORTED_LOCALES, i18n } from "../i18n";
import type {
  AppDataInfo,
  AppSettings,
  DaemonMode,
  DaemonStatus,
  GuardSettings,
  LocaleCode,
  ThemeMode,
} from "../types/krait";
import { formatErrorDetail } from "../utils/format";

interface SettingsPageProps {
  settings: AppSettings;
  macosFdaStatus: boolean | null;
  daemonStatus?: DaemonStatus;
  onSettingsChange: (next: AppSettings) => Promise<void> | void;
  onOpenMacosFdaSettings: () => Promise<void> | void;
  onDaemonStatusChange?: (status: DaemonStatus) => void;
}

const DEFAULT_GUARD_SETTINGS: GuardSettings = {
  daemon_mode: "Off",
  active_profile: "Standard",
  idle_trap_enabled: true,
  idle_threshold_secs: 120,
  idle_cpu_threshold: 60,
  idle_gpu_threshold: 50,
  focus_throttle_hogs: false,
};

const MAX_STALE_DAYS = 36_500;
const MAX_FILE_MIN_MB = 1_000_000;

function parseIntInRange(raw: string, min: number, max: number): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const value = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    return null;
  }
  return value;
}

function parsePositiveInt(raw: string, max: number): number | null {
  return parseIntInRange(raw, 1, max);
}

function parseFinitePercent(
  raw: string,
  min = 1,
  max = 100,
): number | null {
  const trimmed = raw.trim();
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) {
    return null;
  }
  const value = Number(trimmed);
  if (!Number.isFinite(value) || value < min || value > max) {
    return null;
  }
  return value;
}

export function SettingsPage({
  settings,
  macosFdaStatus,
  daemonStatus: externalDaemonStatus,
  onSettingsChange,
  onOpenMacosFdaSettings,
  onDaemonStatusChange,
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

  // Wave 3A: Background Guard (`kraitd`) settings & lifecycle state
  const [guardSettings, setGuardSettings] = useState<GuardSettings>(() => ({
    ...DEFAULT_GUARD_SETTINGS,
    daemon_mode: externalDaemonStatus?.mode ?? DEFAULT_GUARD_SETTINGS.daemon_mode,
    active_profile:
      externalDaemonStatus?.profile ?? DEFAULT_GUARD_SETTINGS.active_profile,
  }));
  const [localDaemonStatus, setLocalDaemonStatus] =
    useState<DaemonStatus | null>(null);
  const daemonStatus = externalDaemonStatus ?? localDaemonStatus;
  const externalDaemonStatusRef = useRef(externalDaemonStatus);
  externalDaemonStatusRef.current = externalDaemonStatus;
  const [idleSecsInput, setIdleSecsInput] = useState(
    String(DEFAULT_GUARD_SETTINGS.idle_threshold_secs),
  );
  const [idleCpuInput, setIdleCpuInput] = useState(
    String(DEFAULT_GUARD_SETTINGS.idle_cpu_threshold),
  );
  const [idleGpuInput, setIdleGpuInput] = useState(
    String(DEFAULT_GUARD_SETTINGS.idle_gpu_threshold),
  );
  const [guardBusy, setGuardBusy] = useState(false);
  const [guardError, setGuardError] = useState<string | null>(null);
  const [guardNotice, setGuardNotice] = useState<string | null>(null);
  const [confirmUninstallOpen, setConfirmUninstallOpen] = useState(false);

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

    void kraitApi
      .getGuardSettings?.()
      .then((loaded) => {
        if (active) {
          const latestExternal = externalDaemonStatusRef.current;
          setGuardSettings((prev) => ({
            ...loaded,
            active_profile:
              latestExternal?.profile ??
              loaded.active_profile ??
              prev.active_profile,
            daemon_mode:
              latestExternal?.mode ?? loaded.daemon_mode ?? prev.daemon_mode,
          }));
          setIdleSecsInput(String(loaded.idle_threshold_secs));
          setIdleCpuInput(String(loaded.idle_cpu_threshold));
          setIdleGpuInput(String(loaded.idle_gpu_threshold));
        }
      })
      .catch(() => {});

    if (externalDaemonStatus === undefined) {
      void kraitApi
        .getDaemonStatus?.()
        .then((status) => {
          if (active) {
            setLocalDaemonStatus(status);
          }
        })
        .catch(() => {});
    }

    return () => {
      active = false;
    };
    // Mount-only initial load; externalDaemonStatus updates are synced in the effect below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!externalDaemonStatus) {
      return;
    }
    setGuardSettings((prev) =>
      prev.active_profile === externalDaemonStatus.profile &&
      prev.daemon_mode === externalDaemonStatus.mode
        ? prev
        : {
            ...prev,
            active_profile: externalDaemonStatus.profile,
            daemon_mode: externalDaemonStatus.mode,
          },
    );
  }, [externalDaemonStatus]);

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

  const handleSelectDaemonMode = async (mode: DaemonMode) => {
    setGuardBusy(true);
    setGuardError(null);
    setGuardNotice(null);
    try {
      const status = await kraitApi.setDaemonMode(mode);
      setLocalDaemonStatus(status);
      setGuardSettings((prev) => ({
        ...prev,
        daemon_mode: status.mode,
        active_profile: status.profile,
      }));
      onDaemonStatusChange?.(status);
      setAppDataInfo((prev) =>
        prev
          ? { ...prev, background_service_installed: status.service_installed }
          : prev,
      );
    } catch (err) {
      setGuardError(
        t("guard.action_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setGuardBusy(false);
    }
  };

  const handleSaveGuardSettings = async (event: React.FormEvent) => {
    event.preventDefault();
    setGuardError(null);
    setGuardNotice(null);
    const idleSecs = parseIntInRange(idleSecsInput, 10, 86_400);
    const cpuThr = parseFinitePercent(idleCpuInput, 1, 100);
    const gpuThr = parseFinitePercent(idleGpuInput, 1, 100);
    if (idleSecs === null || cpuThr === null || gpuThr === null) {
      setGuardError(t("guard.validation_error"));
      return;
    }

    setGuardBusy(true);
    try {
      const saved = await kraitApi.saveGuardSettings({
        ...guardSettings,
        daemon_mode: daemonStatus?.mode ?? guardSettings.daemon_mode,
        active_profile: daemonStatus?.profile ?? guardSettings.active_profile,
        idle_threshold_secs: idleSecs,
        idle_cpu_threshold: cpuThr,
        idle_gpu_threshold: gpuThr,
      });
      setGuardSettings(saved);
      setGuardNotice(t("guard.saved_notice"));
    } catch (err) {
      setGuardError(
        t("guard.action_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setGuardBusy(false);
    }
  };

  const handleConfirmUninstallService = async () => {
    setConfirmUninstallOpen(false);
    setGuardBusy(true);
    setGuardError(null);
    setGuardNotice(null);
    try {
      const status = await kraitApi.uninstallDaemonService();
      setLocalDaemonStatus(status);
      setGuardSettings((prev) => ({
        ...prev,
        daemon_mode: "Off",
        active_profile: status.profile,
      }));
      onDaemonStatusChange?.(status);
      setAppDataInfo((prev) =>
        prev ? { ...prev, background_service_installed: false } : prev,
      );
      setGuardNotice(t("guard.uninstalled_notice"));
    } catch (err) {
      setGuardError(
        t("guard.action_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setGuardBusy(false);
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

      {/* Background Guard (kraitd) — strictly OFF by default */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <Shield
              className="mt-0.5 h-5 w-5 shrink-0 text-brand-600 dark:text-brand-400"
              aria-hidden="true"
            />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                {t("guard.status_title")}
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {t("guard.status_desc")}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span
              className={`rounded-full px-2.5 py-0.5 font-medium ${
                daemonStatus?.running
                  ? "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200"
                  : "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
              }`}
            >
              {daemonStatus?.running
                ? daemonStatus.pid !== null
                  ? t("guard.running_pid", { pid: String(daemonStatus.pid) })
                  : daemonStatus.mode === "SystemService"
                    ? t("guard.pill_service")
                    : t("guard.pill_session")
                : t("guard.stopped")}
            </span>
            <span className="rounded-full bg-slate-100 px-2.5 py-0.5 font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
              {daemonStatus?.service_installed
                ? t("guard.service_installed")
                : t("guard.service_not_installed")}
            </span>
            {guardSettings.daemon_mode === "Session" &&
            daemonStatus?.running === false ? (
              <button
                type="button"
                disabled={guardBusy}
                onClick={() => void handleSelectDaemonMode("Session")}
                className="rounded-lg border border-brand-300 bg-brand-50 px-2.5 py-1 text-xs font-medium text-brand-800 transition-colors hover:bg-brand-100 disabled:opacity-50 dark:border-brand-700 dark:bg-brand-900/30 dark:text-brand-200 dark:hover:bg-brand-900/50"
              >
                {t("guard.restart_session")}
              </button>
            ) : null}
          </div>
        </div>

        <fieldset disabled={guardBusy} className="grid gap-3 sm:grid-cols-3">
          {(
            [
              ["Off", "guard.mode_off", "guard.mode_off_desc"],
              ["Session", "guard.mode_session", "guard.mode_session_desc"],
              [
                "SystemService",
                "guard.mode_service",
                "guard.mode_service_desc",
              ],
            ] as const
          ).map(([mode, titleKey, descKey]) => {
            const selected = guardSettings.daemon_mode === mode;
            return (
              <label
                key={mode}
                className={`flex cursor-pointer flex-col gap-1 rounded-xl border p-3.5 text-xs transition-colors ${
                  selected
                    ? "border-brand-500 bg-brand-50/50 dark:border-brand-600 dark:bg-brand-900/20"
                    : "border-slate-200 bg-slate-50/60 hover:bg-slate-100/70 dark:border-slate-800 dark:bg-slate-800/40 dark:hover:bg-slate-800"
                }`}
              >
                <span className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                  <input
                    type="radio"
                    name="krait-daemon-mode"
                    value={mode}
                    checked={selected}
                    onChange={() => void handleSelectDaemonMode(mode)}
                    className="h-3.5 w-3.5 text-brand-700 focus:ring-brand-500"
                  />
                  {t(titleKey)}
                </span>
                <span className="text-slate-600 dark:text-slate-300">
                  {t(descKey)}
                </span>
              </label>
            );
          })}
        </fieldset>

        <form
          noValidate
          onSubmit={(event) => void handleSaveGuardSettings(event)}
          className="space-y-4 border-t border-slate-100 pt-4 dark:border-slate-800"
        >
          <div className="space-y-2">
            <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-800 dark:text-slate-100">
              <input
                type="checkbox"
                checked={guardSettings.idle_trap_enabled}
                onChange={(event) =>
                  setGuardSettings((prev) => ({
                    ...prev,
                    idle_trap_enabled: event.target.checked,
                  }))
                }
                className="h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-500"
              />
              {t("guard.idle_trap_toggle")}
            </label>
            <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-800 dark:text-slate-100">
              <input
                type="checkbox"
                checked={guardSettings.focus_throttle_hogs}
                onChange={(event) =>
                  setGuardSettings((prev) => ({
                    ...prev,
                    focus_throttle_hogs: event.target.checked,
                  }))
                }
                className="h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-500"
              />
              {t("guard.focus_throttle_hogs")}
            </label>
          </div>

          <div className="grid gap-4 sm:grid-cols-3">
            <div>
              <label
                htmlFor="krait-idle-threshold"
                className="block text-xs font-medium text-slate-700 dark:text-slate-200"
              >
                {t("guard.idle_threshold_label")}
              </label>
              <input
                id="krait-idle-threshold"
                type="number"
                min={10}
                max={86400}
                step={1}
                value={idleSecsInput}
                onChange={(event) => setIdleSecsInput(event.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm tabular-nums text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>
            <div>
              <label
                htmlFor="krait-idle-cpu"
                className="block text-xs font-medium text-slate-700 dark:text-slate-200"
              >
                {t("guard.idle_cpu_threshold_label")}
              </label>
              <input
                id="krait-idle-cpu"
                type="number"
                min={1}
                max={100}
                value={idleCpuInput}
                onChange={(event) => setIdleCpuInput(event.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm tabular-nums text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>
            <div>
              <label
                htmlFor="krait-idle-gpu"
                className="block text-xs font-medium text-slate-700 dark:text-slate-200"
              >
                {t("guard.idle_gpu_threshold_label")}
              </label>
              <input
                id="krait-idle-gpu"
                type="number"
                min={1}
                max={100}
                value={idleGpuInput}
                onChange={(event) => setIdleGpuInput(event.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm tabular-nums text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>
          </div>

          {guardError ? (
            <p
              role="alert"
              className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {guardError}
            </p>
          ) : null}

          {guardNotice ? (
            <p
              role="status"
              className="text-xs font-medium text-emerald-700 dark:text-emerald-300"
            >
              {guardNotice}
            </p>
          ) : null}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="submit"
              disabled={guardBusy}
              className="rounded-lg bg-brand-700 px-4 py-2 text-sm font-medium text-white hover:bg-brand-800 disabled:opacity-50"
            >
              {t("guard.save_settings")}
            </button>

            <button
              type="button"
              disabled={guardBusy}
              onClick={() => setConfirmUninstallOpen(true)}
              className="rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs font-medium text-rose-800 hover:bg-rose-100 disabled:opacity-50 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200"
            >
              {t("guard.uninstall_service")}
            </button>
          </div>
        </form>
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

      <ConfirmModal
        open={confirmUninstallOpen}
        title={t("guard.uninstall_confirm_title")}
        body={t("guard.uninstall_confirm_body")}
        confirmLabel={t("guard.uninstall_service")}
        cancelLabel={t("common.cancel")}
        tone="danger"
        onConfirm={() => void handleConfirmUninstallService()}
        onCancel={() => setConfirmUninstallOpen(false)}
      />
    </div>
  );
}
