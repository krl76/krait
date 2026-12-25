import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "./api/tauri";
import { ConfirmModal } from "./components/ConfirmModal";
import { MacOsFdaBanner } from "./components/MacOsFdaBanner";
import { ProfileSwitcher } from "./components/ProfileSwitcher";
import { Sidebar } from "./components/Sidebar";
import { i18n } from "./i18n";
import { HardwarePage } from "./pages/HardwarePage";
import { NetPrivacyPage } from "./pages/NetPrivacyPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ProcessesPage } from "./pages/ProcessesPage";
import { SecurityPage } from "./pages/SecurityPage";
import { SettingsPage } from "./pages/SettingsPage";
import { StartupPage } from "./pages/StartupPage";
import { StoragePage } from "./pages/StoragePage";
import type {
  AppSettings,
  ClipperAlert,
  DaemonStatus,
  NavSection,
  SensitiveFolderAlert,
  SmartProfile,
  ThemeMode,
  ThreatVerdict,
} from "./types/krait";
import { formatErrorDetail, isApiError } from "./utils/format";

const DEFAULT_SETTINGS: AppSettings = {
  locale: "en",
  theme: "System",
  stale_days_threshold: 30,
  large_file_min_mb: 100,
  duplicate_min_mb: 1,
};

const DEFAULT_DAEMON_STATUS: DaemonStatus = {
  mode: "Off",
  running: false,
  service_installed: false,
  pid: null,
  profile: "Standard",
  ipc_endpoint: "",
  uptime_secs: 0,
};

const SECTION_TITLES: Record<NavSection, string> = {
  overview: "nav.overview",
  security: "nav.security",
  net_privacy: "nav.net_privacy",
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

function mergeAlertsById<T extends { id: string }>(
  existing: T[],
  incoming: T[],
  limit = 50,
): T[] {
  const seen = new Set<string>();
  const merged: T[] = [];
  for (const item of [...existing, ...incoming]) {
    if (seen.has(item.id)) {
      continue;
    }
    seen.add(item.id);
    merged.push(item);
    if (merged.length >= limit) {
      break;
    }
  }
  return merged;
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
  const [guardAlerts, setGuardAlerts] = useState<ThreatVerdict[]>([]);
  const [clipperAlerts, setClipperAlerts] = useState<ClipperAlert[]>([]);
  const [folderAlerts, setFolderAlerts] = useState<SensitiveFolderAlert[]>([]);
  const [daemonStatus, setDaemonStatus] = useState<DaemonStatus>(
    DEFAULT_DAEMON_STATUS,
  );
  const [profileBusy, setProfileBusy] = useState(false);
  const [profileError, setProfileError] = useState<string | null>(null);

  const committedSettingsRef = useRef<AppSettings>(DEFAULT_SETTINGS);
  const settingsSaveSeqRef = useRef(0);
  const lastCommittedSeqRef = useRef(0);

  useEffect(() => {
    let active = true;

    void kraitApi
      .getSettings()
      .then((loaded) => {
        if (!active || settingsSaveSeqRef.current > 0) {
          return;
        }
        committedSettingsRef.current = loaded;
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

    void kraitApi
      .getDaemonStatus?.()
      .then((status) => {
        if (active) {
          setDaemonStatus(status);
        }
      })
      .catch(() => {});

    void kraitApi
      .listPrivacyAlerts?.()
      .then((snapshot) => {
        if (active) {
          setClipperAlerts((prev) =>
            mergeAlertsById(prev, snapshot.clipper_alerts, 50),
          );
          setFolderAlerts((prev) =>
            mergeAlertsById(prev, snapshot.folder_alerts, 50),
          );
        }
      })
      .catch(() => {});

    let unlisten: (() => void) | undefined;
    let unlistenGuardAlert: (() => void) | undefined;
    let unlistenPrivacyAlert: (() => void) | undefined;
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

    void kraitApi
      .onGuardAlert((verdict) => {
        if (active) {
          setGuardAlerts((prev) => [verdict, ...prev].slice(0, 10));
        }
      })
      .then((fn) => {
        if (active) {
          unlistenGuardAlert = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});

    void kraitApi
      .onPrivacyAlert?.((event) => {
        if (!active) {
          return;
        }
        if (event.kind === "Clipper") {
          setClipperAlerts((prev) =>
            [
              event.alert,
              ...prev.filter((item) => item.id !== event.alert.id),
            ].slice(0, 50),
          );
        } else {
          setFolderAlerts((prev) =>
            [
              event.alert,
              ...prev.filter((item) => item.id !== event.alert.id),
            ].slice(0, 50),
          );
        }
      })
      .then((fn) => {
        if (active) {
          unlistenPrivacyAlert = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
      unlistenGuardAlert?.();
      unlistenPrivacyAlert?.();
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
    const seq = ++settingsSaveSeqRef.current;
    setSettings(next);
    void i18n.changeLanguage(next.locale);
    applyTheme(next.theme);
    try {
      await kraitApi.saveSettings(next);
      if (seq > lastCommittedSeqRef.current) {
        lastCommittedSeqRef.current = seq;
        committedSettingsRef.current = next;
      }
    } catch (err) {
      if (seq === settingsSaveSeqRef.current) {
        const rollback = committedSettingsRef.current;
        setSettings(rollback);
        void i18n.changeLanguage(rollback.locale);
        applyTheme(rollback.theme);
      }
      throw err;
    }
  };

  const handleUnfreezeAndQuit = async (allowElevation: boolean) => {
    setFrozenExitError(null);
    try {
      await kraitApi.unfreezeAllAndQuit(allowElevation);
    } catch (err) {
      const detail = formatErrorDetail(err, t("error.unknown"));
      setFrozenExitError(t("processes.unfreeze_quit_failed", { detail }));
      setFrozenExitNeedsElevation(
        isApiError(err) && err.code === "elevation_required",
      );
    }
  };

  const closeFrozenExitModal = () => {
    setFrozenExitPids(null);
    setFrozenExitError(null);
    setFrozenExitNeedsElevation(false);
  };

  const handleSelectProfile = async (profile: SmartProfile) => {
    setProfileBusy(true);
    setProfileError(null);
    try {
      const updated = await kraitApi.setSmartProfile(profile);
      setDaemonStatus(updated);
    } catch (err) {
      setProfileError(
        t("guard.action_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setProfileBusy(false);
    }
  };

  const privacyAlertCount = clipperAlerts.length + folderAlerts.length;

  return (
    <div className="flex h-full min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <Sidebar
        active={activeSection}
        onSelect={setActiveSection}
        securityAlertCount={guardAlerts.length}
        privacyAlertCount={privacyAlertCount}
      />

      <main className="flex-1 overflow-y-auto px-8 py-7">
        <div className="mx-auto max-w-5xl">
          <MacOsFdaBanner
            status={fdaStatus}
            onOpenSettings={() => kraitApi.openMacosFdaSettings()}
          />

          <header className="mb-6 flex flex-wrap items-start justify-between gap-4">
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
                {t(SECTION_TITLES[activeSection])}
              </h1>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                {t("app.tagline")}
              </p>
            </div>
            <ProfileSwitcher
              daemonStatus={daemonStatus}
              busy={profileBusy}
              onSelectProfile={(profile) => void handleSelectProfile(profile)}
              onOpenGuardSettings={() => setActiveSection("settings")}
            />
          </header>

          {profileError ? (
            <div
              role="alert"
              className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              <span>{profileError}</span>
              <button
                type="button"
                onClick={() => setProfileError(null)}
                className="text-xs font-medium underline hover:no-underline"
              >
                {t("common.dismiss")}
              </button>
            </div>
          ) : null}

          {activeSection === "overview" ? (
            <OverviewPage
              onNavigate={setActiveSection}
              daemonStatus={daemonStatus}
              privacyAlertCount={privacyAlertCount}
            />
          ) : activeSection === "security" ? (
            <SecurityPage
              guardAlerts={guardAlerts}
              onClearGuardAlerts={() => setGuardAlerts([])}
              onRemoveGuardAlertsForPath={(targetPath) =>
                setGuardAlerts((prev) =>
                  prev.filter((item) => item.target_path !== targetPath),
                )
              }
            />
          ) : activeSection === "net_privacy" ? (
            <NetPrivacyPage
              clipperAlerts={clipperAlerts}
              folderAlerts={folderAlerts}
            />
          ) : activeSection === "storage" ? (
            <StoragePage />
          ) : activeSection === "processes" ? (
            <ProcessesPage />
          ) : activeSection === "startup" ? (
            <StartupPage />
          ) : activeSection === "hardware" ? (
            <HardwarePage />
          ) : (
            <SettingsPage
              settings={settings}
              macosFdaStatus={fdaStatus}
              daemonStatus={daemonStatus}
              onSettingsChange={updateSettings}
              onOpenMacosFdaSettings={() => kraitApi.openMacosFdaSettings()}
              onDaemonStatusChange={setDaemonStatus}
            />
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
