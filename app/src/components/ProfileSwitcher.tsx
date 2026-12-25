import { Shield, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";

import type { DaemonStatus, SmartProfile } from "../types/krait";

interface ProfileSwitcherProps {
  daemonStatus: DaemonStatus;
  busy?: boolean;
  onSelectProfile: (profile: SmartProfile) => void;
  onOpenGuardSettings: () => void;
}

const PROFILES: ReadonlyArray<{
  id: SmartProfile;
  labelKey: string;
  descKey: string;
}> = [
  {
    id: "Standard",
    labelKey: "profile.standard",
    descKey: "profile.standard_desc",
  },
  {
    id: "AfkGuard",
    labelKey: "profile.afk_guard",
    descKey: "profile.afk_guard_desc",
  },
  {
    id: "FocusGame",
    labelKey: "profile.focus_game",
    descKey: "profile.focus_game_desc",
  },
];

export function ProfileSwitcher({
  daemonStatus,
  busy = false,
  onSelectProfile,
  onOpenGuardSettings,
}: ProfileSwitcherProps) {
  const { t } = useTranslation();

  const isRunning = daemonStatus.running;
  const pillLabel = !isRunning
    ? t("guard.pill_off")
    : daemonStatus.mode === "SystemService" || daemonStatus.service_installed
      ? t("guard.pill_service")
      : t("guard.pill_session");

  return (
    <div className="flex flex-wrap items-center gap-2.5">
      <div
        role="group"
        aria-label={t("profile.label")}
        className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 shadow-sm dark:border-slate-700 dark:bg-slate-900"
      >
        {PROFILES.map(({ id, labelKey, descKey }) => {
          const active = daemonStatus.profile === id;
          return (
            <button
              key={id}
              type="button"
              disabled={busy}
              aria-pressed={active}
              title={t(descKey)}
              onClick={() => onSelectProfile(id)}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors disabled:opacity-50 ${
                active
                  ? "bg-brand-50 text-brand-800 dark:bg-brand-900/40 dark:text-brand-100"
                  : "text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
              }`}
            >
              {t(labelKey)}
            </button>
          );
        })}
      </div>

      <button
        type="button"
        onClick={onOpenGuardSettings}
        className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition-colors ${
          isRunning
            ? "border-emerald-200 bg-emerald-50 text-emerald-900 hover:bg-emerald-100 dark:border-emerald-800/70 dark:bg-emerald-950/40 dark:text-emerald-200 dark:hover:bg-emerald-900/50"
            : "border-slate-200 bg-white text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
        }`}
      >
        {isRunning ? (
          <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        ) : (
          <Shield className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        )}
        <span>{pillLabel}</span>
      </button>
    </div>
  );
}
