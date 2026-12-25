import {
  Activity,
  ArrowRight,
  Cpu,
  Globe,
  HardDrive,
  Power,
  RefreshCw,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "../api/tauri";
import { StatusBanner, type StatusTone } from "../components/StatusBanner";
import { i18n } from "../i18n";
import type {
  DaemonStatus,
  DriveInfo,
  NavSection,
  OverviewSummary,
  SmartProfile,
} from "../types/krait";
import { formatBytes, formatErrorDetail } from "../utils/format";

interface OverviewPageProps {
  onNavigate: (section: NavSection) => void;
  daemonStatus?: DaemonStatus;
  privacyAlertCount?: number;
}

const PROFILE_LABEL_KEY: Record<SmartProfile, string> = {
  Standard: "profile.standard",
  AfkGuard: "profile.afk_guard",
  FocusGame: "profile.focus_game",
};

const REVIEW_CACHE_THRESHOLD_BYTES = 500 * 1024 * 1024;

function driveNeedsAttention(drive: DriveInfo): boolean {
  const lowSpace =
    drive.total_bytes > 0 &&
    drive.available_bytes / drive.total_bytes < 0.05;
  const health = drive.basic_health.trim().toLowerCase();
  return (
    lowSpace ||
    ["failing", "unhealthy", "bad", "critical", "error"].includes(health)
  );
}

export function OverviewPage({
  onNavigate,
  daemonStatus: externalDaemonStatus,
  privacyAlertCount = 0,
}: OverviewPageProps) {
  const { t } = useTranslation();
  const [summary, setSummary] = useState<OverviewSummary | null>(null);
  const [localDaemonStatus, setLocalDaemonStatus] =
    useState<DaemonStatus | null>(null);
  const [spikeCount24h, setSpikeCount24h] = useState(0);
  const [activeMediaCount, setActiveMediaCount] = useState(0);
  const [networkAuditCount, setNetworkAuditCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [checkCompleted, setCheckCompleted] = useState(false);

  const effectiveDaemonStatus = externalDaemonStatus ?? localDaemonStatus;

  const loadOverview = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      const data = await kraitApi.getOverviewSummary();
      setSummary(data);
    } catch (err) {
      setError(
        i18n.t("overview.load_failed", {
          detail: formatErrorDetail(err, i18n.t("error.unknown")),
        }),
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    setError(null);
    setLoading(true);
    void kraitApi
      .getOverviewSummary()
      .then((data) => {
        if (active) {
          setSummary(data);
        }
      })
      .catch((err) => {
        if (active) {
          setError(
            i18n.t("overview.load_failed", {
              detail: formatErrorDetail(err, i18n.t("error.unknown")),
            }),
          );
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    void kraitApi
      .getPerformanceTimeline?.(86400)
      .then((report) => {
        if (active) {
          setSpikeCount24h(report.spikes.length);
        }
      })
      .catch(() => {});

    void kraitApi
      .listMediaUsage?.()
      .then((entries) => {
        if (active) {
          setActiveMediaCount(entries.filter((e) => e.active).length);
        }
      })
      .catch(() => {});

    void kraitApi
      .auditNetworkConfig?.()
      .then((findings) => {
        if (active) {
          setNetworkAuditCount(findings.length);
        }
      })
      .catch(() => {});

    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (externalDaemonStatus !== undefined) {
      return;
    }
    let active = true;
    void kraitApi
      .getDaemonStatus?.()
      .then((status) => {
        if (active) {
          setLocalDaemonStatus(status);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [externalDaemonStatus]);

  const handleQuickHealthCheck = async () => {
    setChecking(true);
    setError(null);
    setCheckCompleted(false);
    try {
      const [nextSummary, caches] = await Promise.all([
        kraitApi.getOverviewSummary(),
        kraitApi.previewSafeCaches(),
      ]);
      const refreshedBytes = caches.reduce(
        (sum, item) => sum + item.total_bytes,
        0,
      );
      setSummary(
        caches.length > 0
          ? {
              ...nextSummary,
              reclaimable_cache_bytes: refreshedBytes,
              cache_categories_count: caches.length,
            }
          : nextSummary,
      );
      setCheckCompleted(true);
    } catch (err) {
      setError(
        t("overview.load_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setChecking(false);
    }
  };

  if (loading && !summary) {
    return (
      <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 shadow-sm dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
        {t("overview.loading")}
      </div>
    );
  }

  if (error && !summary) {
    return (
      <div
        role="alert"
        className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-200 bg-amber-50 p-5 text-sm text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
      >
        <span>{error}</span>
        <button
          type="button"
          onClick={() => void loadOverview()}
          className="rounded-lg bg-amber-800 px-3.5 py-2 text-xs font-medium text-white hover:bg-amber-900"
        >
          {t("overview.retry")}
        </button>
      </div>
    );
  }

  const hasDriveWarning =
    summary?.drives.some(driveNeedsAttention) ?? false;
  const allDrivesHealthUnknown =
    summary !== null &&
    (summary.drives.length === 0 ||
      summary.drives.every((drive) => {
        const raw = drive.basic_health.trim().toLowerCase();
        return raw === "" || raw === "unknown";
      }));
  const needsReview =
    summary !== null &&
    (summary.reclaimable_cache_bytes >= REVIEW_CACHE_THRESHOLD_BYTES ||
      summary.resource_hog_count > 0);

  let tone: StatusTone = "good";
  let bannerTitle = t("overview.status_good");
  let bannerDesc = t("overview.status_good_desc");

  if (summary?.has_critical_issue || hasDriveWarning) {
    tone = "critical";
    bannerTitle = t("overview.status_attention");
    bannerDesc = t("overview.status_attention_desc");
  } else if (needsReview) {
    tone = "attention";
    bannerTitle = t("overview.status_review");
    bannerDesc = t("overview.status_review_desc");
  }

  const batteryText = summary?.battery
    ? summary.battery.is_charging
      ? t("overview.hardware_battery_charging", {
          percent: String(Math.round(summary.battery.charge_percent)),
        })
      : t("overview.hardware_battery", {
          percent: String(Math.round(summary.battery.charge_percent)),
        })
    : t("overview.hardware_no_battery");

  const quickCheckButton = (
    <button
      type="button"
      disabled={checking}
      onClick={() => void handleQuickHealthCheck()}
      className="inline-flex items-center gap-2 rounded-lg bg-brand-700 px-4 py-2.5 text-sm font-medium text-white shadow-sm transition-colors hover:bg-brand-800 disabled:cursor-not-allowed disabled:opacity-60"
    >
      <RefreshCw
        className={`h-4 w-4 ${checking ? "animate-spin" : ""}`}
        aria-hidden="true"
      />
      {checking ? t("overview.checking") : t("overview.quick_check")}
    </button>
  );

  return (
    <div className="space-y-6">
      <StatusBanner
        status={tone}
        title={bannerTitle}
        description={bannerDesc}
        action={quickCheckButton}
      />

      {error ? (
        <div
          role="alert"
          className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
        >
          {error}
        </div>
      ) : null}

      {checkCompleted ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-brand-200 bg-brand-50/70 px-4 py-3 text-sm text-brand-900 dark:border-brand-800/60 dark:bg-brand-900/25 dark:text-brand-100"
        >
          <span>{t("overview.quick_check_done")}</span>
          <div className="flex flex-wrap items-center gap-2 text-xs font-medium">
            <span className="text-slate-500 dark:text-slate-400">
              {t("overview.quick_links_title")}:
            </span>
            <button
              type="button"
              onClick={() => onNavigate("security")}
              className="rounded-md bg-white px-2.5 py-1 text-brand-800 shadow-sm hover:bg-brand-100 dark:bg-slate-800 dark:text-brand-200 dark:hover:bg-slate-700"
            >
              {t("nav.security")}
            </button>
            <button
              type="button"
              onClick={() => onNavigate("net_privacy")}
              className="rounded-md bg-white px-2.5 py-1 text-brand-800 shadow-sm hover:bg-brand-100 dark:bg-slate-800 dark:text-brand-200 dark:hover:bg-slate-700"
            >
              {t("nav.net_privacy")}
            </button>
            <button
              type="button"
              onClick={() => onNavigate("storage")}
              className="rounded-md bg-white px-2.5 py-1 text-brand-800 shadow-sm hover:bg-brand-100 dark:bg-slate-800 dark:text-brand-200 dark:hover:bg-slate-700"
            >
              {t("nav.storage")}
            </button>
            <button
              type="button"
              onClick={() => onNavigate("processes")}
              className="rounded-md bg-white px-2.5 py-1 text-brand-800 shadow-sm hover:bg-brand-100 dark:bg-slate-800 dark:text-brand-200 dark:hover:bg-slate-700"
            >
              {t("nav.processes")}
            </button>
            <button
              type="button"
              onClick={() => onNavigate("startup")}
              className="rounded-md bg-white px-2.5 py-1 text-brand-800 shadow-sm hover:bg-brand-100 dark:bg-slate-800 dark:text-brand-200 dark:hover:bg-slate-700"
            >
              {t("nav.startup")}
            </button>
            <button
              type="button"
              onClick={() => onNavigate("hardware")}
              className="rounded-md bg-white px-2.5 py-1 text-brand-800 shadow-sm hover:bg-brand-100 dark:bg-slate-800 dark:text-brand-200 dark:hover:bg-slate-700"
            >
              {t("nav.health")}
            </button>
          </div>
        </div>
      ) : null}

      {summary ? (
        <div className="grid gap-4 sm:grid-cols-2">
          <button
            type="button"
            onClick={() => onNavigate("security")}
            className="group flex flex-col rounded-2xl border border-slate-200 bg-white p-5 text-left shadow-sm transition-colors hover:border-brand-300 hover:bg-brand-50/20 sm:col-span-2 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-brand-700"
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="text-sm font-medium text-slate-600 dark:text-slate-300">
                {t("overview.card_security")}
              </span>
              <ShieldCheck
                className="h-5 w-5 text-brand-600 dark:text-brand-400"
                aria-hidden="true"
              />
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2.5">
              <span className="text-lg font-semibold text-slate-900 dark:text-white">
                {summary.security_using_bundled_starter
                  ? t("overview.security_rules_starter", {
                      count: String(summary.security_rule_count),
                    })
                  : t("overview.security_rules_active", {
                      count: String(summary.security_rule_count),
                    })}
              </span>
              <span
                className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                  summary.download_usb_guard_enabled
                    ? "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200"
                    : "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                }`}
              >
                {summary.download_usb_guard_enabled
                  ? t("overview.security_guard_on")
                  : t("overview.security_guard_off")}
              </span>
            </div>
            <div className="mt-2 flex w-full items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>
                {t("overview.security_meta", {
                  count: String(summary.quarantine_count),
                })}
              </span>
              <span className="inline-flex items-center gap-1 font-medium text-brand-700 transition-transform group-hover:translate-x-0.5 dark:text-brand-300">
                {t("overview.open_section")}
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate("settings")}
            className="group flex flex-col rounded-2xl border border-slate-200 bg-white p-5 text-left shadow-sm transition-colors hover:border-brand-300 hover:bg-brand-50/20 sm:col-span-2 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-brand-700"
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="text-sm font-medium text-slate-600 dark:text-slate-300">
                {t("overview.card_guard")}
              </span>
              <Shield
                className="h-5 w-5 text-brand-600 dark:text-brand-400"
                aria-hidden="true"
              />
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2.5">
              <span className="text-lg font-semibold text-slate-900 dark:text-white">
                {t(
                  PROFILE_LABEL_KEY[
                    effectiveDaemonStatus?.profile ?? "Standard"
                  ],
                )}
              </span>
              <span
                className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                  effectiveDaemonStatus?.running
                    ? "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200"
                    : "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                }`}
              >
                {effectiveDaemonStatus?.running
                  ? effectiveDaemonStatus.mode === "SystemService" ||
                    effectiveDaemonStatus.service_installed
                    ? t("guard.pill_service")
                    : t("guard.pill_session")
                  : t("guard.pill_off")}
              </span>
            </div>
            <div className="mt-2 flex w-full items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>
                {t("overview.guard_spikes_meta", {
                  count: String(spikeCount24h),
                })}
              </span>
              <span className="inline-flex items-center gap-1 font-medium text-brand-700 transition-transform group-hover:translate-x-0.5 dark:text-brand-300">
                {t("overview.open_section")}
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate("net_privacy")}
            className="group flex flex-col rounded-2xl border border-slate-200 bg-white p-5 text-left shadow-sm transition-colors hover:border-brand-300 hover:bg-brand-50/20 sm:col-span-2 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-brand-700"
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="text-sm font-medium text-slate-600 dark:text-slate-300">
                {t("overview.card_net_privacy")}
              </span>
              <Globe
                className="h-5 w-5 text-brand-600 dark:text-brand-400"
                aria-hidden="true"
              />
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2.5">
              {activeMediaCount === 0 &&
              networkAuditCount === 0 &&
              privacyAlertCount === 0 ? (
                <span className="text-sm font-medium text-slate-700 dark:text-slate-200">
                  {t("overview.net_privacy_clean")}
                </span>
              ) : (
                <>
                  {activeMediaCount > 0 ? (
                    <span className="rounded-full bg-amber-100 px-2.5 py-0.5 text-xs font-medium text-amber-900 dark:bg-amber-950/60 dark:text-amber-200">
                      {t("overview.net_privacy_media_active", {
                        count: String(activeMediaCount),
                      })}
                    </span>
                  ) : null}
                  {networkAuditCount > 0 ? (
                    <span className="rounded-full bg-amber-100 px-2.5 py-0.5 text-xs font-medium text-amber-900 dark:bg-amber-950/60 dark:text-amber-200">
                      {t("overview.net_privacy_audit_review", {
                        count: String(networkAuditCount),
                      })}
                    </span>
                  ) : null}
                  {privacyAlertCount > 0 ? (
                    <span className="rounded-full bg-rose-100 px-2.5 py-0.5 text-xs font-medium text-rose-900 dark:bg-rose-950/60 dark:text-rose-200">
                      {t("overview.net_privacy_alerts", {
                        count: String(privacyAlertCount),
                      })}
                    </span>
                  ) : null}
                </>
              )}
            </div>
            <div className="mt-2 flex w-full items-center justify-end text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1 font-medium text-brand-700 transition-transform group-hover:translate-x-0.5 dark:text-brand-300">
                {t("overview.open_section")}
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate("storage")}
            className="group flex flex-col rounded-2xl border border-slate-200 bg-white p-5 text-left shadow-sm transition-colors hover:border-brand-300 hover:bg-brand-50/20 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-brand-700"
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="text-sm font-medium text-slate-600 dark:text-slate-300">
                {t("overview.card_reclaimable")}
              </span>
              <HardDrive
                className="h-5 w-5 text-brand-600 dark:text-brand-400"
                aria-hidden="true"
              />
            </div>
            <div className="mt-3 text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
              {formatBytes(summary.reclaimable_cache_bytes)}
            </div>
            <div className="mt-2 flex w-full items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>
                {t("overview.reclaimable_meta", {
                  count: String(summary.cache_categories_count),
                })}
              </span>
              <span className="inline-flex items-center gap-1 font-medium text-brand-700 group-hover:translate-x-0.5 transition-transform dark:text-brand-300">
                {t("overview.open_section")}
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate("processes")}
            className="group flex flex-col rounded-2xl border border-slate-200 bg-white p-5 text-left shadow-sm transition-colors hover:border-brand-300 hover:bg-brand-50/20 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-brand-700"
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="text-sm font-medium text-slate-600 dark:text-slate-300">
                {t("overview.card_load")}
              </span>
              <Activity
                className="h-5 w-5 text-brand-600 dark:text-brand-400"
                aria-hidden="true"
              />
            </div>
            <div className="mt-3 text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
              {`${summary.cpu_usage_percent.toFixed(1)}%`}
            </div>
            <div className="mt-1 text-xs tabular-nums text-slate-600 dark:text-slate-300">
              {t("overview.memory_summary", {
                used: formatBytes(summary.memory_used_bytes),
                total: formatBytes(summary.memory_total_bytes),
              })}
            </div>
            <div className="mt-2 flex w-full items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>
                {t("overview.load_meta", {
                  processes: String(summary.total_processes),
                  hogs: String(summary.resource_hog_count),
                })}
              </span>
              <span className="inline-flex items-center gap-1 font-medium text-brand-700 group-hover:translate-x-0.5 transition-transform dark:text-brand-300">
                {t("overview.open_section")}
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate("startup")}
            className="group flex flex-col rounded-2xl border border-slate-200 bg-white p-5 text-left shadow-sm transition-colors hover:border-brand-300 hover:bg-brand-50/20 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-brand-700"
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="text-sm font-medium text-slate-600 dark:text-slate-300">
                {t("overview.card_startup")}
              </span>
              <Power
                className="h-5 w-5 text-brand-600 dark:text-brand-400"
                aria-hidden="true"
              />
            </div>
            <div className="mt-3 text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
              {String(summary.active_startup_count)}
            </div>
            <div className="mt-2 flex w-full items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>{t("overview.startup_meta")}</span>
              <span className="inline-flex items-center gap-1 font-medium text-brand-700 group-hover:translate-x-0.5 transition-transform dark:text-brand-300">
                {t("overview.open_section")}
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate("hardware")}
            className="group flex flex-col rounded-2xl border border-slate-200 bg-white p-5 text-left shadow-sm transition-colors hover:border-brand-300 hover:bg-brand-50/20 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-brand-700"
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="text-sm font-medium text-slate-600 dark:text-slate-300">
                {t("overview.card_hardware")}
              </span>
              <Cpu
                className="h-5 w-5 text-brand-600 dark:text-brand-400"
                aria-hidden="true"
              />
            </div>
            <div
              className={`mt-3 text-2xl font-semibold ${
                hasDriveWarning
                  ? "text-amber-700 dark:text-amber-300"
                  : allDrivesHealthUnknown
                    ? "text-slate-600 dark:text-slate-300"
                    : "text-slate-900 dark:text-white"
              }`}
            >
              {hasDriveWarning
                ? t("overview.hardware_drive_attention")
                : allDrivesHealthUnknown
                  ? t("health.drive_health_unknown")
                  : t("overview.hardware_healthy")}
            </div>
            <div className="mt-1 text-xs text-slate-600 dark:text-slate-300">
              {batteryText}
            </div>
            <div className="mt-2 flex w-full items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>
                {t("overview.hardware_drives", {
                  count: String(summary.drives.length),
                })}
              </span>
              <span className="inline-flex items-center gap-1 font-medium text-brand-700 group-hover:translate-x-0.5 transition-transform dark:text-brand-300">
                {t("overview.open_section")}
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </div>
          </button>
        </div>
      ) : null}
    </div>
  );
}
