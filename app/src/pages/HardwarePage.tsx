import {
  Activity,
  Battery,
  BatteryCharging,
  HardDrive,
  Moon,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "../api/tauri";
import { i18n } from "../i18n";
import type { DriveInfo, HardwareHealthReport } from "../types/krait";
import { formatBytes, formatErrorDetail } from "../utils/format";

interface DriveHealthPresentation {
  label: string;
  badgeClass: string;
  barWarning: boolean;
}

function getDriveHealthPresentation(
  drive: DriveInfo,
  t: (key: string) => string,
): DriveHealthPresentation {
  const raw = drive.basic_health.trim().toLowerCase();
  const lowSpace =
    drive.total_bytes > 0 && drive.available_bytes / drive.total_bytes < 0.05;

  if (["failing", "unhealthy", "bad", "critical", "error"].includes(raw)) {
    return {
      label: t("health.drive_health_critical"),
      badgeClass:
        "bg-rose-100 text-rose-900 dark:bg-rose-900/40 dark:text-rose-200",
      barWarning: true,
    };
  }
  if (["warning", "degraded", "caution"].includes(raw)) {
    return {
      label: t("health.drive_health_warning"),
      badgeClass:
        "bg-amber-100 text-amber-900 dark:bg-amber-900/40 dark:text-amber-200",
      barWarning: true,
    };
  }
  if (lowSpace) {
    return {
      label: t("health.drive_health_low_space"),
      badgeClass:
        "bg-amber-100 text-amber-900 dark:bg-amber-900/40 dark:text-amber-200",
      barWarning: true,
    };
  }
  if (["ok", "healthy", "good"].includes(raw)) {
    return {
      label: t("health.drive_health_healthy"),
      badgeClass:
        "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200",
      barWarning: false,
    };
  }
  return {
    label:
      raw === "" || raw === "unknown"
        ? t("health.drive_health_unknown")
        : drive.basic_health,
    badgeClass:
      "bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200",
    barWarning: false,
  };
}

export function HardwarePage() {
  const { t } = useTranslation();
  const [report, setReport] = useState<HardwareHealthReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [busySmart, setBusySmart] = useState(false);
  const [busySleep, setBusySleep] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const requestIdRef = useRef(0);
  const anyBusy = loading || busySmart || busySleep;

  const loadHealth = useCallback(
    async (includeSmart: boolean, allowElevation: boolean) => {
      const reqId = ++requestIdRef.current;
      if (includeSmart && allowElevation) {
        setBusySmart(true);
      } else if (!includeSmart && allowElevation) {
        setBusySleep(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const next = await kraitApi.getHardwareHealth(
          includeSmart,
          allowElevation,
        );
        if (!mountedRef.current || reqId !== requestIdRef.current) {
          return;
        }
        setReport((prev) => {
          if (!prev) {
            return next;
          }
          const preserveSmart =
            !includeSmart && next.smart.length === 0 && prev.smart.length > 0;
          const preserveSleep =
            next.sleep_blockers_require_elevation &&
            !prev.sleep_blockers_require_elevation;
          if (!preserveSmart && !preserveSleep) {
            return next;
          }
          return {
            ...next,
            smart: preserveSmart ? prev.smart : next.smart,
            smart_requires_elevation: preserveSmart
              ? prev.smart_requires_elevation
              : next.smart_requires_elevation,
            sleep_blockers: preserveSleep
              ? prev.sleep_blockers
              : next.sleep_blockers,
            sleep_blockers_require_elevation: preserveSleep
              ? prev.sleep_blockers_require_elevation
              : next.sleep_blockers_require_elevation,
          };
        });
      } catch (err) {
        if (!mountedRef.current || reqId !== requestIdRef.current) {
          return;
        }
        const key =
          includeSmart && allowElevation
            ? "health.smart_failed"
            : !includeSmart && allowElevation
              ? "health.sleep_blockers_failed"
              : "health.load_failed";
        setError(
          i18n.t(key, {
            detail: formatErrorDetail(err, i18n.t("error.unknown")),
          }),
        );
      } finally {
        if (mountedRef.current && reqId === requestIdRef.current) {
          setLoading(false);
          setBusySmart(false);
          setBusySleep(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    mountedRef.current = true;
    void loadHealth(false, false);
    return () => {
      mountedRef.current = false;
      requestIdRef.current += 1;
    };
  }, [loadHealth]);

  if (loading && !report) {
    return (
      <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-500 shadow-sm dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
        {t("health.loading")}
      </div>
    );
  }

  if (error && !report) {
    return (
      <div
        role="alert"
        className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-200 bg-amber-50 p-5 text-sm text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
      >
        <span>{error}</span>
        <button
          type="button"
          onClick={() => void loadHealth(false, false)}
          className="rounded-lg bg-amber-800 px-3.5 py-2 text-xs font-medium text-white hover:bg-amber-900"
        >
          {t("health.retry")}
        </button>
      </div>
    );
  }

  if (!report) {
    return null;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-end gap-2">
        <button
          type="button"
          disabled={anyBusy}
          onClick={() => void loadHealth(false, false)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
            aria-hidden="true"
          />
          {t("health.refresh")}
        </button>
      </div>

      {error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            className="text-xs font-medium underline hover:no-underline"
          >
            {t("common.dismiss")}
          </button>
        </div>
      ) : null}

      {/* Storage Drives & S.M.A.R.T. */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2">
          <HardDrive
            className="h-5 w-5 text-brand-600 dark:text-brand-400"
            aria-hidden="true"
          />
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            {t("health.drives_title")}
          </h2>
        </div>

        {report.drives.length === 0 ? (
          <p className="text-sm text-slate-500 dark:text-slate-400">
            {t("health.drives_empty")}
          </p>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2">
            {report.drives.map((drive) => {
              const usedBytes = Math.max(
                0,
                drive.total_bytes - drive.available_bytes,
              );
              const usedPct =
                drive.total_bytes > 0
                  ? Math.min(
                      100,
                      Math.round((usedBytes / drive.total_bytes) * 100),
                    )
                  : 0;
              const health = getDriveHealthPresentation(drive, t);
              return (
                <div
                  key={`${drive.mount_point}-${drive.name}`}
                  className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-800/50"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <h3 className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                        {drive.name || drive.mount_point}
                      </h3>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        {`${drive.mount_point} · ${drive.file_system}`}
                      </p>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {drive.is_removable ? (
                        <span className="rounded-full bg-slate-200 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-700 dark:text-slate-200">
                          {t("health.drive_removable")}
                        </span>
                      ) : null}
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${health.badgeClass}`}
                      >
                        {health.label}
                      </span>
                    </div>
                  </div>

                  <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-700">
                    <div
                      style={{ width: `${usedPct}%` }}
                      className={`h-full rounded-full ${
                        health.barWarning ? "bg-amber-500" : "bg-brand-600"
                      }`}
                    />
                  </div>
                  <div className="mt-1.5 flex items-center justify-between text-xs tabular-nums text-slate-600 dark:text-slate-300">
                    <span>
                      {t("health.drive_free_of", {
                        free: formatBytes(drive.available_bytes),
                        total: formatBytes(drive.total_bytes),
                      })}
                    </span>
                    <span>
                      {t("health.drive_used_percent", {
                        percent: String(usedPct),
                      })}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* Detailed S.M.A.R.T. subsection */}
        <div className="space-y-3 border-t border-slate-100 pt-4 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              {t("health.smart_title")}
            </h3>
            {report.smart_requires_elevation ? (
              <button
                type="button"
                disabled={anyBusy}
                onClick={() => void loadHealth(true, true)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-brand-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-brand-800 disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                {t("health.inspect_smart")}
              </button>
            ) : null}
          </div>

          {report.smart.length > 0 ? (
            <div className="grid gap-3 sm:grid-cols-2">
              {report.smart.map((item) => (
                <div
                  key={item.device_id}
                  className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-800/50"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <p className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                        {item.model}
                      </p>
                      <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {item.device_id}
                      </p>
                    </div>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                        item.healthy
                          ? "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200"
                          : "bg-amber-100 text-amber-900 dark:bg-amber-900/40 dark:text-amber-200"
                      }`}
                    >
                      {item.healthy
                        ? t("health.smart_healthy")
                        : t("health.smart_warning")}
                    </span>
                  </div>

                  <dl className="mt-3 grid grid-cols-2 gap-2.5 text-xs">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">
                        {t("health.smart_temp")}
                      </dt>
                      <dd className="font-semibold tabular-nums text-slate-900 dark:text-white">
                        {item.temperature_celsius !== null
                          ? t("health.smart_temp_value", {
                              value: String(item.temperature_celsius),
                            })
                          : t("health.smart_not_reported")}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">
                        {t("health.smart_wear")}
                      </dt>
                      <dd className="font-semibold tabular-nums text-slate-900 dark:text-white">
                        {item.wear_percent_used !== null
                          ? t("health.smart_wear_value", {
                              value: String(item.wear_percent_used),
                            })
                          : t("health.smart_not_reported")}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">
                        {t("health.smart_power_on")}
                      </dt>
                      <dd className="font-semibold tabular-nums text-slate-900 dark:text-white">
                        {item.power_on_hours !== null
                          ? t("health.smart_hours_value", {
                              value: String(item.power_on_hours),
                            })
                          : t("health.smart_not_reported")}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">
                        {t("health.smart_media_errors")}
                      </dt>
                      <dd className="font-semibold tabular-nums text-slate-900 dark:text-white">
                        {item.media_errors !== null
                          ? String(item.media_errors)
                          : t("health.smart_not_reported")}
                      </dd>
                    </div>
                  </dl>
                </div>
              ))}
            </div>
          ) : report.smart_requires_elevation ? (
            <p className="text-xs text-slate-600 dark:text-slate-300">
              {t("health.smart_elevation_prompt")}
            </p>
          ) : (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {t("health.smart_unavailable")}
            </p>
          )}
        </div>
      </section>

      {/* Heavy Disk Writers */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2">
          <Activity
            className="h-5 w-5 text-brand-600 dark:text-brand-400"
            aria-hidden="true"
          />
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            {t("health.heavy_writers_title")}
          </h2>
        </div>

        {report.heavy_disk_writers.length === 0 ? (
          <p className="text-sm text-slate-500 dark:text-slate-400">
            {t("health.heavy_writers_empty")}
          </p>
        ) : (
          <div className="space-y-2.5">
            {report.heavy_disk_writers.map((proc) => (
              <div
                key={proc.pid}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50/70 px-4 py-3 text-sm dark:border-slate-800 dark:bg-slate-800/50"
              >
                <div className="min-w-0">
                  <p className="truncate font-semibold text-slate-900 dark:text-white">
                    {proc.name}
                  </p>
                  <p className="font-mono text-xs text-slate-500 dark:text-slate-400">
                    {`${t("processes.col_pid")} ${proc.pid}`}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-4 text-xs tabular-nums">
                  <span className="font-semibold text-slate-900 dark:text-white">
                    {t("health.heavy_writers_rate", {
                      rate: formatBytes(proc.disk_write_bytes_per_sec),
                    })}
                  </span>
                  <span className="text-slate-600 dark:text-slate-300">
                    {t("health.heavy_writers_total", {
                      size: formatBytes(proc.disk_written_total_bytes),
                    })}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Battery Health */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2">
          {report.battery?.is_charging ? (
            <BatteryCharging
              className="h-5 w-5 text-brand-600 dark:text-brand-400"
              aria-hidden="true"
            />
          ) : (
            <Battery
              className="h-5 w-5 text-brand-600 dark:text-brand-400"
              aria-hidden="true"
            />
          )}
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            {t("health.battery_title")}
          </h2>
        </div>

        {report.battery === null ? (
          <p className="text-sm text-slate-600 dark:text-slate-300">
            {t("health.battery_unavailable")}
          </p>
        ) : (
          <dl className="grid gap-4 sm:grid-cols-3">
            <div className="rounded-xl bg-slate-50 p-4 dark:bg-slate-800/50">
              <dt className="text-xs text-slate-500 dark:text-slate-400">
                {t("health.battery_charge")}
              </dt>
              <dd className="mt-1 text-xl font-semibold tabular-nums text-slate-900 dark:text-white">
                {`${Math.round(report.battery.charge_percent)}%`}
              </dd>
              <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                {report.battery.is_charging
                  ? t("health.battery_charging")
                  : t("health.battery_on_battery")}
              </p>
            </div>

            {report.battery.health_percent !== null ? (
              <div className="rounded-xl bg-slate-50 p-4 dark:bg-slate-800/50">
                <dt className="text-xs text-slate-500 dark:text-slate-400">
                  {t("health.battery_health")}
                </dt>
                <dd className="mt-1 text-xl font-semibold tabular-nums text-slate-900 dark:text-white">
                  {`${Math.round(report.battery.health_percent)}%`}
                </dd>
              </div>
            ) : null}

            {report.battery.cycle_count !== null ? (
              <div className="rounded-xl bg-slate-50 p-4 dark:bg-slate-800/50">
                <dt className="text-xs text-slate-500 dark:text-slate-400">
                  {t("health.battery_cycles")}
                </dt>
                <dd className="mt-1 text-xl font-semibold tabular-nums text-slate-900 dark:text-white">
                  {String(report.battery.cycle_count)}
                </dd>
              </div>
            ) : null}

            {report.battery.design_capacity_mwh !== null ? (
              <div className="rounded-xl bg-slate-50 p-4 dark:bg-slate-800/50">
                <dt className="text-xs text-slate-500 dark:text-slate-400">
                  {t("health.battery_design_cap")}
                </dt>
                <dd className="mt-1 text-lg font-semibold tabular-nums text-slate-900 dark:text-white">
                  {t("health.battery_mwh", {
                    value: String(report.battery.design_capacity_mwh),
                  })}
                </dd>
              </div>
            ) : null}

            {report.battery.full_charge_capacity_mwh !== null ? (
              <div className="rounded-xl bg-slate-50 p-4 dark:bg-slate-800/50">
                <dt className="text-xs text-slate-500 dark:text-slate-400">
                  {t("health.battery_full_cap")}
                </dt>
                <dd className="mt-1 text-lg font-semibold tabular-nums text-slate-900 dark:text-white">
                  {t("health.battery_mwh", {
                    value: String(report.battery.full_charge_capacity_mwh),
                  })}
                </dd>
              </div>
            ) : null}
          </dl>
        )}
      </section>

      {/* Sleep & Display Blockers */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Moon
              className="h-5 w-5 text-brand-600 dark:text-brand-400"
              aria-hidden="true"
            />
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              {t("health.sleep_blockers_title")}
            </h2>
          </div>

          <button
            type="button"
            disabled={anyBusy}
            onClick={() => void loadHealth(false, false)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            {t("health.refresh_sleep_blockers")}
          </button>
        </div>

        {report.sleep_blockers_require_elevation ? (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50/70 p-4 text-sm text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/30 dark:text-amber-100">
            <p className="text-xs">{t("health.sleep_blockers_elevation")}</p>
            <button
              type="button"
              disabled={anyBusy}
              onClick={() => void loadHealth(false, true)}
              className="rounded-lg bg-amber-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-900 disabled:opacity-50"
            >
              {t("health.sleep_blockers_check_elevated")}
            </button>
          </div>
        ) : report.sleep_blockers.length === 0 ? (
          <p className="text-sm text-slate-500 dark:text-slate-400">
            {t("health.sleep_blockers_none")}
          </p>
        ) : (
          <div className="space-y-2.5">
            {report.sleep_blockers.map((blocker, idx) => (
              <div
                key={`${blocker.category}-${blocker.process_or_source}-${idx}`}
                className="rounded-xl border border-slate-200 bg-slate-50/70 px-4 py-3 text-sm dark:border-slate-800 dark:bg-slate-800/50"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded-full bg-slate-200 px-2 py-0.5 text-[11px] font-medium text-slate-800 dark:bg-slate-700 dark:text-slate-200">
                    {blocker.category}
                  </span>
                  <span className="font-semibold text-slate-900 dark:text-white">
                    {blocker.process_or_source}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                  {blocker.reason}
                </p>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
