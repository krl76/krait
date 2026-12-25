import {
  AlertTriangle,
  ExternalLink,
  RefreshCw,
  Search,
  ShieldAlert,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "../api/tauri";
import { ConfirmModal } from "../components/ConfirmModal";
import { SignatureBadge } from "../components/SignatureBadge";
import { i18n } from "../i18n";
import type {
  StartupEntry,
  StartupImpact,
  StartupOrigin,
  StartupScope,
} from "../types/krait";
import { formatErrorDetail, isApiError } from "../utils/format";

type ScopeFilter = "all" | StartupScope;

const ORIGIN_META: Record<
  StartupOrigin,
  { labelKey: string; className: string }
> = {
  StandardInstallDir: {
    labelKey: "startup.origin_standard",
    className:
      "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200",
  },
  SystemLocation: {
    labelKey: "startup.origin_system",
    className:
      "bg-sky-100 text-sky-900 dark:bg-sky-900/40 dark:text-sky-200",
  },
  UserProfile: {
    labelKey: "startup.origin_user",
    className:
      "bg-slate-200 text-slate-800 dark:bg-slate-700 dark:text-slate-100",
  },
  UserTempOrDownloads: {
    labelKey: "startup.origin_temp",
    className:
      "bg-amber-100 text-amber-900 dark:bg-amber-900/40 dark:text-amber-200",
  },
  Unknown: {
    labelKey: "startup.origin_unknown",
    className:
      "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
  },
};

const IMPACT_KEY: Record<StartupImpact, string> = {
  Low: "startup.impact_low",
  Medium: "startup.impact_medium",
  High: "startup.impact_high",
};

interface PendingElevationToggle {
  entry: StartupEntry;
  enabled: boolean;
}

export function StartupPage() {
  const { t } = useTranslation();
  const [entries, setEntries] = useState<StartupEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [scopeFilter, setScopeFilter] = useState<ScopeFilter>("all");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pendingConfirm, setPendingConfirm] =
    useState<PendingElevationToggle | null>(null);
  const [pendingRetry, setPendingRetry] =
    useState<PendingElevationToggle | null>(null);

  const loadEntries = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await kraitApi.listStartupEntries();
      setEntries(list);
    } catch (err) {
      setError(
        i18n.t("startup.load_failed", {
          detail: formatErrorDetail(err, i18n.t("error.unknown")),
        }),
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadEntries();
  }, [loadEntries]);

  const filteredEntries = useMemo(() => {
    const query = search.trim().toLowerCase();
    return entries.filter((entry) => {
      if (scopeFilter !== "all" && entry.scope !== scopeFilter) {
        return false;
      }
      if (!query) {
        return true;
      }
      return (
        entry.name.toLowerCase().includes(query) ||
        entry.command.toLowerCase().includes(query) ||
        entry.source_location.toLowerCase().includes(query) ||
        (entry.declared_publisher?.toLowerCase().includes(query) ?? false)
      );
    });
  }, [entries, scopeFilter, search]);

  const performToggle = async (
    entry: StartupEntry,
    enabled: boolean,
    allowElevation: boolean,
  ) => {
    setBusyId(entry.id);
    setError(null);
    setPendingRetry(null);
    try {
      const updated = await kraitApi.toggleStartupEntry(
        entry,
        enabled,
        allowElevation,
      );
      setEntries((prev) =>
        prev.map((item) => (item.id === updated.id ? updated : item)),
      );
    } catch (err) {
      if (isApiError(err) && err.code === "elevation_required") {
        setPendingRetry({ entry, enabled });
      } else {
        setError(
          t("startup.toggle_failed", {
            detail: formatErrorDetail(err, t("error.unknown")),
          }),
        );
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleRequest = (entry: StartupEntry) => {
    const desiredEnabled = !entry.enabled;
    if (entry.requires_elevation) {
      setPendingConfirm({ entry, enabled: desiredEnabled });
      return;
    }
    void performToggle(entry, desiredEnabled, false);
  };

  const handleReveal = async (path: string) => {
    setError(null);
    try {
      await kraitApi.revealPath(path);
    } catch (err) {
      setError(
        t("startup.reveal_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const scopeOptions: ReadonlyArray<{ value: ScopeFilter; labelKey: string }> =
    [
      { value: "all", labelKey: "startup.scope_all" },
      { value: "User", labelKey: "startup.scope_user" },
      { value: "System", labelKey: "startup.scope_system" },
    ];

  return (
    <div className="space-y-5">
      {pendingRetry ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              {t("startup.elevation_retry_prompt", {
                name: pendingRetry.entry.name,
              })}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setPendingRetry(null)}
              className="rounded-lg border border-amber-300 bg-white px-3 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100 dark:border-amber-700 dark:bg-slate-800 dark:text-amber-100"
            >
              {t("common.dismiss")}
            </button>
            <button
              type="button"
              disabled={busyId !== null}
              onClick={() =>
                void performToggle(
                  pendingRetry.entry,
                  pendingRetry.enabled,
                  true,
                )
              }
              className="rounded-lg bg-amber-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-900 disabled:opacity-50"
            >
              {t("startup.elevation_retry_action")}
            </button>
          </div>
        </div>
      ) : null}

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

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="relative min-w-[220px] flex-1">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            type="search"
            value={search}
            aria-label={t("startup.search_label")}
            placeholder={t("startup.search_placeholder")}
            onChange={(event) => setSearch(event.target.value)}
            className="w-full rounded-lg border border-slate-300 bg-white py-2 pl-9 pr-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            role="group"
            aria-label={t("startup.filter_aria")}
            className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 dark:border-slate-700 dark:bg-slate-800"
          >
            {scopeOptions.map((option) => (
              <button
                key={option.value}
                type="button"
                aria-pressed={scopeFilter === option.value}
                onClick={() => setScopeFilter(option.value)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  scopeFilter === option.value
                    ? "bg-white text-brand-800 shadow-sm dark:bg-slate-700 dark:text-brand-200"
                    : "text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
                }`}
              >
                {t(option.labelKey)}
              </button>
            ))}
          </div>

          <button
            type="button"
            disabled={loading}
            onClick={() => void loadEntries()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            {t("startup.refresh")}
          </button>
        </div>
      </div>

      {loading && entries.length === 0 ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
          {t("startup.loading")}
        </div>
      ) : filteredEntries.length === 0 ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
          {t("startup.empty")}
        </div>
      ) : (
        <div className="space-y-3">
          {filteredEntries.map((entry) => {
            const originMeta = ORIGIN_META[entry.origin];
            const isBusy = busyId === entry.id;
            const impactText = t(IMPACT_KEY[entry.impact]);

            return (
              <article
                key={entry.id}
                data-testid={`startup-entry-${entry.id}`}
                className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="min-w-0 flex-1 space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                        {entry.name}
                      </h3>
                      <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                        {entry.scope === "User"
                          ? t("startup.scope_user")
                          : t("startup.scope_system")}
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${originMeta.className}`}
                      >
                        {t(originMeta.labelKey)}
                      </span>
                      <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                        {t("startup.impact_estimate", { impact: impactText })}
                      </span>
                      {entry.requires_elevation ? (
                        <span className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:bg-amber-950/50 dark:text-amber-200">
                          <ShieldAlert
                            className="h-3 w-3"
                            aria-hidden="true"
                          />
                          {t("startup.requires_elevation")}
                        </span>
                      ) : null}
                    </div>

                    <p className="text-xs text-slate-600 dark:text-slate-300">
                      {entry.declared_publisher
                        ? t("startup.declared_publisher", {
                            publisher: entry.declared_publisher,
                          })
                        : t("startup.publisher_unknown")}
                    </p>

                    <div className="pt-0.5">
                      <SignatureBadge
                        status={entry.signature_status}
                        showAuthority
                      />
                    </div>
                  </div>

                  <div className="flex items-center gap-3">
                    <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
                      {entry.enabled
                        ? t("startup.enabled_badge")
                        : t("startup.disabled_badge")}
                    </span>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={entry.enabled}
                      aria-label={t("startup.toggle_aria", {
                        name: entry.name,
                      })}
                      disabled={isBusy}
                      onClick={() => handleToggleRequest(entry)}
                      className={`inline-flex items-center rounded-lg px-3 py-1.5 text-xs font-medium transition-colors disabled:opacity-50 ${
                        entry.enabled
                          ? "border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                          : "bg-brand-700 text-white hover:bg-brand-800"
                      }`}
                    >
                      {entry.enabled
                        ? t("startup.disable")
                        : t("startup.enable")}
                    </button>
                  </div>
                </div>

                <details className="mt-3 border-t border-slate-100 pt-3 text-xs dark:border-slate-800">
                  <summary className="cursor-pointer select-none font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white">
                    {t("startup.details")}
                  </summary>
                  <div className="mt-2.5 space-y-2 rounded-xl bg-slate-50 p-3 text-slate-700 dark:bg-slate-800/60 dark:text-slate-200">
                    <div>
                      <span className="font-semibold">
                        {t("startup.command_label")}:{" "}
                      </span>
                      <code className="break-all font-mono text-[11px]">
                        {entry.command}
                      </code>
                    </div>
                    {entry.executable_path ? (
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0">
                          <span className="font-semibold">
                            {t("startup.path_label")}:{" "}
                          </span>
                          <code className="break-all font-mono text-[11px]">
                            {entry.executable_path}
                          </code>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            void handleReveal(entry.executable_path!)
                          }
                          className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                        >
                          <ExternalLink
                            className="h-3 w-3"
                            aria-hidden="true"
                          />
                          {t("startup.reveal_location")}
                        </button>
                      </div>
                    ) : null}
                    <div>
                      <span className="font-semibold">
                        {t("startup.source_label")}:{" "}
                      </span>
                      <span>{`${entry.source_kind} · ${entry.source_location}`}</span>
                    </div>
                    {entry.signature_status.status === "InvalidOrTampered" ? (
                      <div className="text-rose-800 dark:text-rose-200">
                        {t("signature.invalid_reason", {
                          reason: entry.signature_status.reason,
                        })}
                      </div>
                    ) : null}
                  </div>
                </details>
              </article>
            );
          })}
        </div>
      )}

      <ConfirmModal
        open={pendingConfirm !== null}
        title={t("startup.elevation_confirm_title")}
        body={t("startup.elevation_confirm_body", {
          name: pendingConfirm?.entry.name ?? "",
        })}
        confirmLabel={t("startup.elevation_confirm_action")}
        cancelLabel={t("common.cancel")}
        onConfirm={() => {
          if (!pendingConfirm) {
            return;
          }
          const { entry, enabled } = pendingConfirm;
          setPendingConfirm(null);
          void performToggle(entry, enabled, true);
        }}
        onCancel={() => setPendingConfirm(null)}
      />
    </div>
  );
}
