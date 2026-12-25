import { AlertTriangle, CheckCircle2, RefreshCw, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "../api/tauri";
import { formatLocalizedText } from "../i18n";
import type {
  AtomicRemediationPlan,
  AtomicRemediationReport,
  AtomicRemediationStep,
} from "../types/krait";
import { formatErrorDetail, isApiError } from "../utils/format";

interface AtomicRemediationModalProps {
  open: boolean;
  rootPid: number | null;
  targetName?: string;
  onClose: () => void;
  onCompleted?: (report: AtomicRemediationReport) => void;
}

const ORDERED_STEPS: ReadonlyArray<{
  step: AtomicRemediationStep;
  labelKey: string;
}> = [
  { step: "FreezeTree", labelKey: "atomic.step_freeze" },
  { step: "RemovePersistence", labelKey: "atomic.step_persistence" },
  { step: "QuarantineBinaries", labelKey: "atomic.step_quarantine" },
  { step: "TerminateTree", labelKey: "atomic.step_terminate" },
  { step: "AuditTampering", labelKey: "atomic.step_tamper" },
];

export function AtomicRemediationModal({
  open,
  rootPid,
  targetName,
  onClose,
  onCompleted,
}: AtomicRemediationModalProps) {
  const { t } = useTranslation();
  const [plan, setPlan] = useState<AtomicRemediationPlan | null>(null);
  const [loading, setLoading] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [needsElevation, setNeedsElevation] = useState(false);
  const [report, setReport] = useState<AtomicRemediationReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || rootPid === null) {
      return;
    }
    let active = true;
    setPlan(null);
    setReport(null);
    setError(null);
    setNeedsElevation(false);
    setLoading(true);

    void kraitApi
      .previewAtomicRemediation(rootPid)
      .then((loaded) => {
        if (active) {
          setPlan(loaded);
        }
      })
      .catch((err) => {
        if (active) {
          setError(
            t("atomic.failed", {
              detail: formatErrorDetail(err, t("error.unknown")),
            }),
          );
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [open, rootPid, t]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !executing) {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [executing, onClose, open]);

  if (!open || rootPid === null) {
    return null;
  }

  const handleExecute = async (allowElevation: boolean) => {
    setExecuting(true);
    setError(null);
    setNeedsElevation(false);
    try {
      const result = await kraitApi.executeAtomicRemediation(
        rootPid,
        allowElevation,
      );
      setReport(result);
      onCompleted?.(result);
    } catch (err) {
      if (isApiError(err) && err.code === "elevation_required") {
        setNeedsElevation(true);
      }
      setError(
        t("atomic.failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setExecuting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4 backdrop-blur-[1px]">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="krait-atomic-title"
        className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-700 dark:bg-slate-900"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldAlert
              className="h-5 w-5 shrink-0 text-rose-600 dark:text-rose-400"
              aria-hidden="true"
            />
            <div>
              <h2
                id="krait-atomic-title"
                className="text-base font-semibold text-slate-900 dark:text-white"
              >
                {t("atomic.modal_title")}
              </h2>
              {targetName ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {`${targetName} (PID ${rootPid})`}
                </p>
              ) : null}
            </div>
          </div>
        </div>

        <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
          {t("atomic.modal_desc")}
        </p>

        {/* Strict 5-step sequence */}
        <ol className="mt-4 space-y-1.5 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-800/60">
          {ORDERED_STEPS.map(({ step, labelKey }) => {
            const done = report?.steps_executed.includes(step) ?? false;
            return (
              <li
                key={step}
                className="flex items-center justify-between gap-2 text-slate-700 dark:text-slate-200"
              >
                <span className={done ? "font-medium text-emerald-800 dark:text-emerald-300" : ""}>
                  {t(labelKey)}
                </span>
                {done ? (
                  <CheckCircle2
                    className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400"
                    aria-hidden="true"
                  />
                ) : null}
              </li>
            );
          })}
        </ol>

        {loading ? (
          <div className="mt-4 flex items-center gap-2 text-sm text-slate-600 dark:text-slate-300">
            <RefreshCw className="h-4 w-4 animate-spin" aria-hidden="true" />
            <span>{t("atomic.loading_preview")}</span>
          </div>
        ) : null}

        {plan && !report ? (
          <div className="mt-4 space-y-3 text-xs">
            <div className="rounded-xl border border-slate-200 p-3 dark:border-slate-800">
              <div className="font-semibold text-slate-800 dark:text-slate-100">
                {t("atomic.preview_processes", {
                  count: String(plan.process_tree.length),
                })}
              </div>
              <ul className="mt-1.5 space-y-1 text-slate-600 dark:text-slate-300">
                {plan.process_tree.map((proc) => (
                  <li key={proc.pid} className="font-mono">
                    {`${proc.name} (PID ${proc.pid})`}
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-xl border border-slate-200 p-3 dark:border-slate-800">
              <div className="font-semibold text-slate-800 dark:text-slate-100">
                {t("atomic.preview_startup", {
                  count: String(plan.matching_startup_entries.length),
                })}
              </div>
              {plan.matching_startup_entries.length === 0 ? (
                <p className="mt-1 text-slate-500 dark:text-slate-400">
                  {t("atomic.empty_items")}
                </p>
              ) : (
                <ul className="mt-1.5 space-y-1 text-slate-600 dark:text-slate-300">
                  {plan.matching_startup_entries.map((entry) => (
                    <li key={entry.id}>
                      {`${entry.name} — ${entry.source_location}`}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-xl border border-slate-200 p-3 dark:border-slate-800">
              <div className="font-semibold text-slate-800 dark:text-slate-100">
                {t("atomic.preview_binaries", {
                  count: String(plan.binaries_to_quarantine.length),
                })}
              </div>
              {plan.binaries_to_quarantine.length === 0 ? (
                <p className="mt-1 text-slate-500 dark:text-slate-400">
                  {t("atomic.empty_items")}
                </p>
              ) : (
                <ul className="mt-1.5 space-y-1 font-mono text-slate-600 dark:text-slate-300">
                  {plan.binaries_to_quarantine.map((binPath) => (
                    <li key={binPath} className="break-all">
                      {binPath}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        ) : null}

        {report ? (
          <div
            role="status"
            className="mt-4 space-y-2 rounded-xl border border-emerald-200 bg-emerald-50 p-4 text-xs text-emerald-950 dark:border-emerald-800/70 dark:bg-emerald-950/40 dark:text-emerald-100"
          >
            <p className="font-semibold">
              {t("atomic.completed_notice", {
                terminated: String(report.terminated_pids.length),
                disabled: String(report.disabled_startup_ids.length),
                quarantined: String(report.quarantined_ids.length),
              })}
            </p>
            {report.tamper_findings.length > 0 ? (
              <p>
                {t("atomic.tamper_found", {
                  count: String(report.tamper_findings.length),
                })}
              </p>
            ) : null}
            {report.warnings.length > 0 ? (
              <div className="space-y-1 pt-1 text-amber-900 dark:text-amber-200">
                <div className="font-semibold">{t("atomic.warnings_title")}</div>
                <ul className="list-disc pl-4">
                  {report.warnings.map((warn, idx) => (
                    <li key={idx}>{formatLocalizedText(warn)}</li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        ) : null}

        {error ? (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2 rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        ) : null}

        <div className="mt-6 flex flex-wrap items-center justify-end gap-2.5">
          <button
            type="button"
            disabled={executing}
            onClick={onClose}
            className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            {report ? t("atomic.close") : t("common.cancel")}
          </button>

          {!report && plan ? (
            needsElevation ? (
              <button
                type="button"
                disabled={executing}
                onClick={() => void handleExecute(true)}
                className="rounded-lg bg-amber-800 px-3.5 py-2 text-sm font-medium text-white hover:bg-amber-900 disabled:opacity-50"
              >
                {executing
                  ? t("atomic.executing")
                  : t("tamper.repair_elevated")}
              </button>
            ) : (
              <button
                type="button"
                disabled={executing}
                onClick={() => void handleExecute(false)}
                className="rounded-lg bg-rose-700 px-3.5 py-2 text-sm font-medium text-white hover:bg-rose-800 disabled:opacity-50"
              >
                {executing
                  ? t("atomic.executing")
                  : t("atomic.confirm_execute")}
              </button>
            )
          ) : null}
        </div>
      </div>
    </div>
  );
}
