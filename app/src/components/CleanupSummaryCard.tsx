import { CheckCircle2, X } from "lucide-react";
import { useTranslation } from "react-i18next";

import { formatLocalizedText } from "../i18n";
import type { CleanupActionMode, CleanupSummary } from "../types/krait";
import { formatBytes } from "../utils/format";

interface CleanupSummaryCardProps {
  summary: CleanupSummary;
  mode: CleanupActionMode;
  onDismiss?: () => void;
}

export function CleanupSummaryCard({
  summary,
  mode,
  onDismiss,
}: CleanupSummaryCardProps) {
  const { t } = useTranslation();
  const showFreed = mode === "Permanent" || summary.freed_bytes > 0;
  const showTrashed = mode === "Trash" || summary.moved_to_trash_bytes > 0;

  return (
    <section
      role="status"
      aria-label={t("storage.summary_title")}
      className="rounded-2xl border border-emerald-200 bg-emerald-50/80 p-5 dark:border-emerald-900/60 dark:bg-emerald-950/35"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <CheckCircle2
            className="h-5 w-5 shrink-0 text-emerald-700 dark:text-emerald-300"
            aria-hidden="true"
          />
          <h3 className="text-sm font-semibold text-emerald-950 dark:text-emerald-100">
            {t("storage.summary_title")}
          </h3>
        </div>
        {onDismiss ? (
          <button
            type="button"
            onClick={onDismiss}
            aria-label={t("storage.summary_dismiss")}
            className="rounded-md p-1 text-emerald-700/70 transition-colors hover:bg-emerald-100 hover:text-emerald-900 dark:text-emerald-300/70 dark:hover:bg-emerald-900/50 dark:hover:text-emerald-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        ) : null}
      </div>

      <div className="mt-3 grid gap-2 text-sm text-emerald-900 sm:grid-cols-2 lg:grid-cols-4 dark:text-emerald-100/90">
        <p className="font-medium tabular-nums">
          {t("storage.summary_removed_count", {
            count: String(summary.removed_count),
          })}
        </p>
        {showFreed ? (
          <p className="font-medium tabular-nums">
            {t("storage.summary_freed", {
              size: formatBytes(summary.freed_bytes),
            })}
          </p>
        ) : null}
        {showTrashed ? (
          <p className="font-medium tabular-nums">
            {t("storage.summary_trashed", {
              size: formatBytes(summary.moved_to_trash_bytes),
            })}
          </p>
        ) : null}
        <p className="tabular-nums">
          {t("storage.summary_skipped_count", {
            count: String(summary.skipped_count),
          })}
        </p>
      </div>

      {summary.skipped_reasons.length > 0 ? (
        <div className="mt-3 border-t border-emerald-200/80 pt-3 dark:border-emerald-900/60">
          <p className="text-xs font-semibold text-emerald-900 dark:text-emerald-200">
            {t("storage.summary_reasons_title")}
          </p>
          <ul className="mt-1 list-inside list-disc space-y-0.5 text-xs text-emerald-800 dark:text-emerald-200/90">
            {summary.skipped_reasons.map((reason, idx) => (
              <li key={`${reason.key}-${idx}`}>
                {formatLocalizedText(reason)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
