import { Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import { formatBytes } from "../utils/format";

interface SelectionBarProps {
  selectedCount: number;
  selectedBytes: number;
  busy?: boolean;
  onMoveToTrash: () => void;
  onDeletePermanently: () => void;
  onClearSelection?: () => void;
}

export function SelectionBar({
  selectedCount,
  selectedBytes,
  busy = false,
  onMoveToTrash,
  onDeletePermanently,
  onClearSelection,
}: SelectionBarProps) {
  const { t } = useTranslation();
  const disabled = selectedCount === 0 || busy;

  return (
    <div className="sticky bottom-4 z-20 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white/95 px-5 py-3.5 shadow-lg backdrop-blur-sm dark:border-slate-700 dark:bg-slate-900/95">
      <div className="flex items-center gap-3">
        <span className="text-sm font-semibold tabular-nums text-slate-900 dark:text-white">
          {t("storage.selected_summary", {
            count: String(selectedCount),
            size: formatBytes(selectedBytes),
          })}
        </span>
        {onClearSelection && selectedCount > 0 ? (
          <button
            type="button"
            disabled={busy}
            onClick={onClearSelection}
            className="text-xs font-medium text-slate-500 underline-offset-2 hover:text-slate-800 hover:underline disabled:opacity-50 dark:text-slate-400 dark:hover:text-slate-200"
          >
            {t("common.clear_selection")}
          </button>
        ) : null}
      </div>

      <div className="flex flex-wrap items-center gap-2.5">
        <button
          type="button"
          disabled={disabled}
          onClick={onDeletePermanently}
          className="rounded-lg border border-rose-300 bg-white px-3.5 py-2 text-sm font-medium text-rose-700 transition-colors hover:bg-rose-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-rose-800/80 dark:bg-slate-900 dark:text-rose-300 dark:hover:bg-rose-950/40"
        >
          {t("storage.delete_permanently")}
        </button>
        <button
          type="button"
          disabled={disabled}
          onClick={onMoveToTrash}
          className="inline-flex items-center gap-1.5 rounded-lg bg-brand-700 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-brand-800 disabled:cursor-not-allowed disabled:opacity-45"
        >
          <Trash2 className="h-4 w-4" aria-hidden="true" />
          {t("storage.move_to_trash")}
        </button>
      </div>
    </div>
  );
}
