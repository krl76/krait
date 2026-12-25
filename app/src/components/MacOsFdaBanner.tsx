import { Info, X } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

interface MacOsFdaBannerProps {
  status: boolean | null;
  onOpenSettings: () => void | Promise<void>;
}

export function MacOsFdaBanner({ status, onOpenSettings }: MacOsFdaBannerProps) {
  const { t } = useTranslation();
  const [dismissed, setDismissed] = useState(false);

  if (status !== false || dismissed) {
    return null;
  }

  return (
    <div
      role="status"
      className="mb-5 flex items-start gap-3 rounded-xl border border-brand-200 bg-brand-50/80 px-4 py-3.5 text-slate-800 dark:border-brand-800/70 dark:bg-brand-900/25 dark:text-slate-100"
    >
      <Info
        className="mt-0.5 h-5 w-5 shrink-0 text-brand-700 dark:text-brand-300"
        aria-hidden="true"
      />
      <div className="min-w-0 flex-1">
        <p className="text-sm font-semibold">{t("macos.fda_title")}</p>
        <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
          {t("macos.fda_body")}
        </p>
        <button
          type="button"
          onClick={() => void onOpenSettings()}
          className="mt-2.5 inline-flex items-center rounded-lg bg-brand-700 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-brand-800"
        >
          {t("macos.fda_open_settings")}
        </button>
      </div>
      <button
        type="button"
        onClick={() => setDismissed(true)}
        aria-label={t("common.dismiss")}
        className="rounded-md p-1 text-slate-400 hover:bg-brand-100 hover:text-slate-700 dark:hover:bg-brand-900/50 dark:hover:text-slate-200"
      >
        <X className="h-4 w-4" aria-hidden="true" />
      </button>
    </div>
  );
}
