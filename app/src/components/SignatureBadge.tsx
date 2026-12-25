import { ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import { useTranslation } from "react-i18next";

import type { SignatureStatus } from "../types/krait";

interface SignatureBadgeProps {
  status: SignatureStatus;
  showAuthority?: boolean;
}

export function SignatureBadge({
  status,
  showAuthority = false,
}: SignatureBadgeProps) {
  const { t } = useTranslation();

  if (status.status === "Verified") {
    const label = status.publisher
      ? t("signature.verified_publisher", { publisher: status.publisher })
      : t("signature.verified");
    return (
      <span className="inline-flex flex-wrap items-center gap-1.5">
        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-medium text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200">
          <ShieldCheck className="h-3 w-3 shrink-0" aria-hidden="true" />
          {label}
        </span>
        {showAuthority && status.authority ? (
          <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-300">
            {t("signature.verified_authority", { authority: status.authority })}
          </span>
        ) : null}
      </span>
    );
  }

  if (status.status === "InvalidOrTampered") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-rose-100 px-2 py-0.5 text-[11px] font-medium text-rose-900 dark:bg-rose-900/40 dark:text-rose-200">
        <ShieldAlert className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t("signature.invalid")}
      </span>
    );
  }

  const labelKey =
    status.status === "Unsigned" ? "signature.unsigned" : "signature.unknown";
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
      <ShieldQuestion className="h-3 w-3 shrink-0" aria-hidden="true" />
      {t(labelKey)}
    </span>
  );
}
