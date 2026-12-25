import { AlertCircle, AlertTriangle, CheckCircle2 } from "lucide-react";
import type { ReactNode } from "react";

export type StatusTone = "good" | "attention" | "critical";

interface StatusBannerProps {
  status: StatusTone;
  title: string;
  description: string;
  action?: ReactNode;
}

const TONE_STYLES: Record<
  StatusTone,
  {
    container: string;
    icon: string;
    title: string;
    description: string;
    Icon: typeof CheckCircle2;
    role: "status" | "alert";
  }
> = {
  good: {
    container:
      "border-emerald-200 bg-emerald-50/80 dark:border-emerald-900/60 dark:bg-emerald-950/35",
    icon: "text-emerald-700 dark:text-emerald-300",
    title: "text-emerald-950 dark:text-emerald-100",
    description: "text-emerald-800 dark:text-emerald-200/90",
    Icon: CheckCircle2,
    role: "status",
  },
  attention: {
    container:
      "border-amber-200 bg-amber-50/80 dark:border-amber-900/60 dark:bg-amber-950/35",
    icon: "text-amber-700 dark:text-amber-300",
    title: "text-amber-950 dark:text-amber-100",
    description: "text-amber-900/90 dark:text-amber-200/90",
    Icon: AlertCircle,
    role: "status",
  },
  critical: {
    container:
      "border-rose-200 bg-rose-50/80 dark:border-rose-900/60 dark:bg-rose-950/35",
    icon: "text-rose-700 dark:text-rose-300",
    title: "text-rose-950 dark:text-rose-100",
    description: "text-rose-900/90 dark:text-rose-200/90",
    Icon: AlertTriangle,
    role: "alert",
  },
};

export function StatusBanner({
  status,
  title,
  description,
  action,
}: StatusBannerProps) {
  const style = TONE_STYLES[status];
  const { Icon } = style;

  return (
    <div
      role={style.role}
      className={`flex flex-col gap-4 rounded-2xl border p-5 sm:flex-row sm:items-center sm:justify-between ${style.container}`}
    >
      <div className="flex items-start gap-3.5">
        <Icon
          className={`mt-0.5 h-6 w-6 shrink-0 ${style.icon}`}
          aria-hidden="true"
        />
        <div className="min-w-0">
          <h2 className={`text-base font-semibold ${style.title}`}>{title}</h2>
          <p className={`mt-1 text-sm leading-relaxed ${style.description}`}>
            {description}
          </p>
        </div>
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}
