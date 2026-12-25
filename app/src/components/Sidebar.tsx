import {
  Activity,
  Cpu,
  Globe,
  HardDrive,
  Home,
  Power,
  Settings,
  ShieldCheck,
} from "lucide-react";
import { useTranslation } from "react-i18next";

import type { NavSection } from "../types/krait";

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  securityAlertCount?: number;
  privacyAlertCount?: number;
}

const NAV_ITEMS: ReadonlyArray<{
  id: NavSection;
  labelKey: string;
  Icon: typeof Home;
}> = [
  { id: "overview", labelKey: "nav.overview", Icon: Home },
  { id: "security", labelKey: "nav.security", Icon: ShieldCheck },
  { id: "net_privacy", labelKey: "nav.net_privacy", Icon: Globe },
  { id: "storage", labelKey: "nav.storage", Icon: HardDrive },
  { id: "processes", labelKey: "nav.processes", Icon: Activity },
  { id: "startup", labelKey: "nav.startup", Icon: Power },
  { id: "hardware", labelKey: "nav.health", Icon: Cpu },
  { id: "settings", labelKey: "nav.settings", Icon: Settings },
];

export function Sidebar({
  active,
  onSelect,
  securityAlertCount = 0,
  privacyAlertCount = 0,
}: SidebarProps) {
  const { t } = useTranslation();

  return (
    <aside className="flex w-64 shrink-0 flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
      <div className="flex items-center gap-3 px-5 py-5">
        <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-brand-600 to-brand-900 text-brand-50 shadow-sm">
          <svg
            viewBox="0 0 24 24"
            className="h-5 w-5"
            fill="none"
            aria-hidden="true"
          >
            <path
              d="M12 3.5L20 12L12 20.5L4 12L12 3.5Z"
              stroke="currentColor"
              strokeWidth="2.2"
              strokeLinejoin="round"
            />
            <circle cx="12" cy="12" r="2.2" fill="currentColor" />
          </svg>
        </div>
        <div className="min-w-0">
          <div className="truncate text-base font-semibold tracking-tight text-slate-900 dark:text-white">
            {t("app.name")}
          </div>
        </div>
      </div>

      <nav className="flex-1 space-y-1 px-3 py-2" aria-label={t("app.name")}>
        {NAV_ITEMS.map(({ id, labelKey, Icon }) => {
          const isActive = active === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => onSelect(id)}
              aria-current={isActive ? "page" : undefined}
              className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-sm font-medium transition-colors ${
                isActive
                  ? "bg-brand-50 text-brand-800 dark:bg-brand-900/40 dark:text-brand-100"
                  : "text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
              }`}
            >
              <Icon
                className={`h-4 w-4 shrink-0 ${
                  isActive
                    ? "text-brand-700 dark:text-brand-300"
                    : "text-slate-400 dark:text-slate-500"
                }`}
                aria-hidden="true"
              />
              <span className="min-w-0 flex-1 truncate">{t(labelKey)}</span>
              {id === "security" && securityAlertCount > 0 ? (
                <span
                  data-testid="sidebar-security-alert-count"
                  className="inline-flex h-5 min-w-5 shrink-0 items-center justify-center rounded-full bg-amber-100 px-1.5 text-[11px] font-semibold tabular-nums text-amber-900 dark:bg-amber-900/50 dark:text-amber-100"
                >
                  {securityAlertCount}
                </span>
              ) : null}
              {id === "net_privacy" && privacyAlertCount > 0 ? (
                <span
                  data-testid="sidebar-privacy-alert-count"
                  className="inline-flex h-5 min-w-5 shrink-0 items-center justify-center rounded-full bg-amber-100 px-1.5 text-[11px] font-semibold tabular-nums text-amber-900 dark:bg-amber-900/50 dark:text-amber-100"
                >
                  {privacyAlertCount}
                </span>
              ) : null}
            </button>
          );
        })}
      </nav>

      <div className="border-t border-slate-200 px-5 py-4 text-xs leading-relaxed text-slate-500 dark:border-slate-800 dark:text-slate-400">
        {t("overview.zero_background")}
      </div>
    </aside>
  );
}
