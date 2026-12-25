import { ChevronRight, File, Folder } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import type { DiskNode } from "../types/krait";
import { formatBytes } from "../utils/format";

interface DiskMapProps {
  root: DiskNode;
  onSelectPath?: (path: string) => void;
}

const SEGMENT_COLORS = [
  "bg-brand-600 dark:bg-brand-500",
  "bg-sky-600 dark:bg-sky-500",
  "bg-indigo-500 dark:bg-indigo-400",
  "bg-amber-500 dark:bg-amber-400",
  "bg-teal-500 dark:bg-teal-400",
  "bg-slate-400 dark:bg-slate-500",
] as const;

export function DiskMap({ root, onSelectPath }: DiskMapProps) {
  const { t } = useTranslation();
  const [trail, setTrail] = useState<DiskNode[]>([root]);

  useEffect(() => {
    setTrail([root]);
  }, [root]);

  const current = trail[trail.length - 1] ?? root;

  const sortedChildren = useMemo(
    () =>
      [...current.children].sort((a, b) => b.total_bytes - a.total_bytes),
    [current.children],
  );

  const denominator =
    current.total_bytes > 0
      ? current.total_bytes
      : sortedChildren.reduce((sum, item) => sum + item.total_bytes, 0);

  const barItems = sortedChildren.slice(0, 6);

  const handleBreadcrumbClick = (index: number) => {
    const next = trail.slice(0, index + 1);
    setTrail(next);
    const target = next[next.length - 1];
    if (target) {
      onSelectPath?.(target.path);
    }
  };

  const handleChildClick = (child: DiskNode) => {
    onSelectPath?.(child.path);
    if (child.is_dir && child.children.length > 0) {
      setTrail((prev) => [...prev, child]);
    }
  };

  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
          {t("storage.disk_map")}
        </h3>
        <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
          {formatBytes(current.total_bytes)}
        </span>
      </div>

      <nav
        aria-label={t("storage.disk_map_breadcrumb_aria")}
        className="mt-3 flex flex-wrap items-center gap-1 text-xs"
      >
        {trail.map((node, index) => {
          const isLast = index === trail.length - 1;
          return (
            <span key={`${node.path}-${index}`} className="flex items-center gap-1">
              {index > 0 ? (
                <ChevronRight
                  className="h-3.5 w-3.5 text-slate-400"
                  aria-hidden="true"
                />
              ) : null}
              <button
                type="button"
                onClick={() => handleBreadcrumbClick(index)}
                className={`rounded px-1.5 py-0.5 transition-colors ${
                  isLast
                    ? "bg-brand-50 font-semibold text-brand-800 dark:bg-brand-900/40 dark:text-brand-100"
                    : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                }`}
              >
                {node.name || node.path}
              </button>
            </span>
          );
        })}
      </nav>

      {sortedChildren.length === 0 ? (
        <p className="mt-4 rounded-xl bg-slate-50 px-4 py-3 text-sm text-slate-500 dark:bg-slate-800/50 dark:text-slate-400">
          {t("storage.disk_map_empty")}
        </p>
      ) : (
        <>
          <div
            className="mt-4 flex h-4 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800"
            aria-hidden="true"
          >
            {barItems.map((child, index) => {
              const pct =
                denominator > 0
                  ? Math.max(1.5, (child.total_bytes / denominator) * 100)
                  : 0;
              return (
                <div
                  key={child.path}
                  className={`${SEGMENT_COLORS[index % SEGMENT_COLORS.length]} h-full transition-all`}
                  style={{ width: `${pct}%` }}
                />
              );
            })}
          </div>

          <ul className="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
            {sortedChildren.slice(0, 12).map((child, index) => {
              const share =
                denominator > 0
                  ? Math.min(100, (child.total_bytes / denominator) * 100)
                  : 0;
              const canDrill = child.is_dir && child.children.length > 0;
              return (
                <li key={child.path}>
                  <button
                    type="button"
                    onClick={() => handleChildClick(child)}
                    className="flex w-full items-center justify-between gap-3 rounded-lg px-2 py-2 text-left text-sm transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/70"
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <span
                        className={`h-2.5 w-2.5 shrink-0 rounded-full ${SEGMENT_COLORS[index % SEGMENT_COLORS.length]}`}
                        aria-hidden="true"
                      />
                      {child.is_dir ? (
                        <Folder
                          className="h-4 w-4 shrink-0 text-slate-400"
                          aria-hidden="true"
                        />
                      ) : (
                        <File
                          className="h-4 w-4 shrink-0 text-slate-400"
                          aria-hidden="true"
                        />
                      )}
                      <span className="truncate font-medium text-slate-800 dark:text-slate-100">
                        {child.name || child.path}
                      </span>
                      {child.is_dir && child.file_count > 0 ? (
                        <span className="hidden text-xs text-slate-400 sm:inline">
                          {t("storage.file_count", {
                            count: String(child.file_count),
                          })}
                        </span>
                      ) : null}
                    </div>
                    <div className="flex shrink-0 items-center gap-3 text-xs tabular-nums">
                      <span className="text-slate-500 dark:text-slate-400">
                        {share.toFixed(1)}%
                      </span>
                      <span className="w-16 text-right font-semibold text-slate-800 dark:text-slate-100">
                        {formatBytes(child.total_bytes)}
                      </span>
                      {canDrill ? (
                        <ChevronRight
                          className="h-4 w-4 text-slate-400"
                          aria-hidden="true"
                        />
                      ) : (
                        <span className="w-4" aria-hidden="true" />
                      )}
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </div>
  );
}
