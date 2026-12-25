import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from "@tanstack/react-table";
import {
  observeElementRect as defaultObserveElementRect,
  useVirtualizer,
} from "@tanstack/react-virtual";
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  ExternalLink,
  Gauge,
  LayoutList,
  Layers,
  Pause,
  Play,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  Snowflake,
  Square,
  Sun,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "../api/tauri";
import { AtomicRemediationModal } from "../components/AtomicRemediationModal";
import { ConfirmModal } from "../components/ConfirmModal";
import { formatLocalizedText, i18n } from "../i18n";
import type {
  AppProcessGroup,
  HogKind,
  IdleTrapFinding,
  ProcessControlAction,
  ProcessInfo,
  ProcessSnapshot,
  TimelineReport,
  TimelineSample,
} from "../types/krait";
import { formatBytes, formatErrorDetail, isApiError } from "../utils/format";

type ProcessesTab = "live" | "timeline";
type ViewMode = "grouped" | "flat";
type SortField = "cpu" | "memory" | "disk_write" | "name";

const MAX_TIMELINE_BUCKETS = 60;

interface TimelineBucket {
  startUnixSecs: number;
  endUnixSecs: number;
  peakCpu: number;
  peakGpu: number | null;
}

function formatMetricPercent(value: number): string {
  return String(Number(value.toFixed(1)));
}

function bucketTimelineSamples(
  samples: TimelineSample[],
  maxBuckets = MAX_TIMELINE_BUCKETS,
): TimelineBucket[] {
  if (samples.length === 0) {
    return [];
  }
  if (samples.length <= maxBuckets) {
    return samples.map((sample) => ({
      startUnixSecs: sample.timestamp_unix_secs,
      endUnixSecs: sample.timestamp_unix_secs,
      peakCpu: sample.cpu_percent,
      peakGpu: sample.gpu_utilization_percent,
    }));
  }

  const buckets: TimelineBucket[] = [];
  for (let i = 0; i < maxBuckets; i += 1) {
    const startIdx = Math.floor((i * samples.length) / maxBuckets);
    const endIdx = Math.max(
      startIdx + 1,
      Math.floor(((i + 1) * samples.length) / maxBuckets),
    );
    const slice = samples.slice(startIdx, endIdx);
    if (slice.length === 0) {
      continue;
    }
    let peakCpu = 0;
    let peakGpu: number | null = null;
    for (const s of slice) {
      if (s.cpu_percent > peakCpu) {
        peakCpu = s.cpu_percent;
      }
      if (s.gpu_utilization_percent !== null) {
        peakGpu =
          peakGpu === null
            ? s.gpu_utilization_percent
            : Math.max(peakGpu, s.gpu_utilization_percent);
      }
    }
    buckets.push({
      startUnixSecs: slice[0]!.timestamp_unix_secs,
      endUnixSecs: slice[slice.length - 1]!.timestamp_unix_secs,
      peakCpu,
      peakGpu,
    });
  }
  return buckets;
}

interface ProcessTarget {
  pid: number;
  name: string;
}

interface PendingTerminate {
  label: string;
  targets: ProcessTarget[];
}

type PendingElevationRetry =
  | {
      kind: "targets";
      label: string;
      targets: ProcessTarget[];
      action: ProcessControlAction;
    }
  | {
      kind: "unfreeze_all";
    };

const POLL_INTERVAL_MS = 2000;
const FALLBACK_RECT = { width: 800, height: 600 };

const HOG_META: Record<HogKind, { labelKey: string; className: string }> = {
  Cpu: {
    labelKey: "processes.hog_cpu",
    className:
      "bg-amber-100 text-amber-900 dark:bg-amber-900/40 dark:text-amber-200",
  },
  Memory: {
    labelKey: "processes.hog_memory",
    className:
      "bg-sky-100 text-sky-900 dark:bg-sky-900/40 dark:text-sky-200",
  },
  DiskWrite: {
    labelKey: "processes.hog_disk_write",
    className:
      "bg-orange-100 text-orange-900 dark:bg-orange-900/40 dark:text-orange-200",
  },
};

const columnHelper = createColumnHelper<ProcessInfo>();

function compareProcesses(
  sortBy: SortField,
  a: { cpu: number; memory: number; diskWrite: number; name: string },
  b: { cpu: number; memory: number; diskWrite: number; name: string },
): number {
  switch (sortBy) {
    case "cpu":
      return b.cpu - a.cpu || b.memory - a.memory || a.name.localeCompare(b.name);
    case "memory":
      return b.memory - a.memory || b.cpu - a.cpu || a.name.localeCompare(b.name);
    case "disk_write":
      return (
        b.diskWrite - a.diskWrite ||
        b.cpu - a.cpu ||
        a.name.localeCompare(b.name)
      );
    case "name":
      return a.name.localeCompare(b.name);
  }
}

function observeScrollRectWithJsdomFallback<T extends Element>(
  instance: Parameters<typeof defaultObserveElementRect<T>>[0],
  cb: Parameters<typeof defaultObserveElementRect<T>>[1],
) {
  return defaultObserveElementRect(instance, (rect) => {
    if (rect.height <= 0 || rect.width <= 0) {
      cb(FALLBACK_RECT);
      return;
    }
    cb(rect);
  });
}

function StatusBadges({
  isProtected,
  isFrozen,
  isThrottled,
  hogs,
}: {
  isProtected: boolean;
  isFrozen: boolean;
  isThrottled: boolean;
  hogs: HogKind[];
}) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {isProtected ? (
        <span
          title={t("processes.protected_tooltip")}
          className="inline-flex items-center gap-1 rounded-full bg-slate-200 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-700 dark:text-slate-200"
        >
          <Shield className="h-3 w-3" aria-hidden="true" />
          {t("processes.protected_badge")}
        </span>
      ) : null}
      {isFrozen ? (
        <span className="inline-flex items-center gap-1 rounded-full bg-cyan-100 px-2 py-0.5 text-[11px] font-medium text-cyan-900 dark:bg-cyan-900/40 dark:text-cyan-200">
          <Snowflake className="h-3 w-3" aria-hidden="true" />
          {t("processes.frozen_badge")}
        </span>
      ) : null}
      {isThrottled ? (
        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-medium text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200">
          <Gauge className="h-3 w-3" aria-hidden="true" />
          {t("processes.throttled_badge")}
        </span>
      ) : null}
      {hogs.map((hog) => (
        <span
          key={hog}
          className={`inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-medium ${HOG_META[hog].className}`}
        >
          {t(HOG_META[hog].labelKey)}
        </span>
      ))}
    </div>
  );
}

export function ProcessesPage() {
  const { t } = useTranslation();
  const [activeTab, setActiveTab] = useState<ProcessesTab>("live");
  const [snapshot, setSnapshot] = useState<ProcessSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [viewMode, setViewMode] = useState<ViewMode>("grouped");
  const [sortBy, setSortBy] = useState<SortField>("cpu");
  const [search, setSearch] = useState("");
  const [paused, setPaused] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(
    () => new Set(),
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingElevation, setPendingElevation] =
    useState<PendingElevationRetry | null>(null);
  const [pendingTerminate, setPendingTerminate] =
    useState<PendingTerminate | null>(null);

  // Wave 3A: 24h Timeline, GPU Telemetry & Idle-Trap state
  const [timelineWindowSecs, setTimelineWindowSecs] = useState<number>(86400);
  const [timelineReport, setTimelineReport] = useState<TimelineReport | null>(
    null,
  );
  const [idleFindings, setIdleFindings] = useState<IdleTrapFinding[]>([]);
  const [timelineLoading, setTimelineLoading] = useState(false);
  const [timelineError, setTimelineError] = useState<string | null>(null);
  const [atomicTarget, setAtomicTarget] = useState<{
    pid: number;
    name: string;
  } | null>(null);

  const activeRef = useRef(true);
  const mountedRef = useRef(true);
  const inFlightRef = useRef(false);
  const timelineReqSeqRef = useRef(0);
  const tableContainerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const sampleOnce = useCallback(async (showInitialSpinner = false) => {
    if (inFlightRef.current) {
      return;
    }
    inFlightRef.current = true;
    if (showInitialSpinner) {
      setLoading(true);
    }
    try {
      const next = await kraitApi.sampleProcesses();
      if (!activeRef.current) {
        return;
      }
      setSnapshot(next);
      setError(null);
    } catch (err) {
      if (!activeRef.current) {
        return;
      }
      setError(
        i18n.t("processes.load_failed", {
          detail: formatErrorDetail(err, i18n.t("error.unknown")),
        }),
      );
    } finally {
      inFlightRef.current = false;
      if (activeRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    activeRef.current = true;
    if (paused) {
      return () => {
        activeRef.current = false;
      };
    }

    void sampleOnce(snapshot === null);
    const timer = window.setInterval(() => {
      void sampleOnce(false);
    }, POLL_INTERVAL_MS);

    return () => {
      activeRef.current = false;
      window.clearInterval(timer);
    };
    // Intentionally exclude `snapshot` so updates never reset the 2s interval.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paused, sampleOnce]);

  const loadTimeline = useCallback(async (windowSecs: number) => {
    const seq = ++timelineReqSeqRef.current;
    setTimelineLoading(true);
    setTimelineError(null);
    try {
      const [report, findings] = await Promise.all([
        kraitApi.getPerformanceTimeline(windowSecs),
        kraitApi.listIdleTrapFindings(),
      ]);
      if (!mountedRef.current || seq !== timelineReqSeqRef.current) {
        return;
      }
      setTimelineReport(report);
      setIdleFindings(findings);
    } catch (err) {
      if (!mountedRef.current || seq !== timelineReqSeqRef.current) {
        return;
      }
      setTimelineError(
        i18n.t("processes.load_failed", {
          detail: formatErrorDetail(err, i18n.t("error.unknown")),
        }),
      );
    } finally {
      if (mountedRef.current && seq === timelineReqSeqRef.current) {
        setTimelineLoading(false);
      }
    }
  }, []);

  const timelineBuckets = useMemo(
    () => bucketTimelineSamples(timelineReport?.samples ?? []),
    [timelineReport],
  );

  useEffect(() => {
    if (activeTab === "timeline") {
      void loadTimeline(timelineWindowSecs);
    }
  }, [activeTab, loadTimeline, timelineWindowSecs]);

  const rawByPid = useMemo(() => {
    const map = new Map<number, ProcessInfo>();
    for (const proc of snapshot?.raw ?? []) {
      map.set(proc.pid, proc);
    }
    return map;
  }, [snapshot]);

  const frozenCount = useMemo(() => {
    if (!snapshot) {
      return 0;
    }
    const rawFrozen = snapshot.raw.filter((proc) => proc.is_frozen).length;
    if (rawFrozen > 0) {
      return rawFrozen;
    }
    return snapshot.groups.filter((group) => group.any_frozen).length;
  }, [snapshot]);

  const normalizedSearch = search.trim().toLowerCase();

  const filteredGroups = useMemo(() => {
    const groups = snapshot?.groups ?? [];
    const matched = normalizedSearch
      ? groups.filter((group) => {
          if (group.app_name.toLowerCase().includes(normalizedSearch)) {
            return true;
          }
          if (group.exe_path?.toLowerCase().includes(normalizedSearch)) {
            return true;
          }
          return group.pids.some((pid) =>
            String(pid).includes(normalizedSearch),
          );
        })
      : groups;

    return [...matched].sort((a, b) =>
      compareProcesses(
        sortBy,
        {
          cpu: a.total_cpu_percent,
          memory: a.total_memory_bytes,
          diskWrite: a.total_disk_write_bytes_per_sec,
          name: a.app_name,
        },
        {
          cpu: b.total_cpu_percent,
          memory: b.total_memory_bytes,
          diskWrite: b.total_disk_write_bytes_per_sec,
          name: b.app_name,
        },
      ),
    );
  }, [normalizedSearch, snapshot, sortBy]);

  const filteredProcesses = useMemo(() => {
    const raw = snapshot?.raw ?? [];
    const matched = normalizedSearch
      ? raw.filter((proc) => {
          if (proc.name.toLowerCase().includes(normalizedSearch)) {
            return true;
          }
          if (proc.exe_path?.toLowerCase().includes(normalizedSearch)) {
            return true;
          }
          return String(proc.pid).includes(normalizedSearch);
        })
      : raw;

    return [...matched].sort((a, b) =>
      compareProcesses(
        sortBy,
        {
          cpu: a.cpu_percent,
          memory: a.memory_bytes,
          diskWrite: a.disk_write_bytes_per_sec,
          name: a.name,
        },
        {
          cpu: b.cpu_percent,
          memory: b.memory_bytes,
          diskWrite: b.disk_write_bytes_per_sec,
          name: b.name,
        },
      ),
    );
  }, [normalizedSearch, snapshot, sortBy]);

  const resolveGroupTargets = useCallback(
    (
      group: AppProcessGroup,
      predicate?: (proc: ProcessInfo) => boolean,
    ): ProcessTarget[] => {
      const targets: ProcessTarget[] = [];
      for (const pid of group.pids) {
        const proc = rawByPid.get(pid);
        if (proc) {
          if (!proc.is_protected && (!predicate || predicate(proc))) {
            targets.push({ pid: proc.pid, name: proc.name });
          }
        } else if (!group.is_protected && !predicate) {
          targets.push({ pid, name: group.app_name });
        }
      }
      return targets;
    },
    [rawByPid],
  );

  const executeTargetsAction = useCallback(
    async (
      label: string,
      targets: ProcessTarget[],
      action: ProcessControlAction,
      allowElevation: boolean,
    ) => {
      if (targets.length === 0) {
        return;
      }
      setBusy(true);
      setError(null);
      setPendingElevation(null);
      try {
        for (let i = 0; i < targets.length; i += 1) {
          const target = targets[i]!;
          try {
            await kraitApi.controlProcess(
              target.pid,
              target.name,
              action,
              allowElevation,
            );
          } catch (err) {
            if (isApiError(err) && err.code === "elevation_required") {
              setPendingElevation({
                kind: "targets",
                label,
                targets: targets.slice(i),
                action,
              });
              return;
            }
            setError(
              t("processes.action_failed", {
                detail: formatErrorDetail(err, t("error.unknown")),
              }),
            );
            return;
          }
        }
      } finally {
        setBusy(false);
        void sampleOnce(false);
      }
    },
    [sampleOnce, t],
  );

  const handleUnfreezeAll = useCallback(
    async (allowElevation: boolean) => {
      setBusy(true);
      setError(null);
      setPendingElevation(null);
      try {
        await kraitApi.unfreezeAllProcesses(allowElevation);
      } catch (err) {
        if (isApiError(err) && err.code === "elevation_required") {
          setPendingElevation({ kind: "unfreeze_all" });
        } else {
          setError(
            t("processes.action_failed", {
              detail: formatErrorDetail(err, t("error.unknown")),
            }),
          );
        }
      } finally {
        setBusy(false);
        void sampleOnce(false);
      }
    },
    [sampleOnce, t],
  );

  const handleReveal = useCallback(
    async (path: string) => {
      setError(null);
      try {
        await kraitApi.revealPath(path);
      } catch (err) {
        setError(
          t("processes.reveal_failed", {
            detail: formatErrorDetail(err, t("error.unknown")),
          }),
        );
      }
    },
    [t],
  );

  const handleRetryElevation = async () => {
    if (!pendingElevation) {
      return;
    }
    if (pendingElevation.kind === "unfreeze_all") {
      await handleUnfreezeAll(true);
      return;
    }
    await executeTargetsAction(
      pendingElevation.label,
      pendingElevation.targets,
      pendingElevation.action,
      true,
    );
  };

  const handleConfirmTerminate = async () => {
    if (!pendingTerminate) {
      return;
    }
    const { label, targets } = pendingTerminate;
    setPendingTerminate(null);
    await executeTargetsAction(label, targets, "Terminate", false);
  };

  const toggleGroupExpanded = (groupKey: string) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(groupKey)) {
        next.delete(groupKey);
      } else {
        next.add(groupKey);
      }
      return next;
    });
  };

  const columns = useMemo(
    () => [
      columnHelper.accessor("name", {
        header: () => t("processes.col_process"),
        cell: (info) => {
          const proc = info.row.original;
          return (
            <div className="min-w-0">
              <div className="truncate font-medium text-slate-900 dark:text-white">
                {proc.name}
              </div>
              {proc.exe_path ? (
                <div className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                  {proc.exe_path}
                </div>
              ) : null}
            </div>
          );
        },
      }),
      columnHelper.accessor("pid", {
        header: () => t("processes.col_pid"),
        cell: (info) => (
          <span className="tabular-nums text-xs text-slate-600 dark:text-slate-300">
            {String(info.getValue())}
          </span>
        ),
      }),
      columnHelper.accessor("cpu_percent", {
        header: () => t("processes.col_cpu"),
        cell: (info) => (
          <span className="tabular-nums text-xs font-medium text-slate-800 dark:text-slate-200">
            {`${info.getValue().toFixed(1)}%`}
          </span>
        ),
      }),
      columnHelper.accessor("memory_bytes", {
        header: () => t("processes.col_memory"),
        cell: (info) => (
          <span className="tabular-nums text-xs text-slate-700 dark:text-slate-300">
            {formatBytes(info.getValue())}
          </span>
        ),
      }),
      columnHelper.accessor("disk_write_bytes_per_sec", {
        header: () => t("processes.col_disk_write"),
        cell: (info) => (
          <span className="tabular-nums text-xs text-slate-700 dark:text-slate-300">
            {t("processes.per_second", { rate: formatBytes(info.getValue()) })}
          </span>
        ),
      }),
      columnHelper.display({
        id: "status",
        header: () => t("processes.col_status"),
        cell: (info) => {
          const proc = info.row.original;
          return (
            <StatusBadges
              isProtected={proc.is_protected}
              isFrozen={proc.is_frozen}
              isThrottled={proc.is_throttled}
              hogs={proc.hogs}
            />
          );
        },
      }),
      columnHelper.display({
        id: "actions",
        header: () => t("processes.col_actions"),
        cell: (info) => {
          const proc = info.row.original;
          const disabledTooltip = proc.is_protected
            ? t("processes.protected_tooltip")
            : undefined;
          const freezeAction: ProcessControlAction = proc.is_frozen
            ? "Unfreeze"
            : "Freeze";
          const throttleAction: ProcessControlAction = proc.is_throttled
            ? "RestoreNormal"
            : "EcoThrottle";

          return (
            <div className="flex flex-wrap items-center justify-end gap-1.5">
              <button
                type="button"
                disabled={busy || proc.is_protected}
                title={disabledTooltip}
                onClick={() =>
                  void executeTargetsAction(
                    `${proc.name} (${proc.pid})`,
                    [{ pid: proc.pid, name: proc.name }],
                    freezeAction,
                    false,
                  )
                }
                className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                {proc.is_frozen ? (
                  <Sun className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <Snowflake className="h-3 w-3" aria-hidden="true" />
                )}
                {proc.is_frozen
                  ? t("processes.unfreeze")
                  : t("processes.freeze")}
              </button>
              <button
                type="button"
                disabled={busy || proc.is_protected}
                title={disabledTooltip}
                onClick={() =>
                  void executeTargetsAction(
                    `${proc.name} (${proc.pid})`,
                    [{ pid: proc.pid, name: proc.name }],
                    throttleAction,
                    false,
                  )
                }
                className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <Gauge className="h-3 w-3" aria-hidden="true" />
                {proc.is_throttled
                  ? t("processes.restore_normal")
                  : t("processes.eco_throttle")}
              </button>
              {proc.exe_path ? (
                <button
                  type="button"
                  title={t("processes.reveal_location")}
                  aria-label={t("processes.reveal_location")}
                  onClick={() => void handleReveal(proc.exe_path!)}
                  className="inline-flex items-center rounded-md border border-slate-300 bg-white p-1 text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
                >
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </button>
              ) : null}
              <button
                type="button"
                disabled={busy || proc.is_protected}
                title={disabledTooltip}
                onClick={() =>
                  setPendingTerminate({
                    label: `${proc.name} (PID ${proc.pid})`,
                    targets: [{ pid: proc.pid, name: proc.name }],
                  })
                }
                className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] font-medium text-rose-800 hover:bg-rose-100 disabled:cursor-not-allowed disabled:opacity-45 dark:border-rose-900/70 dark:bg-rose-950/50 dark:text-rose-200 dark:hover:bg-rose-900/60"
              >
                <Square className="h-3 w-3" aria-hidden="true" />
                {t("processes.terminate")}
              </button>
            </div>
          );
        },
      }),
    ],
    [busy, executeTargetsAction, handleReveal, t],
  );

  const table = useReactTable({
    data: filteredProcesses,
    columns,
    getCoreRowModel: getCoreRowModel(),
  });

  const { rows } = table.getRowModel();

  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => tableContainerRef.current,
    estimateSize: () => 78,
    overscan: 8,
    initialRect: FALLBACK_RECT,
    observeElementRect: observeScrollRectWithJsdomFallback,
  });

  const gridTemplate =
    "grid grid-cols-[minmax(160px,2fr)_64px_68px_88px_100px_minmax(150px,1.5fr)_minmax(260px,2fr)] items-center gap-3";

  return (
    <div className="space-y-5">
      <div
        role="tablist"
        aria-label={t("nav.processes")}
        className="inline-flex flex-wrap gap-1 rounded-xl border border-slate-200 bg-white p-1 shadow-sm dark:border-slate-800 dark:bg-slate-900"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "live"}
          onClick={() => setActiveTab("live")}
          className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
            activeTab === "live"
              ? "bg-brand-50 text-brand-800 dark:bg-brand-900/40 dark:text-brand-100"
              : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
          }`}
        >
          <Activity className="h-4 w-4 shrink-0" aria-hidden="true" />
          {t("processes.tab_live")}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "timeline"}
          onClick={() => setActiveTab("timeline")}
          className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
            activeTab === "timeline"
              ? "bg-brand-50 text-brand-800 dark:bg-brand-900/40 dark:text-brand-100"
              : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
          }`}
        >
          <Clock className="h-4 w-4 shrink-0" aria-hidden="true" />
          {t("processes.tab_timeline")}
        </button>
      </div>

      {activeTab === "timeline" ? (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                {t("timeline.title")}
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {t("timeline.subtitle")}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 dark:border-slate-700 dark:bg-slate-800">
                {(
                  [
                    [3600, "timeline.window_1h"],
                    [21600, "timeline.window_6h"],
                    [86400, "timeline.window_24h"],
                  ] as const
                ).map(([secs, labelKey]) => (
                  <button
                    key={secs}
                    type="button"
                    aria-pressed={timelineWindowSecs === secs}
                    onClick={() => setTimelineWindowSecs(secs)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium ${
                      timelineWindowSecs === secs
                        ? "bg-white text-brand-800 shadow-sm dark:bg-slate-700 dark:text-brand-200"
                        : "text-slate-600 hover:text-slate-900 dark:text-slate-300"
                    }`}
                  >
                    {t(labelKey)}
                  </button>
                ))}
              </div>
              <button
                type="button"
                disabled={timelineLoading}
                onClick={() => void loadTimeline(timelineWindowSecs)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${timelineLoading ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                {t("timeline.refresh")}
              </button>
            </div>
          </div>

          {timelineError ? (
            <div
              role="alert"
              className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {timelineError}
            </div>
          ) : null}

          {/* GPU Telemetry */}
          <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-2">
              <Cpu
                className="h-4 w-4 text-brand-600 dark:text-brand-400"
                aria-hidden="true"
              />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                {t("timeline.gpu_title")}
              </h3>
            </div>
            {!timelineReport || timelineReport.gpus.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {t("timeline.gpu_unavailable")}
              </p>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2">
                {timelineReport.gpus.map((gpu, idx) => (
                  <div
                    key={`${gpu.name}-${idx}`}
                    className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 text-xs dark:border-slate-800 dark:bg-slate-800/60"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-900 dark:text-white">
                        {gpu.name}
                      </span>
                      <span className="text-slate-500 dark:text-slate-400">
                        {gpu.vendor}
                      </span>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-slate-700 dark:text-slate-200">
                      {gpu.utilization_percent !== null ? (
                        <span>
                          {t("timeline.gpu_util", {
                            percent: formatMetricPercent(
                              gpu.utilization_percent,
                            ),
                          })}
                        </span>
                      ) : null}
                      {gpu.temperature_celsius !== null ? (
                        <span>
                          {t("timeline.gpu_temp", {
                            temp: String(gpu.temperature_celsius),
                          })}
                        </span>
                      ) : null}
                      {gpu.memory_used_bytes !== null &&
                      gpu.memory_total_bytes !== null ? (
                        <span>
                          {t("timeline.gpu_memory", {
                            used: formatBytes(gpu.memory_used_bytes),
                            total: formatBytes(gpu.memory_total_bytes),
                          })}
                        </span>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* 24h Interactive Load Bar Chart */}
          <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              {t("timeline.bar_chart_title")}
            </h3>
            {timelineBuckets.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {t("timeline.samples_empty")}
              </p>
            ) : (
              <div
                aria-label={t("timeline.bar_chart_title")}
                className="flex h-32 items-end gap-1 overflow-x-auto rounded-xl bg-slate-50 p-3 dark:bg-slate-800/60"
              >
                {timelineBuckets.map((bucket, idx) => {
                  const cpuHeight = Math.max(
                    4,
                    Math.min(100, Math.round(bucket.peakCpu)),
                  );
                  const isHigh = bucket.peakCpu >= 75;
                  return (
                    <div
                      key={`${bucket.startUnixSecs}-${bucket.endUnixSecs}-${idx}`}
                      data-testid="timeline-bar"
                      data-peak-cpu={formatMetricPercent(bucket.peakCpu)}
                      title={`CPU ${formatMetricPercent(bucket.peakCpu)}%${
                        bucket.peakGpu !== null
                          ? ` · GPU ${formatMetricPercent(bucket.peakGpu)}%`
                          : ""
                      }`}
                      className="flex h-full min-w-[6px] flex-1 flex-col justify-end"
                    >
                      <div
                        style={{ height: `${cpuHeight}%` }}
                        className={`w-full rounded-t ${
                          isHigh
                            ? "bg-amber-500 dark:bg-amber-400"
                            : "bg-brand-500 dark:bg-brand-400"
                        }`}
                      />
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Recent Load Spikes */}
          <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              {t("timeline.spikes_title")}
            </h3>
            {!timelineReport || timelineReport.spikes.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {t("timeline.spikes_empty")}
              </p>
            ) : (
              <div className="space-y-2.5">
                {timelineReport.spikes.map((spike, idx) => (
                  <article
                    key={`${spike.start_unix_secs}-${spike.primary_pid}-${idx}`}
                    className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 text-xs dark:border-slate-800 dark:bg-slate-800/50"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-sm font-medium text-slate-900 dark:text-white">
                        {formatLocalizedText(spike.summary)}
                      </p>
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                          spike.during_idle
                            ? "bg-amber-100 text-amber-900 dark:bg-amber-900/40 dark:text-amber-200"
                            : "bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200"
                        }`}
                      >
                        {spike.during_idle
                          ? t("timeline.spike_during_idle")
                          : t("timeline.spike_during_active")}
                      </span>
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-slate-500 dark:text-slate-400">
                      <span>{`${spike.primary_process_name} (PID ${spike.primary_pid})`}</span>
                      <span>{`CPU ${formatMetricPercent(spike.peak_cpu_percent)}%`}</span>
                      {spike.peak_gpu_percent !== null ? (
                        <span>{`GPU ${formatMetricPercent(spike.peak_gpu_percent)}%`}</span>
                      ) : null}
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>

          {/* Idle-Trap Stealth Miner Findings */}
          <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-2">
              <ShieldAlert
                className="h-4 w-4 text-rose-600 dark:text-rose-400"
                aria-hidden="true"
              />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                {t("timeline.idle_trap_title")}
              </h3>
            </div>
            {idleFindings.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {t("timeline.idle_trap_empty")}
              </p>
            ) : (
              <div className="space-y-3">
                {idleFindings.map((finding) => (
                  <article
                    key={finding.id}
                    className="rounded-xl border border-rose-200 bg-white p-4 dark:border-rose-900/70 dark:bg-slate-900"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-slate-900 dark:text-white">
                            {finding.process_name}
                          </span>
                          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                            {`PID ${finding.pid}`}
                          </span>
                          <span className="rounded-full bg-rose-100 px-2 py-0.5 text-[11px] font-medium text-rose-900 dark:bg-rose-900/40 dark:text-rose-200">
                            {t("security.score_label", {
                              score: String(finding.score),
                            })}
                          </span>
                        </div>
                        <p className="text-xs text-slate-600 dark:text-slate-300">
                          {t("timeline.idle_trap_drop_meta", {
                            idle_secs: String(finding.idle_secs_before_drop),
                            peak_cpu: formatMetricPercent(
                              finding.peak_cpu_percent,
                            ),
                            post_cpu: formatMetricPercent(
                              finding.post_input_cpu_percent,
                            ),
                            drop_percent: formatMetricPercent(
                              finding.drop_percent,
                            ),
                            latency_secs: String(finding.drop_latency_secs),
                          })}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          setAtomicTarget({
                            pid: finding.pid,
                            name: finding.process_name,
                          })
                        }
                        className="inline-flex items-center gap-1.5 rounded-lg bg-rose-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-800"
                      >
                        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                        {t("timeline.remediate_atomic")}
                      </button>
                    </div>

                    <details className="mt-3 border-t border-slate-100 pt-2 text-xs dark:border-slate-800">
                      <summary className="cursor-pointer select-none font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300">
                        {t("security.technical_details")}
                      </summary>
                      <div className="mt-2 space-y-1.5 rounded-lg bg-slate-50 p-3 text-slate-700 dark:bg-slate-800/60 dark:text-slate-200">
                        {finding.exe_path ? (
                          <code className="block break-all font-mono text-[11px]">
                            {finding.exe_path}
                          </code>
                        ) : null}
                        {finding.evidence.map((ev, eIdx) => (
                          <div key={eIdx}>
                            <div>{formatLocalizedText(ev.summary)}</div>
                            {ev.technical_detail ? (
                              <code className="block break-all font-mono text-[11px] text-slate-500">
                                {ev.technical_detail}
                              </code>
                            ) : null}
                          </div>
                        ))}
                      </div>
                    </details>
                  </article>
                ))}
              </div>
            )}
          </section>
        </div>
      ) : (
        <>
      {/* Frozen safety banner */}
      {frozenCount > 0 ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-cyan-200 bg-cyan-50 px-5 py-3.5 text-sm text-cyan-950 dark:border-cyan-800/70 dark:bg-cyan-950/40 dark:text-cyan-100"
        >
          <div className="flex items-center gap-2.5">
            <Snowflake className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              {t("processes.frozen_banner", { count: String(frozenCount) })}
            </span>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleUnfreezeAll(false)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-800 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-cyan-900 disabled:opacity-50"
          >
            <Sun className="h-3.5 w-3.5" aria-hidden="true" />
            {t("processes.unfreeze_all")}
          </button>
        </div>
      ) : null}

      {/* Explicit elevation retry banner */}
      {pendingElevation ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              {pendingElevation.kind === "unfreeze_all"
                ? t("error.elevation_required")
                : t("processes.elevation_prompt", {
                    target: pendingElevation.label,
                  })}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setPendingElevation(null)}
              className="rounded-lg border border-amber-300 bg-white px-3 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100 dark:border-amber-700 dark:bg-slate-800 dark:text-amber-100"
            >
              {t("common.dismiss")}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleRetryElevation()}
              className="rounded-lg bg-amber-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-900 disabled:opacity-50"
            >
              {t("processes.elevation_retry")}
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

      {/* Controls toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="relative min-w-[220px] flex-1">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            type="search"
            value={search}
            aria-label={t("processes.search_label")}
            placeholder={t("processes.search_placeholder")}
            onChange={(event) => setSearch(event.target.value)}
            className="w-full rounded-lg border border-slate-300 bg-white py-2 pl-9 pr-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <label className="flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">
            <span>{t("processes.sort_label")}</span>
            <select
              value={sortBy}
              onChange={(event) => setSortBy(event.target.value as SortField)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            >
              <option value="cpu">{t("processes.sort_cpu")}</option>
              <option value="memory">{t("processes.sort_memory")}</option>
              <option value="disk_write">
                {t("processes.sort_disk_write")}
              </option>
              <option value="name">{t("processes.sort_name")}</option>
            </select>
          </label>

          <div
            role="group"
            aria-label={t("processes.view_mode_aria")}
            className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 dark:border-slate-700 dark:bg-slate-800"
          >
            <button
              type="button"
              aria-pressed={viewMode === "grouped"}
              onClick={() => setViewMode("grouped")}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors ${
                viewMode === "grouped"
                  ? "bg-white text-brand-800 shadow-sm dark:bg-slate-700 dark:text-brand-200"
                  : "text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
              }`}
            >
              <Layers className="h-3.5 w-3.5" aria-hidden="true" />
              {t("processes.group_by_app")}
            </button>
            <button
              type="button"
              aria-pressed={viewMode === "flat"}
              onClick={() => setViewMode("flat")}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors ${
                viewMode === "flat"
                  ? "bg-white text-brand-800 shadow-sm dark:bg-slate-700 dark:text-brand-200"
                  : "text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
              }`}
            >
              <LayoutList className="h-3.5 w-3.5" aria-hidden="true" />
              {t("processes.flat_list")}
            </button>
          </div>

          <button
            type="button"
            aria-pressed={paused}
            onClick={() => setPaused((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            {paused ? (
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Pause className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {paused
              ? t("processes.resume_polling")
              : t("processes.pause_polling")}
          </button>

          <button
            type="button"
            onClick={() => void sampleOnce(false)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            {t("processes.refresh")}
          </button>
        </div>
      </div>

      {paused ? (
        <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
          {t("processes.polling_paused")}
        </p>
      ) : null}

      {loading && !snapshot ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
          {t("processes.loading")}
        </div>
      ) : viewMode === "grouped" ? (
        filteredGroups.length === 0 ? (
          <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
            {t("processes.empty")}
          </div>
        ) : (
          <div className="space-y-3">
            {filteredGroups.map((group) => {
              const groupKey = `${group.app_name}::${group.exe_path ?? ""}`;
              const expanded = expandedGroups.has(groupKey);
              const controllableTargets = resolveGroupTargets(group);
              const freezeTargets = group.any_frozen
                ? resolveGroupTargets(group, (proc) => proc.is_frozen)
                : controllableTargets;
              const throttleTargets = group.any_throttled
                ? resolveGroupTargets(group, (proc) => proc.is_throttled)
                : controllableTargets;
              const freezeAction: ProcessControlAction = group.any_frozen
                ? "Unfreeze"
                : "Freeze";
              const throttleAction: ProcessControlAction = group.any_throttled
                ? "RestoreNormal"
                : "EcoThrottle";
              const controlsDisabled =
                busy || group.is_protected || controllableTargets.length === 0;
              const disabledTooltip = group.is_protected
                ? t("processes.protected_tooltip")
                : undefined;
              const countLabel =
                group.pids.length === 1
                  ? t("processes.group_count_one")
                  : t("processes.group_count", {
                      count: String(group.pids.length),
                    });

              return (
                <article
                  key={groupKey}
                  data-testid={`process-group-${group.app_name}`}
                  className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900"
                >
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => toggleGroupExpanded(groupKey)}
                          aria-expanded={expanded}
                          aria-label={
                            expanded
                              ? t("processes.collapse_pids")
                              : t("processes.expand_pids")
                          }
                          className="rounded-md p-0.5 text-slate-500 hover:bg-slate-100 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
                        >
                          {expanded ? (
                            <ChevronDown
                              className="h-4 w-4"
                              aria-hidden="true"
                            />
                          ) : (
                            <ChevronRight
                              className="h-4 w-4"
                              aria-hidden="true"
                            />
                          )}
                        </button>
                        <h3 className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                          {group.app_name}
                        </h3>
                        <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          {countLabel}
                        </span>
                      </div>

                      <StatusBadges
                        isProtected={group.is_protected}
                        isFrozen={group.any_frozen}
                        isThrottled={group.any_throttled}
                        hogs={group.hogs}
                      />
                    </div>

                    <div className="flex flex-wrap items-center gap-5 text-xs tabular-nums">
                      <div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          {t("processes.col_cpu")}
                        </div>
                        <div className="font-semibold text-slate-900 dark:text-white">
                          {`${group.total_cpu_percent.toFixed(1)}%`}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          {t("processes.col_memory")}
                        </div>
                        <div className="font-semibold text-slate-900 dark:text-white">
                          {formatBytes(group.total_memory_bytes)}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          {t("processes.col_disk_write")}
                        </div>
                        <div className="font-semibold text-slate-900 dark:text-white">
                          {t("processes.per_second", {
                            rate: formatBytes(
                              group.total_disk_write_bytes_per_sec,
                            ),
                          })}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        disabled={
                          controlsDisabled || freezeTargets.length === 0
                        }
                        title={disabledTooltip}
                        onClick={() =>
                          void executeTargetsAction(
                            group.app_name,
                            freezeTargets,
                            freezeAction,
                            false,
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                      >
                        {group.any_frozen ? (
                          <Sun className="h-3.5 w-3.5" aria-hidden="true" />
                        ) : (
                          <Snowflake
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                        )}
                        {group.any_frozen
                          ? t("processes.unfreeze")
                          : t("processes.freeze")}
                      </button>

                      <button
                        type="button"
                        disabled={
                          controlsDisabled || throttleTargets.length === 0
                        }
                        title={disabledTooltip}
                        onClick={() =>
                          void executeTargetsAction(
                            group.app_name,
                            throttleTargets,
                            throttleAction,
                            false,
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                      >
                        <Gauge className="h-3.5 w-3.5" aria-hidden="true" />
                        {group.any_throttled
                          ? t("processes.restore_normal")
                          : t("processes.eco_throttle")}
                      </button>

                      {group.exe_path ? (
                        <button
                          type="button"
                          title={t("processes.reveal_location")}
                          aria-label={t("processes.reveal_location")}
                          onClick={() => void handleReveal(group.exe_path!)}
                          className="inline-flex items-center rounded-lg border border-slate-300 bg-white p-1.5 text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
                        >
                          <ExternalLink
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                        </button>
                      ) : null}

                      <button
                        type="button"
                        disabled={controlsDisabled}
                        title={disabledTooltip}
                        onClick={() =>
                          setPendingTerminate({
                            label: `${group.app_name} (${countLabel})`,
                            targets: controllableTargets,
                          })
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-xs font-medium text-rose-800 hover:bg-rose-100 disabled:cursor-not-allowed disabled:opacity-45 dark:border-rose-900/70 dark:bg-rose-950/50 dark:text-rose-200 dark:hover:bg-rose-900/60"
                      >
                        <Square className="h-3.5 w-3.5" aria-hidden="true" />
                        {t("processes.terminate")}
                      </button>
                    </div>
                  </div>

                  {expanded ? (
                    <div className="mt-3 space-y-2 border-t border-slate-100 pt-3 dark:border-slate-800">
                      {group.pids.map((pid) => {
                        const proc = rawByPid.get(pid);
                        if (!proc) {
                          return null;
                        }
                        const childDisabledTooltip = proc.is_protected
                          ? t("processes.protected_tooltip")
                          : undefined;
                        return (
                          <div
                            key={pid}
                            className="flex flex-wrap items-center justify-between gap-3 rounded-xl bg-slate-50 px-3 py-2 text-xs dark:bg-slate-800/60"
                          >
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono font-medium text-slate-700 dark:text-slate-200">
                                {`${t("processes.col_pid")} ${proc.pid}`}
                              </span>
                              <span className="tabular-nums text-slate-600 dark:text-slate-300">
                                {`${proc.cpu_percent.toFixed(1)}%`}
                              </span>
                              <span className="tabular-nums text-slate-600 dark:text-slate-300">
                                {formatBytes(proc.memory_bytes)}
                              </span>
                              <span className="tabular-nums text-slate-500 dark:text-slate-400">
                                {t("processes.session_written", {
                                  size: formatBytes(
                                    proc.disk_written_total_bytes,
                                  ),
                                })}
                              </span>
                              <StatusBadges
                                isProtected={proc.is_protected}
                                isFrozen={proc.is_frozen}
                                isThrottled={proc.is_throttled}
                                hogs={proc.hogs}
                              />
                            </div>
                            <div className="flex items-center gap-1.5">
                              <button
                                type="button"
                                disabled={busy || proc.is_protected}
                                title={childDisabledTooltip}
                                onClick={() =>
                                  void executeTargetsAction(
                                    `${proc.name} (${proc.pid})`,
                                    [{ pid: proc.pid, name: proc.name }],
                                    proc.is_frozen ? "Unfreeze" : "Freeze",
                                    false,
                                  )
                                }
                                className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                              >
                                {proc.is_frozen
                                  ? t("processes.unfreeze")
                                  : t("processes.freeze")}
                              </button>
                              <button
                                type="button"
                                disabled={busy || proc.is_protected}
                                title={childDisabledTooltip}
                                onClick={() =>
                                  void executeTargetsAction(
                                    `${proc.name} (${proc.pid})`,
                                    [{ pid: proc.pid, name: proc.name }],
                                    proc.is_throttled
                                      ? "RestoreNormal"
                                      : "EcoThrottle",
                                    false,
                                  )
                                }
                                className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                              >
                                {proc.is_throttled
                                  ? t("processes.restore_normal")
                                  : t("processes.eco_throttle")}
                              </button>
                              <button
                                type="button"
                                disabled={busy || proc.is_protected}
                                title={childDisabledTooltip}
                                onClick={() =>
                                  setPendingTerminate({
                                    label: `${proc.name} (PID ${proc.pid})`,
                                    targets: [
                                      { pid: proc.pid, name: proc.name },
                                    ],
                                  })
                                }
                                className="rounded-md border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] font-medium text-rose-800 hover:bg-rose-100 disabled:cursor-not-allowed disabled:opacity-45 dark:border-rose-900/70 dark:bg-rose-950/50 dark:text-rose-200"
                              >
                                {t("processes.terminate")}
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : null}
                </article>
              );
            })}
          </div>
        )
      ) : filteredProcesses.length === 0 ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
          {t("processes.empty")}
        </div>
      ) : (
        <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <div className="overflow-x-auto">
            <div role="table" className="min-w-[960px]">
              <div
                role="rowgroup"
                className="border-b border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-800/60"
              >
                {table.getHeaderGroups().map((headerGroup) => (
                  <div
                    key={headerGroup.id}
                    role="row"
                    className={`${gridTemplate} px-4 py-2.5 text-xs font-semibold text-slate-600 dark:text-slate-300`}
                  >
                    {headerGroup.headers.map((header) => (
                      <div
                        key={header.id}
                        role="columnheader"
                        className={
                          header.id === "actions" ? "text-right" : "text-left"
                        }
                      >
                        {flexRender(
                          header.column.columnDef.header,
                          header.getContext(),
                        )}
                      </div>
                    ))}
                  </div>
                ))}
              </div>

              <div
                ref={tableContainerRef}
                role="rowgroup"
                className="relative max-h-[540px] overflow-y-auto"
              >
                <div
                  style={{ height: `${rowVirtualizer.getTotalSize()}px` }}
                  className="relative w-full"
                >
                  {rowVirtualizer.getVirtualItems().map((virtualRow) => {
                    const row = rows[virtualRow.index];
                    if (!row) {
                      return null;
                    }
                    return (
                      <div
                        key={row.id}
                        role="row"
                        data-testid={`process-row-${row.original.pid}`}
                        style={{
                          transform: `translateY(${virtualRow.start}px)`,
                          height: `${virtualRow.size}px`,
                        }}
                        className={`${gridTemplate} absolute left-0 top-0 w-full border-b border-slate-100 px-4 text-sm dark:border-slate-800/80`}
                      >
                        {row.getVisibleCells().map((cell) => (
                          <div key={cell.id} role="cell" className="min-w-0">
                            {flexRender(
                              cell.column.columnDef.cell,
                              cell.getContext(),
                            )}
                          </div>
                        ))}
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      <ConfirmModal
        open={pendingTerminate !== null}
        title={t("processes.confirm_terminate_title", {
          name: pendingTerminate?.label ?? "",
        })}
        body={t("processes.confirm_terminate_body", {
          target: pendingTerminate?.label ?? "",
        })}
        confirmLabel={t("processes.terminate")}
        cancelLabel={t("common.cancel")}
        tone="danger"
        onConfirm={() => void handleConfirmTerminate()}
        onCancel={() => setPendingTerminate(null)}
      />
        </>
      )}

      <AtomicRemediationModal
        open={atomicTarget !== null}
        rootPid={atomicTarget?.pid ?? null}
        targetName={atomicTarget?.name}
        onClose={() => setAtomicTarget(null)}
        onCompleted={() => {
          void loadTimeline(timelineWindowSecs);
          void sampleOnce(false);
        }}
      />
    </div>
  );
}
