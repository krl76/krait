import {
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  FolderOpen,
  FolderPlus,
  HardDrive,
  Package,
  RefreshCw,
  Search,
  ShieldBan,
  Sparkles,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "../api/tauri";
import { CleanupSummaryCard } from "../components/CleanupSummaryCard";
import { ConfirmModal } from "../components/ConfirmModal";
import { DiskMap } from "../components/DiskMap";
import { SelectionBar } from "../components/SelectionBar";
import { formatLocalizedText } from "../i18n";
import type {
  AppFootprintReport,
  CachePreview,
  CleanupActionMode,
  CleanupSummary,
  DiskScanReport,
  DuplicateGroup,
  LeftoverKind,
  LeftoverScanReport,
  ScanProgressPayload,
  StaleCategory,
} from "../types/krait";
import { formatBytes, formatDate, formatErrorDetail } from "../utils/format";

type StorageTab = "caches" | "stale" | "duplicates" | "leftovers";
type LeftoversViewMode = "orphaned" | "footprint";
type StaleFilter = "all" | StaleCategory;

interface PendingPermanentConfirm {
  kind: "stale" | "duplicates" | "leftovers";
  paths: string[];
  totalBytes: number;
}

const LEFTOVER_KIND_LABEL_KEY: Record<LeftoverKind, string> = {
  OrphanedAppData: "leftovers.kind_orphaned_data",
  AppCache: "leftovers.kind_app_cache",
  AppConfig: "leftovers.kind_app_config",
  AppStartupEntry: "leftovers.kind_app_startup",
};

interface SummaryState {
  summary: CleanupSummary;
  mode: CleanupActionMode;
}

const STALE_CATEGORY_LABEL_KEY: Record<StaleCategory, string> = {
  OldInstallerOrArchive: "storage.stale_installers",
  LargeUntouched: "storage.stale_large",
  AbandonedBuildDir: "storage.stale_build_dirs",
};

interface FolderSelectorProps {
  roots: string[];
  disabled?: boolean;
  onAddRoot: (path: string) => void;
  onRemoveRoot: (path: string) => void;
  onPickDirectory: () => Promise<void>;
}

function FolderSelector({
  roots,
  disabled = false,
  onAddRoot,
  onRemoveRoot,
  onPickDirectory,
}: FolderSelectorProps) {
  const { t } = useTranslation();
  const [manualPath, setManualPath] = useState("");

  const handleManualAdd = () => {
    const trimmed = manualPath.trim();
    if (!trimmed) {
      return;
    }
    onAddRoot(trimmed);
    setManualPath("");
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-sm font-medium text-slate-700 dark:text-slate-200">
          {t("storage.roots_label")}
        </span>
        <button
          type="button"
          disabled={disabled}
          onClick={() => void onPickDirectory()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          <FolderPlus className="h-3.5 w-3.5" aria-hidden="true" />
          {t("storage.roots_add_folder")}
        </button>
      </div>

      <div className="flex flex-wrap gap-2">
        <input
          type="text"
          value={manualPath}
          disabled={disabled}
          placeholder={t("storage.roots_manual_placeholder")}
          onChange={(event) => setManualPath(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault();
              handleManualAdd();
            }
          }}
          className="min-w-[220px] flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
        />
        <button
          type="button"
          disabled={disabled || manualPath.trim().length === 0}
          onClick={handleManualAdd}
          className="rounded-lg border border-slate-300 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-200 disabled:opacity-45 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          {t("storage.roots_manual_add")}
        </button>
      </div>

      {roots.length === 0 ? (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t("storage.roots_empty")}
        </p>
      ) : (
        <div className="flex flex-wrap gap-2">
          {roots.map((root) => (
            <span
              key={root}
              className="inline-flex max-w-full items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              <FolderOpen
                className="h-3.5 w-3.5 shrink-0 text-slate-400"
                aria-hidden="true"
              />
              <span className="truncate">{root}</span>
              <button
                type="button"
                disabled={disabled}
                onClick={() => onRemoveRoot(root)}
                aria-label={t("storage.roots_remove_aria", { path: root })}
                className="rounded-full p-0.5 text-slate-400 hover:bg-slate-200 hover:text-slate-700 disabled:opacity-50 dark:hover:bg-slate-700 dark:hover:text-slate-100"
              >
                <X className="h-3 w-3" aria-hidden="true" />
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

function addUniquePath(list: string[], value: string): string[] {
  const trimmed = value.trim();
  if (!trimmed || list.includes(trimmed)) {
    return list;
  }
  return [...list, trimmed];
}

function pickKeptIndex(
  files: DuplicateGroup["files"],
  strategy: "oldest" | "newest",
): number {
  let keptIdx = 0;
  for (let i = 1; i < files.length; i += 1) {
    const candidate = files[i];
    const current = files[keptIdx];
    if (!candidate || !current) {
      continue;
    }
    if (
      strategy === "oldest"
        ? candidate.modified_unix_secs < current.modified_unix_secs
        : candidate.modified_unix_secs >= current.modified_unix_secs
    ) {
      keptIdx = i;
    }
  }
  return keptIdx;
}

export function StoragePage() {
  const { t, i18n } = useTranslation();
  const [activeTab, setActiveTab] = useState<StorageTab>("caches");

  // Safe Caches state
  const [caches, setCaches] = useState<CachePreview[]>([]);
  const [cachesLoading, setCachesLoading] = useState(true);
  const [cachesCleaning, setCachesCleaning] = useState(false);
  const [cachesError, setCachesError] = useState<string | null>(null);
  const [selectedCacheIds, setSelectedCacheIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [includeDockerPrune, setIncludeDockerPrune] = useState(false);
  const [expandedSamples, setExpandedSamples] = useState<Set<string>>(
    () => new Set(),
  );
  const [cacheSummary, setCacheSummary] = useState<SummaryState | null>(null);

  // Stale & Large Files state
  const [staleRoots, setStaleRoots] = useState<string[]>([]);
  const [diskScanning, setDiskScanning] = useState(false);
  const [diskProgress, setDiskProgress] = useState<ScanProgressPayload | null>(
    null,
  );
  const [diskReport, setDiskReport] = useState<DiskScanReport | null>(null);
  const [staleFilter, setStaleFilter] = useState<StaleFilter>("all");
  const [selectedStalePaths, setSelectedStalePaths] = useState<Set<string>>(
    () => new Set(),
  );
  const [staleError, setStaleError] = useState<string | null>(null);
  const [staleNotice, setStaleNotice] = useState<string | null>(null);
  const [staleBusy, setStaleBusy] = useState(false);
  const [staleSummary, setStaleSummary] = useState<SummaryState | null>(null);

  // Duplicates state
  const [dupRoots, setDupRoots] = useState<string[]>([]);
  const [dupScanning, setDupScanning] = useState(false);
  const [dupProgress, setDupProgress] = useState<ScanProgressPayload | null>(
    null,
  );
  const [dupGroups, setDupGroups] = useState<DuplicateGroup[] | null>(null);
  const [dupRescanRequired, setDupRescanRequired] = useState(false);
  const [selectedDupPaths, setSelectedDupPaths] = useState<Set<string>>(
    () => new Set(),
  );
  const [dupError, setDupError] = useState<string | null>(null);
  const [dupBusy, setDupBusy] = useState(false);
  const [dupSummary, setDupSummary] = useState<SummaryState | null>(null);

  // App Leftovers (Clean Uninstaller) state
  const [leftoversMode, setLeftoversMode] =
    useState<LeftoversViewMode>("orphaned");
  const [leftoverScanning, setLeftoverScanning] = useState(false);
  const [leftoverReport, setLeftoverReport] =
    useState<LeftoverScanReport | null>(null);
  const [leftoverError, setLeftoverError] = useState<string | null>(null);
  const [appSearch, setAppSearch] = useState("");
  const [selectedAppId, setSelectedAppId] = useState("");
  const [footprintLoading, setFootprintLoading] = useState(false);
  const [footprintReport, setFootprintReport] =
    useState<AppFootprintReport | null>(null);
  const [selectedLeftoverPaths, setSelectedLeftoverPaths] = useState<
    Set<string>
  >(() => new Set());
  const [leftoverBusy, setLeftoverBusy] = useState(false);
  const [leftoverSummary, setLeftoverSummary] = useState<SummaryState | null>(
    null,
  );
  const mountedRef = useRef(true);
  const leftoversScanSeqRef = useRef(0);
  const footprintReqSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Irreversible permanent deletion confirmation modal
  const [pendingPermanent, setPendingPermanent] =
    useState<PendingPermanentConfirm | null>(null);

  const loadCachePreviews = useCallback(async () => {
    setCachesLoading(true);
    setCachesError(null);
    try {
      const items = await kraitApi.previewSafeCaches();
      setCaches(items);
    } catch (err) {
      setCachesError(
        i18n.t("storage.safe_caches_error", {
          detail: formatErrorDetail(err, i18n.t("error.unknown")),
        }),
      );
    } finally {
      setCachesLoading(false);
    }
  }, [i18n]);

  useEffect(() => {
    let active = true;
    setCachesLoading(true);
    setCachesError(null);
    void kraitApi
      .previewSafeCaches()
      .then((items) => {
        if (active) {
          setCaches(items);
        }
      })
      .catch((err) => {
        if (active) {
          setCachesError(
            i18n.t("storage.safe_caches_error", {
              detail: formatErrorDetail(err, i18n.t("error.unknown")),
            }),
          );
        }
      })
      .finally(() => {
        if (active) {
          setCachesLoading(false);
        }
      });

    let unlistenDisk: (() => void) | undefined;
    let unlistenDup: (() => void) | undefined;

    void kraitApi
      .onDiskScanProgress((payload) => {
        if (active) {
          setDiskProgress(payload);
        }
      })
      .then((fn) => {
        if (active) {
          unlistenDisk = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});

    void kraitApi
      .onDuplicateScanProgress((payload) => {
        if (active) {
          setDupProgress(payload);
        }
      })
      .then((fn) => {
        if (active) {
          unlistenDup = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      unlistenDisk?.();
      unlistenDup?.();
    };
  }, [i18n]);

  const regularCaches = useMemo(
    () => caches.filter((item) => !item.is_docker_prune),
    [caches],
  );
  const dockerCaches = useMemo(
    () => caches.filter((item) => item.is_docker_prune),
    [caches],
  );

  const selectedRegularCacheIds = useMemo(
    () =>
      regularCaches
        .filter((item) => selectedCacheIds.has(item.id))
        .map((item) => item.id),
    [regularCaches, selectedCacheIds],
  );

  const handleToggleCache = (id: string) => {
    setSelectedCacheIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const handleToggleSamples = (id: string) => {
    setExpandedSamples((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const handleApplySafeCaches = async () => {
    const selectedIds = includeDockerPrune
      ? Array.from(
          new Set([
            ...selectedRegularCacheIds,
            ...dockerCaches.map((item) => item.id),
          ]),
        )
      : selectedRegularCacheIds;

    if (selectedIds.length === 0) {
      return;
    }
    setCachesCleaning(true);
    setCachesError(null);
    try {
      const summary = await kraitApi.applySafeCaches(
        selectedIds,
        includeDockerPrune,
      );
      setCacheSummary({ summary, mode: "Permanent" });
      setSelectedCacheIds(new Set());
      setIncludeDockerPrune(false);
      void loadCachePreviews();
    } catch (err) {
      setCachesError(
        t("storage.safe_caches_error", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setCachesCleaning(false);
    }
  };

  // Stale & Large Files handlers
  const handlePickStaleDir = async () => {
    try {
      const picked = await kraitApi.pickDirectory();
      if (picked) {
        setStaleRoots((prev) => addUniquePath(prev, picked));
      }
    } catch (err) {
      setStaleError(
        t("storage.scan_error", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const handleStartDiskScan = async () => {
    if (staleRoots.length === 0) {
      return;
    }
    setDiskScanning(true);
    setDiskProgress(null);
    setStaleError(null);
    setStaleNotice(null);
    setStaleSummary(null);
    setSelectedStalePaths(new Set());
    try {
      const report = await kraitApi.startDiskScan(staleRoots);
      setDiskReport(report);
      setStaleFilter("all");
      // Never pre-select anything in Stale & Large Files.
      setSelectedStalePaths(new Set());
    } catch (err) {
      setStaleError(
        t("storage.scan_error", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setDiskScanning(false);
    }
  };

  const filteredStaleItems = useMemo(() => {
    if (!diskReport) {
      return [];
    }
    if (staleFilter === "all") {
      return diskReport.stale_items;
    }
    return diskReport.stale_items.filter(
      (item) => item.category === staleFilter,
    );
  }, [diskReport, staleFilter]);

  const selectedStaleList = useMemo(() => {
    if (!diskReport) {
      return [];
    }
    return diskReport.stale_items.filter((item) =>
      selectedStalePaths.has(item.path),
    );
  }, [diskReport, selectedStalePaths]);

  const selectedStaleBytes = useMemo(
    () => selectedStaleList.reduce((sum, item) => sum + item.size_bytes, 0),
    [selectedStaleList],
  );

  const handleToggleStalePath = (path: string) => {
    setSelectedStalePaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) {
        next.delete(path);
      } else {
        next.add(path);
      }
      return next;
    });
  };

  const handleRevealPath = async (
    path: string,
    setError: (msg: string | null) => void,
  ) => {
    setError(null);
    try {
      await kraitApi.revealPath(path);
    } catch (err) {
      setError(
        t("storage.reveal_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const handleAddExclusion = async (path: string) => {
    setStaleError(null);
    setStaleNotice(null);
    try {
      await kraitApi.addExclusion(path);
      setSelectedStalePaths((prev) => {
        const next = new Set(prev);
        next.delete(path);
        return next;
      });
      setDiskReport((prev) =>
        prev
          ? {
              ...prev,
              stale_items: prev.stale_items.filter(
                (item) => item.path !== path,
              ),
            }
          : prev,
      );
      setStaleNotice(t("storage.excluded_added", { path }));
    } catch (err) {
      setStaleError(
        t("storage.exclude_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const executeCleanup = async (
    kind: "stale" | "duplicates",
    paths: string[],
    mode: CleanupActionMode,
  ) => {
    if (paths.length === 0) {
      return;
    }
    if (kind === "stale") {
      setStaleBusy(true);
      setStaleError(null);
    } else {
      setDupBusy(true);
      setDupError(null);
    }

    try {
      const summary = await kraitApi.executeUserFileCleanup(paths, mode, kind);
      const cleanedSet = new Set(paths);
      if (kind === "stale") {
        setStaleSummary({ summary, mode });
        setSelectedStalePaths(new Set());
        if (summary.skipped_count === 0) {
          setDiskReport((prev) =>
            prev
              ? {
                  ...prev,
                  stale_items: prev.stale_items.filter(
                    (item) => !cleanedSet.has(item.path),
                  ),
                }
              : prev,
          );
        }
      } else {
        setDupSummary({ summary, mode });
        setSelectedDupPaths(new Set());
        if (summary.skipped_count === 0) {
          setDupRescanRequired(false);
          setDupGroups((prev) =>
            prev
              ? prev
                  .map((group) => ({
                    ...group,
                    files: group.files.filter(
                      (file) => !cleanedSet.has(file.path),
                    ),
                  }))
                  .filter((group) => group.files.length >= 2)
              : prev,
          );
        } else {
          // CleanupSummary does not list exact skipped paths; require a fresh scan
          // so a subsequent cleanup can never delete the last surviving copy.
          setDupGroups(null);
          setDupRescanRequired(true);
        }
      }
    } catch (err) {
      const msg = t("storage.cleanup_error", {
        detail: formatErrorDetail(err, t("error.unknown")),
      });
      if (kind === "stale") {
        setStaleError(msg);
      } else {
        setDupError(msg);
      }
    } finally {
      if (kind === "stale") {
        setStaleBusy(false);
      } else {
        setDupBusy(false);
      }
    }
  };

  // Duplicates handlers
  const handlePickDupDir = async () => {
    try {
      const picked = await kraitApi.pickDirectory();
      if (picked) {
        setDupRoots((prev) => addUniquePath(prev, picked));
      }
    } catch (err) {
      setDupError(
        t("storage.scan_error", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const handleStartDuplicateScan = async () => {
    if (dupRoots.length === 0) {
      return;
    }
    setDupScanning(true);
    setDupProgress(null);
    setDupError(null);
    setDupSummary(null);
    setDupRescanRequired(false);
    setSelectedDupPaths(new Set());
    try {
      const groups = await kraitApi.startDuplicateScan(dupRoots);
      setDupGroups(groups);
    } catch (err) {
      setDupError(
        t("storage.scan_error", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setDupScanning(false);
    }
  };

  const applyDuplicateStrategy = (
    group: DuplicateGroup,
    strategy: "oldest" | "newest",
  ) => {
    if (group.files.length <= 1) {
      return;
    }
    const keptIdx = pickKeptIndex(group.files, strategy);
    setSelectedDupPaths((prev) => {
      const next = new Set(prev);
      group.files.forEach((entry, index) => {
        if (index === keptIdx) {
          next.delete(entry.path);
        } else {
          next.add(entry.path);
        }
      });
      return next;
    });
  };

  const handleToggleDuplicatePath = (group: DuplicateGroup, path: string) => {
    setSelectedDupPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) {
        next.delete(path);
        return next;
      }
      const selectedInGroup = group.files.filter((file) =>
        next.has(file.path),
      ).length;
      if (selectedInGroup >= group.files.length - 1) {
        return prev;
      }
      next.add(path);
      return next;
    });
  };

  const { selectedDupPathsOrdered, selectedDupBytes } = useMemo(() => {
    const paths: string[] = [];
    let totalBytes = 0;
    for (const group of dupGroups ?? []) {
      for (const file of group.files) {
        if (selectedDupPaths.has(file.path)) {
          paths.push(file.path);
          totalBytes += group.size_bytes;
        }
      }
    }
    return { selectedDupPathsOrdered: paths, selectedDupBytes: totalBytes };
  }, [dupGroups, selectedDupPaths]);

  const handleScanLeftovers = async () => {
    const seq = ++leftoversScanSeqRef.current;
    setLeftoverScanning(true);
    setLeftoverError(null);
    setLeftoverSummary(null);
    // Zero items pre-selected on every scan.
    setSelectedLeftoverPaths(new Set());
    try {
      const report = await kraitApi.scanOrphanedLeftovers();
      if (!mountedRef.current || seq !== leftoversScanSeqRef.current) {
        return;
      }
      setLeftoverReport(report);
    } catch (err) {
      if (!mountedRef.current || seq !== leftoversScanSeqRef.current) {
        return;
      }
      setLeftoverError(
        t("leftovers.scan_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      if (mountedRef.current && seq === leftoversScanSeqRef.current) {
        setLeftoverScanning(false);
      }
    }
  };

  const handleSelectFootprintApp = async (appId: string) => {
    const seq = ++footprintReqSeqRef.current;
    setSelectedAppId(appId);
    setSelectedLeftoverPaths(new Set());
    setFootprintReport(null);
    setLeftoverError(null);
    if (!appId) {
      setFootprintLoading(false);
      return;
    }
    setFootprintLoading(true);
    try {
      const report = await kraitApi.inspectAppFootprint(appId);
      if (!mountedRef.current || seq !== footprintReqSeqRef.current) {
        return;
      }
      setFootprintReport(report);
    } catch (err) {
      if (!mountedRef.current || seq !== footprintReqSeqRef.current) {
        return;
      }
      setLeftoverError(
        t("leftovers.footprint_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      if (mountedRef.current && seq === footprintReqSeqRef.current) {
        setFootprintLoading(false);
      }
    }
  };

  const handleSwitchLeftoversMode = (mode: LeftoversViewMode) => {
    setLeftoversMode(mode);
    setSelectedLeftoverPaths(new Set());
    if (mode === "footprint" && leftoverReport === null && !leftoverScanning) {
      void handleScanLeftovers();
    }
  };

  const visibleLeftoverItems = useMemo(() => {
    if (leftoversMode === "orphaned") {
      return leftoverReport?.orphaned_items ?? [];
    }
    return footprintReport?.data_items ?? [];
  }, [leftoversMode, leftoverReport, footprintReport]);

  const filteredInstalledApps = useMemo(() => {
    const apps = leftoverReport?.installed_apps ?? [];
    const q = appSearch.trim().toLowerCase();
    if (!q) {
      return apps;
    }
    return apps.filter(
      (app) =>
        app.display_name.toLowerCase().includes(q) ||
        (app.publisher?.toLowerCase().includes(q) ?? false),
    );
  }, [leftoverReport, appSearch]);

  const selectedLeftoverList = useMemo(
    () =>
      visibleLeftoverItems.filter((item) =>
        selectedLeftoverPaths.has(item.path),
      ),
    [visibleLeftoverItems, selectedLeftoverPaths],
  );

  const selectedLeftoverBytes = useMemo(
    () => selectedLeftoverList.reduce((sum, item) => sum + item.size_bytes, 0),
    [selectedLeftoverList],
  );

  const handleToggleLeftoverPath = (path: string) => {
    setSelectedLeftoverPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) {
        next.delete(path);
      } else {
        next.add(path);
      }
      return next;
    });
  };

  const executeLeftoverCleanup = async (
    paths: string[],
    mode: CleanupActionMode,
  ) => {
    if (paths.length === 0) {
      return;
    }
    setLeftoverBusy(true);
    setLeftoverError(null);
    try {
      const summary = await kraitApi.cleanLeftoverItems(paths, mode);
      setLeftoverSummary({ summary, mode });
      setSelectedLeftoverPaths(new Set());
      if (summary.skipped_count === 0) {
        const cleanedSet = new Set(paths);
        setLeftoverReport((prev) => {
          if (!prev) {
            return prev;
          }
          const remaining = prev.orphaned_items.filter(
            (item) => !cleanedSet.has(item.path),
          );
          return {
            ...prev,
            orphaned_items: remaining,
            total_orphaned_bytes: remaining.reduce(
              (sum, item) => sum + item.size_bytes,
              0,
            ),
          };
        });
        setFootprintReport((prev) => {
          if (!prev) {
            return prev;
          }
          const remaining = prev.data_items.filter(
            (item) => !cleanedSet.has(item.path),
          );
          return {
            ...prev,
            data_items: remaining,
            total_bytes: remaining.reduce(
              (sum, item) => sum + item.size_bytes,
              0,
            ),
          };
        });
      } else if (summary.removed_count > 0) {
        // Partial skip: refresh the active leftovers view in place without clearing
        // leftoverSummary so removed items disappear while skipped items remain visible.
        if (leftoversMode === "orphaned") {
          try {
            const refreshed = await kraitApi.scanOrphanedLeftovers();
            if (mountedRef.current) {
              setLeftoverReport(refreshed);
            }
          } catch (refreshErr) {
            if (mountedRef.current) {
              setLeftoverError(
                t("leftovers.scan_failed", {
                  detail: formatErrorDetail(refreshErr, t("error.unknown")),
                }),
              );
            }
          }
        } else if (selectedAppId) {
          const seq = ++footprintReqSeqRef.current;
          try {
            const refreshed = await kraitApi.inspectAppFootprint(selectedAppId);
            if (mountedRef.current && seq === footprintReqSeqRef.current) {
              setFootprintReport(refreshed);
            }
          } catch (refreshErr) {
            if (mountedRef.current && seq === footprintReqSeqRef.current) {
              setLeftoverError(
                t("leftovers.footprint_failed", {
                  detail: formatErrorDetail(refreshErr, t("error.unknown")),
                }),
              );
            }
          }
        }
      }
    } catch (err) {
      setLeftoverError(
        t("leftovers.cleanup_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setLeftoverBusy(false);
    }
  };

  const handleConfirmPermanent = async () => {
    if (!pendingPermanent) {
      return;
    }
    const { kind, paths } = pendingPermanent;
    setPendingPermanent(null);
    if (kind === "leftovers") {
      await executeLeftoverCleanup(paths, "Permanent");
    } else {
      await executeCleanup(kind, paths, "Permanent");
    }
  };

  const tabs: ReadonlyArray<{
    id: StorageTab;
    labelKey: string;
    Icon: typeof Sparkles;
  }> = [
    { id: "caches", labelKey: "storage.tab_caches", Icon: Sparkles },
    { id: "stale", labelKey: "storage.tab_stale", Icon: HardDrive },
    { id: "duplicates", labelKey: "storage.tab_duplicates", Icon: Copy },
    { id: "leftovers", labelKey: "storage.tab_leftovers", Icon: Package },
  ];

  const staleFilterOptions: ReadonlyArray<{
    value: StaleFilter;
    labelKey: string;
  }> = [
    { value: "all", labelKey: "storage.stale_category_all" },
    {
      value: "OldInstallerOrArchive",
      labelKey: "storage.stale_installers",
    },
    { value: "LargeUntouched", labelKey: "storage.stale_large" },
    { value: "AbandonedBuildDir", labelKey: "storage.stale_build_dirs" },
  ];

  return (
    <div className="space-y-6">
      <div
        role="tablist"
        aria-label={t("storage.tabs_aria")}
        className="inline-flex flex-wrap gap-1 rounded-xl border border-slate-200 bg-white p-1 shadow-sm dark:border-slate-800 dark:bg-slate-900"
      >
        {tabs.map(({ id, labelKey, Icon }) => {
          const isSelected = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={isSelected}
              onClick={() => setActiveTab(id)}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition-colors ${
                isSelected
                  ? "bg-brand-50 text-brand-800 dark:bg-brand-900/40 dark:text-brand-100"
                  : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
              }`}
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
              {t(labelKey)}
            </button>
          );
        })}
      </div>

      {/* Safe Caches tab */}
      {activeTab === "caches" ? (
        <section role="tabpanel" className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white px-5 py-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <p className="text-sm text-slate-600 dark:text-slate-300">
              {t("storage.preview_first")}
            </p>
            <button
              type="button"
              disabled={cachesLoading || cachesCleaning}
              onClick={() => void loadCachePreviews()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${cachesLoading ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {t("storage.safe_caches_refresh")}
            </button>
          </div>

          {cachesError ? (
            <div
              role="alert"
              className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {cachesError}
            </div>
          ) : null}

          {cacheSummary ? (
            <CleanupSummaryCard
              summary={cacheSummary.summary}
              mode={cacheSummary.mode}
              onDismiss={() => setCacheSummary(null)}
            />
          ) : null}

          {cachesLoading && caches.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
              {t("storage.safe_caches_loading")}
            </div>
          ) : caches.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
              {t("storage.safe_caches_empty")}
            </div>
          ) : (
            <div className="space-y-4">
              {regularCaches.map((item) => {
                const label = formatLocalizedText(item.label);
                const checked = selectedCacheIds.has(item.id);
                const expanded = expandedSamples.has(item.id);
                return (
                  <div
                    key={item.id}
                    className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900"
                  >
                    <div className="flex items-start gap-3.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={cachesCleaning}
                        aria-label={t("storage.cache_select_aria", { label })}
                        onChange={() => handleToggleCache(item.id)}
                        className="mt-1 h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-600 dark:border-slate-600 dark:bg-slate-800"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-slate-900 dark:text-white">
                              {label}
                            </span>
                            <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-xs font-medium text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">
                              {t("storage.safe_badge")}
                            </span>
                          </div>
                          <div className="flex items-center gap-3 text-xs tabular-nums">
                            <span className="text-slate-500 dark:text-slate-400">
                              {t("storage.file_count", {
                                count: String(item.file_count),
                              })}
                            </span>
                            <span className="font-semibold text-slate-900 dark:text-white">
                              {formatBytes(item.total_bytes)}
                            </span>
                          </div>
                        </div>
                        <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                          {formatLocalizedText(item.description)}
                        </p>

                        {item.sample_paths.length > 0 ? (
                          <div className="mt-3">
                            <button
                              type="button"
                              onClick={() => handleToggleSamples(item.id)}
                              className="inline-flex items-center gap-1 text-xs font-medium text-brand-700 hover:underline dark:text-brand-300"
                            >
                              {expanded ? (
                                <>
                                  <ChevronUp
                                    className="h-3.5 w-3.5"
                                    aria-hidden="true"
                                  />
                                  {t("storage.sample_paths_hide")}
                                </>
                              ) : (
                                <>
                                  <ChevronDown
                                    className="h-3.5 w-3.5"
                                    aria-hidden="true"
                                  />
                                  {t("storage.sample_paths_show", {
                                    count: String(item.sample_paths.length),
                                  })}
                                </>
                              )}
                            </button>
                            {expanded ? (
                              <ul className="mt-2 space-y-1 rounded-lg bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-600 dark:bg-slate-800/70 dark:text-slate-300">
                                {item.sample_paths.map((sample) => (
                                  <li key={sample} className="truncate">
                                    {sample}
                                  </li>
                                ))}
                              </ul>
                            ) : null}
                          </div>
                        ) : null}
                      </div>
                    </div>
                  </div>
                );
              })}

              {dockerCaches.length > 0 ? (
                <div className="rounded-2xl border border-amber-200 bg-amber-50/70 p-5 dark:border-amber-900/60 dark:bg-amber-950/30">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-semibold text-amber-950 dark:text-amber-100">
                        {t("storage.docker_section_title")}
                      </h3>
                      <span className="rounded-full bg-amber-200/80 px-2 py-0.5 text-xs font-medium text-amber-950 dark:bg-amber-900/70 dark:text-amber-200">
                        {t("storage.review_badge")}
                      </span>
                    </div>
                    {dockerCaches.length > 1 ? (
                      <span className="text-xs font-semibold tabular-nums text-amber-950 dark:text-amber-100">
                        {formatBytes(
                          dockerCaches.reduce(
                            (sum, item) => sum + item.total_bytes,
                            0,
                          ),
                        )}
                      </span>
                    ) : null}
                  </div>
                  <p className="mt-1 text-xs text-amber-900/90 dark:text-amber-200/90">
                    {t("storage.docker_section_note")}
                  </p>
                  <ul className="mt-3 space-y-2 rounded-xl border border-amber-200/70 bg-white/60 p-3 dark:border-amber-900/50 dark:bg-slate-900/40">
                    {dockerCaches.map((item) => (
                      <li
                        key={item.id}
                        className="flex flex-wrap items-start justify-between gap-2"
                      >
                        <div className="min-w-0 flex-1">
                          <p className="text-xs font-semibold text-amber-950 dark:text-amber-100">
                            {formatLocalizedText(item.label)}
                          </p>
                          <p className="mt-0.5 text-xs leading-relaxed text-amber-900/90 dark:text-amber-200/85">
                            {formatLocalizedText(item.description)}
                          </p>
                        </div>
                        <span className="shrink-0 text-xs font-semibold tabular-nums text-amber-950 dark:text-amber-100">
                          {formatBytes(item.total_bytes)}
                        </span>
                      </li>
                    ))}
                  </ul>
                  <label className="mt-3 flex cursor-pointer items-start gap-2.5 text-xs font-medium text-amber-950 dark:text-amber-100">
                    <input
                      type="checkbox"
                      checked={includeDockerPrune}
                      disabled={cachesCleaning}
                      onChange={(event) =>
                        setIncludeDockerPrune(event.target.checked)
                      }
                      className="mt-0.5 h-4 w-4 rounded border-amber-400 text-amber-700 focus:ring-amber-600 dark:border-amber-700 dark:bg-slate-900"
                    />
                    <span>{t("storage.docker_prune_checkbox")}</span>
                  </label>
                </div>
              ) : null}

              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={
                    cachesCleaning ||
                    (selectedRegularCacheIds.length === 0 &&
                      !(includeDockerPrune && dockerCaches.length > 0))
                  }
                  onClick={() => void handleApplySafeCaches()}
                  className="rounded-lg bg-brand-700 px-5 py-2.5 text-sm font-medium text-white shadow-sm transition-colors hover:bg-brand-800 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  {cachesCleaning
                    ? t("storage.cleaning")
                    : t("storage.clean_selected")}
                </button>
              </div>
            </div>
          )}
        </section>
      ) : null}

      {/* Stale & Large Files tab */}
      {activeTab === "stale" ? (
        <section role="tabpanel" className="space-y-5">
          <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <FolderSelector
              roots={staleRoots}
              disabled={diskScanning || staleBusy}
              onAddRoot={(path) =>
                setStaleRoots((prev) => addUniquePath(prev, path))
              }
              onRemoveRoot={(path) =>
                setStaleRoots((prev) => prev.filter((item) => item !== path))
              }
              onPickDirectory={handlePickStaleDir}
            />

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={diskScanning || staleRoots.length === 0}
                onClick={() => void handleStartDiskScan()}
                className="inline-flex items-center gap-2 rounded-lg bg-brand-700 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-brand-800 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Search className="h-4 w-4" aria-hidden="true" />
                {diskScanning ? t("storage.scanning") : t("storage.scan")}
              </button>
              {diskScanning ? (
                <button
                  type="button"
                  onClick={() => void kraitApi.cancelDiskScan()}
                  className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                >
                  {t("storage.cancel_scan")}
                </button>
              ) : null}
              {diskScanning && diskProgress ? (
                <span className="text-xs tabular-nums text-slate-600 dark:text-slate-300">
                  {t("storage.scan_progress", {
                    files: String(diskProgress.scannedFiles),
                    size: formatBytes(diskProgress.scannedBytes),
                  })}
                </span>
              ) : null}
            </div>
          </div>

          {staleError ? (
            <div
              role="alert"
              className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {staleError}
            </div>
          ) : null}

          {staleNotice ? (
            <div
              role="status"
              className="rounded-xl border border-brand-200 bg-brand-50 px-4 py-3 text-xs text-brand-900 dark:border-brand-800/70 dark:bg-brand-900/25 dark:text-brand-100"
            >
              {staleNotice}
            </div>
          ) : null}

          {staleSummary ? (
            <CleanupSummaryCard
              summary={staleSummary.summary}
              mode={staleSummary.mode}
              onDismiss={() => setStaleSummary(null)}
            />
          ) : null}

          {diskReport ? (
            <>
              {diskReport.cancelled ? (
                <div
                  role="status"
                  className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
                >
                  {t("storage.scan_cancelled")}
                </div>
              ) : null}

              {diskReport.skipped_entries > 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {t("storage.scan_skipped", {
                    count: String(diskReport.skipped_entries),
                  })}
                </p>
              ) : null}

              <DiskMap root={diskReport.root_tree} />

              <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <p className="text-sm font-medium text-slate-900 dark:text-white">
                      {t("storage.stale_hint")}
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      {t("storage.mtime_note")}
                    </p>
                  </div>

                  <div
                    role="group"
                    aria-label={t("storage.stale_filters_aria")}
                    className="flex flex-wrap gap-1.5"
                  >
                    {staleFilterOptions.map((option) => {
                      const active = staleFilter === option.value;
                      return (
                        <button
                          key={option.value}
                          type="button"
                          onClick={() => setStaleFilter(option.value)}
                          className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                            active
                              ? "bg-brand-700 text-white"
                              : "bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
                          }`}
                        >
                          {t(option.labelKey)}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {filteredStaleItems.length === 0 ? (
                  <p className="rounded-xl bg-slate-50 px-4 py-3 text-sm text-slate-500 dark:bg-slate-800/50 dark:text-slate-400">
                    {t("storage.stale_empty")}
                  </p>
                ) : (
                  <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                    {filteredStaleItems.map((item) => {
                      const checked = selectedStalePaths.has(item.path);
                      const modified = formatDate(
                        item.modified_unix_secs,
                        i18n.language,
                      );
                      return (
                        <li
                          key={item.path}
                          className="flex flex-col gap-3 py-3.5 sm:flex-row sm:items-start sm:justify-between"
                        >
                          <div className="flex min-w-0 items-start gap-3">
                            <input
                              type="checkbox"
                              checked={checked}
                              disabled={staleBusy}
                              aria-label={t("storage.stale_select_aria", {
                                path: item.path,
                              })}
                              onChange={() => handleToggleStalePath(item.path)}
                              className="mt-1 h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-600 dark:border-slate-600 dark:bg-slate-800"
                            />
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                                  {item.name}
                                </span>
                                <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                                  {t(STALE_CATEGORY_LABEL_KEY[item.category])}
                                </span>
                                {item.is_dir ? (
                                  <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:bg-amber-950/60 dark:text-amber-300">
                                    {t("storage.stale_directory_badge")}
                                  </span>
                                ) : null}
                              </div>
                              <p className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                {item.path}
                              </p>
                              <div className="mt-1 flex flex-wrap items-center gap-3 text-xs tabular-nums text-slate-600 dark:text-slate-300">
                                <span className="font-semibold">
                                  {formatBytes(item.size_bytes)}
                                </span>
                                {modified ? (
                                  <span>
                                    {t("storage.stale_modified", {
                                      date: modified,
                                    })}
                                  </span>
                                ) : null}
                              </div>
                            </div>
                          </div>

                          <div className="flex shrink-0 items-center gap-1.5 pl-7 sm:pl-0">
                            <button
                              type="button"
                              onClick={() =>
                                void handleRevealPath(item.path, setStaleError)
                              }
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                            >
                              <ExternalLink
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              {t("storage.reveal_in_folder")}
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleAddExclusion(item.path)}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                            >
                              <ShieldBan
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              {t("storage.add_exclusion")}
                            </button>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>

              <SelectionBar
                selectedCount={selectedStaleList.length}
                selectedBytes={selectedStaleBytes}
                busy={staleBusy}
                onClearSelection={() => setSelectedStalePaths(new Set())}
                onMoveToTrash={() =>
                  void executeCleanup(
                    "stale",
                    selectedStaleList.map((item) => item.path),
                    "Trash",
                  )
                }
                onDeletePermanently={() =>
                  setPendingPermanent({
                    kind: "stale",
                    paths: selectedStaleList.map((item) => item.path),
                    totalBytes: selectedStaleBytes,
                  })
                }
              />
            </>
          ) : null}
        </section>
      ) : null}

      {/* Duplicates tab */}
      {activeTab === "duplicates" ? (
        <section role="tabpanel" className="space-y-5">
          <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <FolderSelector
              roots={dupRoots}
              disabled={dupScanning || dupBusy}
              onAddRoot={(path) =>
                setDupRoots((prev) => addUniquePath(prev, path))
              }
              onRemoveRoot={(path) =>
                setDupRoots((prev) => prev.filter((item) => item !== path))
              }
              onPickDirectory={handlePickDupDir}
            />

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={dupScanning || dupRoots.length === 0}
                onClick={() => void handleStartDuplicateScan()}
                className="inline-flex items-center gap-2 rounded-lg bg-brand-700 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-brand-800 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Search className="h-4 w-4" aria-hidden="true" />
                {dupScanning ? t("storage.scanning") : t("storage.scan")}
              </button>
              {dupScanning ? (
                <button
                  type="button"
                  onClick={() => void kraitApi.cancelDuplicateScan()}
                  className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                >
                  {t("storage.cancel_scan")}
                </button>
              ) : null}
              {dupScanning && dupProgress ? (
                <span className="text-xs tabular-nums text-slate-600 dark:text-slate-300">
                  {t("storage.scan_progress", {
                    files: String(dupProgress.scannedFiles),
                    size: formatBytes(dupProgress.scannedBytes),
                  })}
                </span>
              ) : null}
            </div>
          </div>

          {dupError ? (
            <div
              role="alert"
              className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {dupError}
            </div>
          ) : null}

          {dupSummary ? (
            <CleanupSummaryCard
              summary={dupSummary.summary}
              mode={dupSummary.mode}
              onDismiss={() => setDupSummary(null)}
            />
          ) : null}

          {dupRescanRequired ? (
            <div
              role="status"
              className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {t("storage.duplicates_rescan_required")}
            </div>
          ) : null}

          {dupGroups !== null ? (
            dupGroups.length === 0 ? (
              <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
                {t("storage.duplicates_empty")}
              </div>
            ) : (
              <>
                <p className="text-xs text-slate-600 dark:text-slate-300">
                  {t("storage.duplicates_hint")}
                </p>

                <div className="space-y-4">
                  {dupGroups.map((group) => {
                    const recoverable =
                      group.size_bytes * Math.max(0, group.files.length - 1);
                    const selectedInGroup = group.files.filter((file) =>
                      selectedDupPaths.has(file.path),
                    ).length;

                    return (
                      <div
                        key={group.hash}
                        className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3 dark:border-slate-800">
                          <div>
                            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                              {t("storage.duplicates_group_title", {
                                count: String(group.files.length),
                              })}
                            </h3>
                            <p className="mt-0.5 text-xs tabular-nums text-slate-500 dark:text-slate-400">
                              {`${t("storage.duplicates_each", {
                                size: formatBytes(group.size_bytes),
                              })} · ${t("storage.duplicates_recoverable", {
                                size: formatBytes(recoverable),
                              })}`}
                            </p>
                          </div>

                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              disabled={dupBusy}
                              onClick={() =>
                                applyDuplicateStrategy(group, "oldest")
                              }
                              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                            >
                              {t("storage.keep_oldest")}
                            </button>
                            <button
                              type="button"
                              disabled={dupBusy}
                              onClick={() =>
                                applyDuplicateStrategy(group, "newest")
                              }
                              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                            >
                              {t("storage.keep_newest")}
                            </button>
                          </div>
                        </div>

                        <ul className="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
                          {group.files.map((file) => {
                            const isChecked = selectedDupPaths.has(file.path);
                            const isLastUnchecked =
                              !isChecked &&
                              selectedInGroup >= group.files.length - 1;
                            const modified = formatDate(
                              file.modified_unix_secs,
                              i18n.language,
                            );

                            return (
                              <li
                                key={file.path}
                                className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between"
                              >
                                <div className="flex min-w-0 items-start gap-3">
                                  <input
                                    type="checkbox"
                                    checked={isChecked}
                                    disabled={dupBusy || isLastUnchecked}
                                    title={
                                      isLastUnchecked
                                        ? t("storage.duplicates_keep_guard")
                                        : undefined
                                    }
                                    aria-label={t(
                                      "storage.duplicates_select_aria",
                                      { path: file.path },
                                    )}
                                    onChange={() =>
                                      handleToggleDuplicatePath(
                                        group,
                                        file.path,
                                      )
                                    }
                                    className="mt-1 h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-600 disabled:cursor-not-allowed disabled:opacity-45 dark:border-slate-600 dark:bg-slate-800"
                                  />
                                  <div className="min-w-0">
                                    <div className="flex flex-wrap items-center gap-2">
                                      <span className="truncate font-mono text-xs text-slate-800 dark:text-slate-100">
                                        {file.path}
                                      </span>
                                      {!isChecked ? (
                                        <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-medium text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">
                                          {t("storage.duplicates_kept_badge")}
                                        </span>
                                      ) : null}
                                    </div>
                                    {modified ? (
                                      <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                                        {t("storage.stale_modified", {
                                          date: modified,
                                        })}
                                      </p>
                                    ) : null}
                                  </div>
                                </div>

                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleRevealPath(
                                      file.path,
                                      setDupError,
                                    )
                                  }
                                  className="inline-flex shrink-0 items-center gap-1 self-start rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 sm:self-center dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                                >
                                  <ExternalLink
                                    className="h-3.5 w-3.5"
                                    aria-hidden="true"
                                  />
                                  {t("storage.reveal_in_folder")}
                                </button>
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    );
                  })}
                </div>

                <SelectionBar
                  selectedCount={selectedDupPathsOrdered.length}
                  selectedBytes={selectedDupBytes}
                  busy={dupBusy}
                  onClearSelection={() => setSelectedDupPaths(new Set())}
                  onMoveToTrash={() =>
                    void executeCleanup(
                      "duplicates",
                      selectedDupPathsOrdered,
                      "Trash",
                    )
                  }
                  onDeletePermanently={() =>
                    setPendingPermanent({
                      kind: "duplicates",
                      paths: selectedDupPathsOrdered,
                      totalBytes: selectedDupBytes,
                    })
                  }
                />
              </>
            )
          ) : null}
        </section>
      ) : null}

      {/* App Leftovers (Clean Uninstaller) tab */}
      {activeTab === "leftovers" ? (
        <section role="tabpanel" className="space-y-5">
          <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  {t("leftovers.title")}
                </h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                  {t("leftovers.subtitle")}
                </p>
              </div>
              <button
                type="button"
                disabled={leftoverScanning || leftoverBusy}
                onClick={() => void handleScanLeftovers()}
                className="inline-flex items-center gap-2 rounded-lg bg-brand-700 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-brand-800 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Search className="h-4 w-4" aria-hidden="true" />
                {leftoverScanning
                  ? t("leftovers.scanning")
                  : t("leftovers.scan_button")}
              </button>
            </div>

            <p className="rounded-xl border border-brand-200 bg-brand-50/70 px-3.5 py-2.5 text-xs text-brand-950 dark:border-brand-900/60 dark:bg-brand-950/30 dark:text-brand-100">
              {t("leftovers.safety_note")}
            </p>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => handleSwitchLeftoversMode("orphaned")}
                className={`rounded-full px-3.5 py-1.5 text-xs font-medium transition-colors ${
                  leftoversMode === "orphaned"
                    ? "bg-brand-700 text-white"
                    : "bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
                }`}
              >
                {t("leftovers.orphaned_title")}
              </button>
              <button
                type="button"
                onClick={() => handleSwitchLeftoversMode("footprint")}
                className={`rounded-full px-3.5 py-1.5 text-xs font-medium transition-colors ${
                  leftoversMode === "footprint"
                    ? "bg-brand-700 text-white"
                    : "bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
                }`}
              >
                {t("leftovers.footprint_title")}
              </button>
            </div>
          </div>

          {leftoverError ? (
            <div
              role="alert"
              className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {leftoverError}
            </div>
          ) : null}

          {leftoverSummary ? (
            <CleanupSummaryCard
              summary={leftoverSummary.summary}
              mode={leftoverSummary.mode}
              onDismiss={() => setLeftoverSummary(null)}
            />
          ) : null}

          {leftoversMode === "orphaned" ? (
            leftoverReport ? (
              <>
                {leftoverReport.warnings.length > 0 ? (
                  <div className="space-y-1 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100">
                    {leftoverReport.warnings.map((warning, idx) => (
                      <p key={`${warning.key}-${idx}`}>
                        {formatLocalizedText(warning)}
                      </p>
                    ))}
                  </div>
                ) : null}

                <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                      {t("leftovers.orphaned_title")}
                    </h3>
                    <span className="text-xs font-medium tabular-nums text-slate-600 dark:text-slate-300">
                      {t("leftovers.orphaned_total", {
                        count: String(leftoverReport.orphaned_items.length),
                        size: formatBytes(leftoverReport.total_orphaned_bytes),
                      })}
                    </span>
                  </div>

                  {leftoverReport.orphaned_items.length === 0 ? (
                    <p className="rounded-xl bg-slate-50 px-4 py-3 text-sm text-slate-600 dark:bg-slate-800/60 dark:text-slate-300">
                      {t("leftovers.orphaned_empty")}
                    </p>
                  ) : (
                    <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                      {leftoverReport.orphaned_items.map((item) => {
                        const checked = selectedLeftoverPaths.has(item.path);
                        return (
                          <li
                            key={item.id}
                            className="flex flex-col gap-3 py-3.5 sm:flex-row sm:items-start sm:justify-between"
                          >
                            <div className="flex min-w-0 items-start gap-3">
                              <input
                                type="checkbox"
                                checked={checked}
                                disabled={leftoverBusy}
                                aria-label={t("leftovers.select_aria", {
                                  path: item.path,
                                })}
                                onChange={() =>
                                  handleToggleLeftoverPath(item.path)
                                }
                                className="mt-1 h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-600 dark:border-slate-600 dark:bg-slate-800"
                              />
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                                    {item.app_name}
                                  </span>
                                  <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                                    {t(LEFTOVER_KIND_LABEL_KEY[item.kind])}
                                  </span>
                                  <span className="text-xs font-semibold tabular-nums text-slate-800 dark:text-slate-200">
                                    {formatBytes(item.size_bytes)}
                                  </span>
                                </div>
                                <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                                  {formatLocalizedText(item.summary)}
                                </p>
                                <p className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                  {item.path}
                                </p>
                              </div>
                            </div>

                            <button
                              type="button"
                              onClick={() =>
                                void handleRevealPath(
                                  item.path,
                                  setLeftoverError,
                                )
                              }
                              className="inline-flex shrink-0 items-center gap-1 self-start rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                            >
                              <ExternalLink
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              {t("storage.reveal_in_folder")}
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>

                <SelectionBar
                  selectedCount={selectedLeftoverList.length}
                  selectedBytes={selectedLeftoverBytes}
                  busy={leftoverBusy}
                  onClearSelection={() => setSelectedLeftoverPaths(new Set())}
                  onMoveToTrash={() =>
                    void executeLeftoverCleanup(
                      selectedLeftoverList.map((item) => item.path),
                      "Trash",
                    )
                  }
                  onDeletePermanently={() =>
                    setPendingPermanent({
                      kind: "leftovers",
                      paths: selectedLeftoverList.map((item) => item.path),
                      totalBytes: selectedLeftoverBytes,
                    })
                  }
                />
              </>
            ) : null
          ) : (
            <div className="space-y-4">
              <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
                <label
                  htmlFor="krait-footprint-select"
                  className="block text-sm font-medium text-slate-800 dark:text-slate-100"
                >
                  {t("leftovers.footprint_select_label")}
                </label>
                <div className="flex flex-wrap gap-2">
                  <input
                    type="search"
                    value={appSearch}
                    placeholder={t("leftovers.footprint_select_placeholder")}
                    onChange={(event) => setAppSearch(event.target.value)}
                    className="min-w-[200px] flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                  />
                  <select
                    id="krait-footprint-select"
                    value={selectedAppId}
                    disabled={footprintLoading || leftoverScanning}
                    onChange={(event) =>
                      void handleSelectFootprintApp(event.target.value)
                    }
                    className="min-w-[240px] flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                  >
                    <option value="">
                      {t("leftovers.footprint_select_placeholder")}
                    </option>
                    {filteredInstalledApps.map((app) => (
                      <option key={app.id} value={app.id}>
                        {app.publisher
                          ? `${app.display_name} (${app.publisher})`
                          : app.display_name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {footprintLoading ? (
                <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
                  {t("leftovers.footprint_loading")}
                </div>
              ) : footprintReport ? (
                <>
                  <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                        {footprintReport.app.display_name}
                      </h3>
                      <span className="text-xs font-semibold tabular-nums text-slate-700 dark:text-slate-200">
                        {t("leftovers.footprint_total", {
                          size: formatBytes(footprintReport.total_bytes),
                        })}
                      </span>
                    </div>

                    {footprintReport.data_items.length === 0 &&
                    footprintReport.startup_entries.length === 0 ? (
                      <p className="rounded-xl bg-slate-50 px-4 py-3 text-sm text-slate-600 dark:bg-slate-800/60 dark:text-slate-300">
                        {t("leftovers.footprint_empty", {
                          app: footprintReport.app.display_name,
                        })}
                      </p>
                    ) : (
                      <>
                        {footprintReport.data_items.length > 0 ? (
                          <div className="space-y-2">
                            <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                              {t("leftovers.footprint_data_heading", {
                                count: String(
                                  footprintReport.data_items.length,
                                ),
                              })}
                            </h4>
                            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                              {footprintReport.data_items.map((item) => {
                                const checked = selectedLeftoverPaths.has(
                                  item.path,
                                );
                                return (
                                  <li
                                    key={item.id}
                                    className="flex flex-col gap-3 py-3 sm:flex-row sm:items-start sm:justify-between"
                                  >
                                    <div className="flex min-w-0 items-start gap-3">
                                      <input
                                        type="checkbox"
                                        checked={checked}
                                        disabled={leftoverBusy}
                                        aria-label={t("leftovers.select_aria", {
                                          path: item.path,
                                        })}
                                        onChange={() =>
                                          handleToggleLeftoverPath(item.path)
                                        }
                                        className="mt-1 h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-600 dark:border-slate-600 dark:bg-slate-800"
                                      />
                                      <div className="min-w-0">
                                        <div className="flex flex-wrap items-center gap-2">
                                          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                                            {t(
                                              LEFTOVER_KIND_LABEL_KEY[
                                                item.kind
                                              ],
                                            )}
                                          </span>
                                          <span className="text-xs font-semibold tabular-nums text-slate-800 dark:text-slate-200">
                                            {formatBytes(item.size_bytes)}
                                          </span>
                                        </div>
                                        <p className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                          {item.path}
                                        </p>
                                      </div>
                                    </div>
                                    <button
                                      type="button"
                                      onClick={() =>
                                        void handleRevealPath(
                                          item.path,
                                          setLeftoverError,
                                        )
                                      }
                                      className="inline-flex shrink-0 items-center gap-1 self-start rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                                    >
                                      <ExternalLink
                                        className="h-3.5 w-3.5"
                                        aria-hidden="true"
                                      />
                                      {t("storage.reveal_in_folder")}
                                    </button>
                                  </li>
                                );
                              })}
                            </ul>
                          </div>
                        ) : null}

                        {footprintReport.startup_entries.length > 0 ? (
                          <div className="space-y-2 border-t border-slate-100 pt-3 dark:border-slate-800">
                            <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                              {t("leftovers.footprint_startup_heading", {
                                count: String(
                                  footprintReport.startup_entries.length,
                                ),
                              })}
                            </h4>
                            <ul className="space-y-1.5">
                              {footprintReport.startup_entries.map((entry) => (
                                <li
                                  key={entry.id}
                                  className="rounded-lg bg-slate-50 px-3 py-2 text-xs dark:bg-slate-800/60"
                                >
                                  <div className="font-semibold text-slate-800 dark:text-slate-100">
                                    {entry.name}
                                  </div>
                                  <div className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                    {entry.source_location} · {entry.command}
                                  </div>
                                </li>
                              ))}
                            </ul>
                          </div>
                        ) : null}
                      </>
                    )}
                  </div>

                  {footprintReport.data_items.length > 0 ? (
                    <SelectionBar
                      selectedCount={selectedLeftoverList.length}
                      selectedBytes={selectedLeftoverBytes}
                      busy={leftoverBusy}
                      onClearSelection={() =>
                        setSelectedLeftoverPaths(new Set())
                      }
                      onMoveToTrash={() =>
                        void executeLeftoverCleanup(
                          selectedLeftoverList.map((item) => item.path),
                          "Trash",
                        )
                      }
                      onDeletePermanently={() =>
                        setPendingPermanent({
                          kind: "leftovers",
                          paths: selectedLeftoverList.map((item) => item.path),
                          totalBytes: selectedLeftoverBytes,
                        })
                      }
                    />
                  ) : null}
                </>
              ) : null}
            </div>
          )}
        </section>
      ) : null}

      <ConfirmModal
        open={pendingPermanent !== null}
        tone="danger"
        title={t("storage.confirm_permanent_title")}
        body={
          pendingPermanent
            ? t("storage.confirm_permanent_body", {
                count: String(pendingPermanent.paths.length),
                size: formatBytes(pendingPermanent.totalBytes),
              })
            : ""
        }
        confirmLabel={t("storage.delete_permanently")}
        cancelLabel={t("common.cancel")}
        onConfirm={() => void handleConfirmPermanent()}
        onCancel={() => setPendingPermanent(null)}
      />
    </div>
  );
}
