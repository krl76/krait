import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";

import type {
  AppDataInfo,
  AppSettings,
  CachePreview,
  CleanupActionMode,
  CleanupHistoryEntry,
  CleanupSummary,
  DiskScanReport,
  DuplicateGroup,
  FrozenExitPayload,
  HardwareHealthReport,
  OverviewSummary,
  ProcessControlAction,
  ProcessSnapshot,
  ScanProgressPayload,
  StartupEntry,
} from "../types/krait";

export const kraitApi = {
  getOverviewSummary: (): Promise<OverviewSummary> =>
    invoke<OverviewSummary>("get_overview_summary"),

  previewSafeCaches: (): Promise<CachePreview[]> =>
    invoke<CachePreview[]>("preview_safe_caches"),

  applySafeCaches: (
    selectedIds: string[],
    includeDockerPrune: boolean,
  ): Promise<CleanupSummary> =>
    invoke<CleanupSummary>("apply_safe_caches", {
      selectedIds,
      includeDockerPrune,
    }),

  startDiskScan: (
    roots: string[],
    staleDays?: number,
    largeMinMb?: number,
  ): Promise<DiskScanReport> =>
    invoke<DiskScanReport>("start_disk_scan", {
      roots,
      staleDays: staleDays ?? null,
      largeMinMb: largeMinMb ?? null,
    }),

  cancelDiskScan: (): Promise<void> => invoke<void>("cancel_disk_scan"),

  startDuplicateScan: (
    roots: string[],
    minMb?: number,
  ): Promise<DuplicateGroup[]> =>
    invoke<DuplicateGroup[]>("start_duplicate_scan", {
      roots,
      minMb: minMb ?? null,
    }),

  cancelDuplicateScan: (): Promise<void> => invoke<void>("cancel_duplicate_scan"),

  executeUserFileCleanup: (
    paths: string[],
    mode: CleanupActionMode,
    kind: string,
  ): Promise<CleanupSummary> =>
    invoke<CleanupSummary>("execute_user_file_cleanup", {
      paths,
      mode,
      kind,
    }),

  sampleProcesses: (): Promise<ProcessSnapshot> =>
    invoke<ProcessSnapshot>("sample_processes"),

  controlProcess: (
    pid: number,
    name: string,
    action: ProcessControlAction,
    allowElevation: boolean,
  ): Promise<void> =>
    invoke<void>("control_process", {
      pid,
      name,
      action,
      allowElevation,
    }),

  listFrozenPids: (): Promise<number[]> => invoke<number[]>("list_frozen_pids"),

  unfreezeAllProcesses: (allowElevation: boolean): Promise<number[]> =>
    invoke<number[]>("unfreeze_all_processes", { allowElevation }),

  revealPath: (path: string): Promise<void> =>
    invoke<void>("reveal_path", { path }),

  listStartupEntries: (): Promise<StartupEntry[]> =>
    invoke<StartupEntry[]>("list_startup_entries"),

  toggleStartupEntry: (
    entry: StartupEntry,
    enabled: boolean,
    allowElevation: boolean,
  ): Promise<StartupEntry> =>
    invoke<StartupEntry>("toggle_startup_entry", {
      entry,
      enabled,
      allowElevation,
    }),

  getHardwareHealth: (
    includeSmart: boolean,
    allowElevation: boolean,
  ): Promise<HardwareHealthReport> =>
    invoke<HardwareHealthReport>("get_hardware_health", {
      includeSmart,
      allowElevation,
    }),

  getMacosFdaStatus: (): Promise<boolean | null> =>
    invoke<boolean | null>("get_macos_fda_status"),

  openMacosFdaSettings: (): Promise<void> =>
    invoke<void>("open_macos_fda_settings"),

  getSettings: (): Promise<AppSettings> => invoke<AppSettings>("get_settings"),

  saveSettings: (settings: AppSettings): Promise<void> =>
    invoke<void>("save_settings", { settings }),

  listExclusions: (): Promise<string[]> => invoke<string[]>("list_exclusions"),

  addExclusion: (path: string): Promise<void> =>
    invoke<void>("add_exclusion", { path }),

  removeExclusion: (path: string): Promise<void> =>
    invoke<void>("remove_exclusion", { path }),

  listCleanupHistory: (limit?: number): Promise<CleanupHistoryEntry[]> =>
    invoke<CleanupHistoryEntry[]>("list_cleanup_history", {
      limit: limit ?? null,
    }),

  getAppDataInfo: (): Promise<AppDataInfo> =>
    invoke<AppDataInfo>("get_app_data_info"),

  pickDirectory: async (): Promise<string | null> => {
    const selected = await open({ directory: true, multiple: false });
    if (typeof selected === "string") {
      return selected;
    }
    return null;
  },

  unfreezeAllAndQuit: (allowElevation: boolean): Promise<number[]> =>
    invoke<number[]>("unfreeze_all_and_quit", { allowElevation }),

  forceQuitApp: (): Promise<void> => invoke<void>("force_quit_app"),

  onDiskScanProgress: (
    handler: (payload: ScanProgressPayload) => void,
  ): Promise<UnlistenFn> =>
    listen<ScanProgressPayload>("krait://disk-scan-progress", (event) => {
      handler(event.payload);
    }),

  onDuplicateScanProgress: (
    handler: (payload: ScanProgressPayload) => void,
  ): Promise<UnlistenFn> =>
    listen<ScanProgressPayload>("krait://duplicate-scan-progress", (event) => {
      handler(event.payload);
    }),

  onConfirmExitFrozen: (
    handler: (payload: FrozenExitPayload) => void,
  ): Promise<UnlistenFn> =>
    listen<FrozenExitPayload>("krait://confirm-exit-frozen", (event) => {
      handler(event.payload);
    }),
};
