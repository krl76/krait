/** Exact TypeScript mirrors of Krait Rust serde DTOs (`krait-common` & `app/src-tauri`). */

export type LocaleCode = "en" | "ru" | "es" | "zh-CN";

export interface LocalizedText {
  key: string;
  params?: Record<string, string>;
}

export interface ApiError {
  code: string;
  message: LocalizedText;
}

export type CacheCategory =
  | "OsTemp"
  | "CrashDumps"
  | "BrowserCache"
  | "AppCache"
  | "DevCache"
  | "DockerBuildCache";

export interface CachePreview {
  id: string;
  category: CacheCategory;
  label: LocalizedText;
  description: LocalizedText;
  is_dev_cache: boolean;
  is_docker_prune: boolean;
  file_count: number;
  total_bytes: number;
  sample_paths: string[];
}

export type CleanupActionMode = "Trash" | "Permanent";

export interface CleanupSummary {
  removed_count: number;
  freed_bytes: number;
  moved_to_trash_bytes: number;
  skipped_count: number;
  skipped_reasons: LocalizedText[];
}

export interface DiskNode {
  name: string;
  path: string;
  total_bytes: number;
  file_count: number;
  is_dir: boolean;
  children: DiskNode[];
}

export type StaleCategory =
  | "OldInstallerOrArchive"
  | "LargeUntouched"
  | "AbandonedBuildDir";

export interface StaleFileItem {
  path: string;
  name: string;
  size_bytes: number;
  modified_unix_secs: number;
  category: StaleCategory;
  is_dir: boolean;
}

export interface DiskScanReport {
  root_tree: DiskNode;
  stale_items: StaleFileItem[];
  total_scanned_files: number;
  total_scanned_bytes: number;
  skipped_entries: number;
  cancelled: boolean;
}

export interface DuplicateFileEntry {
  path: string;
  modified_unix_secs: number;
}

export interface DuplicateGroup {
  hash: string;
  size_bytes: number;
  files: DuplicateFileEntry[];
}

export type HogKind = "Cpu" | "Memory" | "DiskWrite";

export interface ProcessInfo {
  pid: number;
  parent_pid: number | null;
  name: string;
  exe_path: string | null;
  cpu_percent: number;
  memory_bytes: number;
  disk_write_bytes_per_sec: number;
  disk_written_total_bytes: number;
  is_frozen: boolean;
  is_throttled: boolean;
  is_protected: boolean;
  hogs: HogKind[];
}

export interface AppProcessGroup {
  app_name: string;
  exe_path: string | null;
  pids: number[];
  total_cpu_percent: number;
  total_memory_bytes: number;
  total_disk_write_bytes_per_sec: number;
  any_frozen: boolean;
  any_throttled: boolean;
  is_protected: boolean;
  hogs: HogKind[];
}

export interface ProcessSnapshot {
  raw: ProcessInfo[];
  groups: AppProcessGroup[];
  heavy_disk_writers: ProcessInfo[];
}

export type ProcessControlAction =
  | "Freeze"
  | "Unfreeze"
  | "EcoThrottle"
  | "RestoreNormal"
  | "Terminate";

export type StartupOrigin =
  | "StandardInstallDir"
  | "SystemLocation"
  | "UserProfile"
  | "UserTempOrDownloads"
  | "Unknown";

export type StartupImpact = "Low" | "Medium" | "High";

export type StartupScope = "User" | "System";

export interface StartupEntry {
  id: string;
  name: string;
  command: string;
  executable_path: string | null;
  declared_publisher: string | null;
  verified_signature: boolean;
  origin: StartupOrigin;
  impact: StartupImpact;
  impact_is_estimate: boolean;
  scope: StartupScope;
  source_kind: string;
  source_location: string;
  enabled: boolean;
  requires_elevation: boolean;
}

export interface DriveInfo {
  name: string;
  mount_point: string;
  file_system: string;
  total_bytes: number;
  available_bytes: number;
  is_removable: boolean;
  basic_health: string;
}

export interface SmartHealth {
  device_id: string;
  model: string;
  healthy: boolean;
  temperature_celsius: number | null;
  wear_percent_used: number | null;
  power_on_hours: number | null;
  media_errors: number | null;
}

export interface BatteryInfo {
  charge_percent: number;
  is_charging: boolean;
  health_percent: number | null;
  cycle_count: number | null;
  design_capacity_mwh: number | null;
  full_charge_capacity_mwh: number | null;
}

export interface SleepBlocker {
  category: string;
  process_or_source: string;
  reason: string;
}

export interface HardwareHealthReport {
  drives: DriveInfo[];
  smart: SmartHealth[];
  smart_requires_elevation: boolean;
  heavy_disk_writers: ProcessInfo[];
  battery: BatteryInfo | null;
  sleep_blockers: SleepBlocker[];
  sleep_blockers_require_elevation: boolean;
}

export type ThemeMode = "System" | "Light" | "Dark";

export interface AppSettings {
  locale: LocaleCode;
  theme: ThemeMode;
  stale_days_threshold: number;
  large_file_min_mb: number;
  duplicate_min_mb: number;
}

export interface CleanupHistoryEntry {
  id: number;
  timestamp_unix_secs: number;
  kind: string;
  mode: CleanupActionMode;
  removed_count: number;
  freed_bytes: number;
  moved_to_trash_bytes: number;
  skipped_count: number;
}

export interface OverviewSummary {
  reclaimable_cache_bytes: number;
  cache_categories_count: number;
  active_startup_count: number;
  total_processes: number;
  resource_hog_count: number;
  cpu_usage_percent: number;
  memory_used_bytes: number;
  memory_total_bytes: number;
  drives: DriveInfo[];
  battery: BatteryInfo | null;
  has_critical_issue: boolean;
}

export interface AppDataInfo {
  data_dir: string;
  version: string;
  background_service_installed: boolean;
}

export interface ScanProgressPayload {
  scannedFiles: number;
  scannedBytes: number;
}

export interface FrozenExitPayload {
  pids: number[];
}

export type NavSection =
  | "overview"
  | "storage"
  | "processes"
  | "startup"
  | "hardware"
  | "settings";
