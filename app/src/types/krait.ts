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

export type SignatureStatus =
  | { status: "Verified"; publisher: string | null; authority: string }
  | { status: "Unsigned" }
  | { status: "InvalidOrTampered"; reason: string }
  | { status: "Unknown" };

export type DetectionLayer =
  | "HashIoc"
  | "YaraX"
  | "StaticHeuristics"
  | "ScriptCmdline"
  | "ProcessRam"
  | "IdleTrap"
  | "TrustGuard"
  | "CloudHash";

export interface EvidenceItem {
  layer: DetectionLayer;
  weight: number;
  summary: LocalizedText;
  technical_detail: string;
}

export type VerdictKind = "Clean" | "Suspicious" | "Malicious";

export interface ThreatVerdict {
  target_path: string | null;
  target_pid: number | null;
  target_name: string;
  sha256: string | null;
  score: number;
  verdict: VerdictKind;
  signature_status: SignatureStatus;
  evidence: EvidenceItem[];
  scanned_unix_secs: number;
}

export interface QuarantineEntry {
  id: string;
  original_path: string;
  sha256: string;
  size_bytes: number;
  score: number;
  verdict: VerdictKind;
  summary: LocalizedText;
  quarantined_unix_secs: number;
}

export type AllowlistKind = "Path" | "Sha256";

export interface AllowlistEntry {
  id: number;
  kind: AllowlistKind;
  value: string;
  note: string | null;
  created_unix_secs: number;
}

export interface RuleDbStatus {
  version: string;
  rule_count: number;
  hash_count: number;
  signed_by_key_id: string | null;
  updated_unix_secs: number;
  using_bundled_starter: boolean;
}

export interface SecuritySettings {
  download_usb_guard_enabled: boolean;
  cloud_lookup_enabled: boolean;
  malwarebazaar_enabled: boolean;
  virustotal_api_key_configured: boolean;
}

export interface CloudHashReport {
  provider: string;
  sha256: string;
  found: boolean;
  detections: number | null;
  total_engines: number | null;
  family: string | null;
  permalink: string | null;
}

export type ScanMode = "Quick" | "Full" | "Custom" | "Usb";

export interface SecurityScanReport {
  mode: ScanMode;
  scanned_files: number;
  skipped_files: number;
  cached_clean_files: number;
  findings: ThreatVerdict[];
  duration_ms: number;
  cancelled: boolean;
}

export interface SecurityScanProgressPayload {
  scannedFiles: number;
  scannedBytes: number;
  totalFiles?: number;
}

export interface ProcessDeepScanReport {
  findings: ThreatVerdict[];
  ram_skipped_elevation_count: number;
}

export interface StartupEntry {
  id: string;
  name: string;
  command: string;
  executable_path: string | null;
  declared_publisher: string | null;
  verified_signature: boolean;
  signature_status: SignatureStatus;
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
  security_rule_count: number;
  security_using_bundled_starter: boolean;
  download_usb_guard_enabled: boolean;
  quarantine_count: number;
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
  | "security"
  | "net_privacy"
  | "storage"
  | "processes"
  | "startup"
  | "hardware"
  | "settings";

export type SmartProfile = "Standard" | "AfkGuard" | "FocusGame";

export type DaemonMode = "Off" | "Session" | "SystemService";

export interface DaemonStatus {
  mode: DaemonMode;
  running: boolean;
  service_installed: boolean;
  pid: number | null;
  profile: SmartProfile;
  ipc_endpoint: string;
  uptime_secs: number;
}

export interface GpuMetrics {
  name: string;
  vendor: string;
  utilization_percent: number | null;
  memory_used_bytes: number | null;
  memory_total_bytes: number | null;
  temperature_celsius: number | null;
}

export interface TimelineProcessEntry {
  pid: number;
  name: string;
  cpu_percent: number;
  memory_bytes: number;
  disk_write_bytes_per_sec: number;
}

export interface TimelineSample {
  timestamp_unix_secs: number;
  cpu_percent: number;
  memory_used_bytes: number;
  memory_total_bytes: number;
  disk_write_bytes_per_sec: number;
  gpu_utilization_percent: number | null;
  user_idle_secs: number;
  top_processes: TimelineProcessEntry[];
}

export interface TimelineSpike {
  start_unix_secs: number;
  end_unix_secs: number;
  peak_cpu_percent: number;
  peak_gpu_percent: number | null;
  peak_disk_write_bytes_per_sec: number;
  primary_process_name: string;
  primary_pid: number;
  during_idle: boolean;
  summary: LocalizedText;
}

export interface TimelineReport {
  samples: TimelineSample[];
  spikes: TimelineSpike[];
  gpus: GpuMetrics[];
}

export interface RamRuleMatch {
  rule_name: string;
  severity_weight: number;
  region_address: number;
  region_size: number;
}

export interface IdleTrapFinding {
  id: string;
  pid: number;
  process_name: string;
  exe_path: string | null;
  cmdline: string[];
  parent_pid: number | null;
  sha256: string | null;
  idle_secs_before_drop: number;
  peak_cpu_percent: number;
  peak_gpu_percent: number | null;
  post_input_cpu_percent: number;
  drop_percent: number;
  drop_latency_secs: number;
  ram_matches: RamRuleMatch[];
  detected_unix_secs: number;
  score: number;
  verdict: VerdictKind;
  evidence: EvidenceItem[];
}

export type TamperKind =
  | "HostsHijack"
  | "DefenderExclusion"
  | "GatekeeperDisabled"
  | "SipDisabled"
  | "LdSoPreload";

export type TamperSeverity = "Warning" | "Critical";

export interface TamperFinding {
  id: string;
  kind: TamperKind;
  severity: TamperSeverity;
  target: string;
  repairable: boolean;
  summary: LocalizedText;
  technical_detail: string;
}

export interface TamperRepairResult {
  finding_id: string;
  repaired: boolean;
  detail: LocalizedText;
}

export type AtomicRemediationStep =
  | "FreezeTree"
  | "RemovePersistence"
  | "QuarantineBinaries"
  | "TerminateTree"
  | "AuditTampering";

export interface AtomicRemediationTarget {
  pid: number;
  name: string;
  exe_path: string | null;
}

export interface AtomicRemediationPlan {
  root_pid: number;
  process_tree: AtomicRemediationTarget[];
  matching_startup_entries: StartupEntry[];
  binaries_to_quarantine: string[];
}

export interface AtomicRemediationReport {
  steps_executed: AtomicRemediationStep[];
  frozen_pids: number[];
  disabled_startup_ids: string[];
  quarantined_ids: string[];
  terminated_pids: number[];
  tamper_findings: TamperFinding[];
  warnings: LocalizedText[];
}

export interface GuardSettings {
  daemon_mode: DaemonMode;
  active_profile: SmartProfile;
  idle_trap_enabled: boolean;
  idle_threshold_secs: number;
  idle_cpu_threshold: number;
  idle_gpu_threshold: number;
  focus_throttle_hogs: boolean;
}

export type ConnectionProtocol = "Tcp" | "Udp";

export type ConnectionState =
  | "Established"
  | "Listen"
  | "SynSent"
  | "TimeWait"
  | "CloseWait"
  | "Other";

export type NetworkRiskKind =
  | "MiningPoolPort"
  | "MiningPoolHost"
  | "SuspiciousPort"
  | "ExposedListener";

export interface NetworkConnection {
  pid: number;
  process_name: string;
  exe_path: string | null;
  protocol: ConnectionProtocol;
  local_addr: string;
  local_port: number;
  remote_addr: string | null;
  remote_port: number | null;
  state: ConnectionState;
  risk: NetworkRiskKind | null;
  risk_summary: LocalizedText | null;
}

export type NetworkAuditKind =
  | "SystemProxy"
  | "CustomDns"
  | "UserRootCa"
  | "ExposedListeningPort";

export interface NetworkAuditFinding {
  id: string;
  kind: NetworkAuditKind;
  severity: TamperSeverity;
  target: string;
  summary: LocalizedText;
  technical_detail: string;
}

export type MediaDeviceKind = "Camera" | "Microphone";

export interface MediaUsageEntry {
  device: MediaDeviceKind;
  pid: number | null;
  app_name: string;
  exe_path: string | null;
  active: boolean;
  detail: string;
}

export type CryptoAssetKind =
  | "Bitcoin"
  | "Ethereum"
  | "Solana"
  | "TronUsdt"
  | "Monero";

export interface ClipperAlert {
  id: string;
  asset: CryptoAssetKind;
  original_redacted: string;
  replaced_redacted: string;
  swap_latency_ms: number;
  detected_unix_secs: number;
  summary: LocalizedText;
}

export interface SensitiveFolderAlert {
  id: string;
  watched_root: string;
  touched_path: string;
  event_kind: string;
  detected_unix_secs: number;
  summary: LocalizedText;
}

export interface PrivacySettings {
  clipper_guard_enabled: boolean;
  sensitive_folder_watch_enabled: boolean;
  watched_folders: string[];
}

export interface PrivacyAlertsSnapshot {
  clipper_alerts: ClipperAlert[];
  folder_alerts: SensitiveFolderAlert[];
}

export type PrivacyAlertEvent =
  | { kind: "Clipper"; alert: ClipperAlert }
  | { kind: "SensitiveFolder"; alert: SensitiveFolderAlert };

export interface InstalledAppInfo {
  id: string;
  display_name: string;
  publisher: string | null;
  install_location: string | null;
  bundle_id: string | null;
}

export type LeftoverKind =
  | "OrphanedAppData"
  | "AppCache"
  | "AppConfig"
  | "AppStartupEntry";

export interface LeftoverItem {
  id: string;
  app_name: string;
  kind: LeftoverKind;
  path: string;
  size_bytes: number;
  orphaned: boolean;
  summary: LocalizedText;
}

export interface LeftoverScanReport {
  installed_apps: InstalledAppInfo[];
  orphaned_items: LeftoverItem[];
  total_orphaned_bytes: number;
  scanned_roots: string[];
  warnings: LocalizedText[];
}

export interface AppFootprintReport {
  app: InstalledAppInfo;
  data_items: LeftoverItem[];
  startup_entries: StartupEntry[];
  total_bytes: number;
}
