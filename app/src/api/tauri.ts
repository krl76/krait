import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";

import type {
  AllowlistEntry,
  AllowlistKind,
  AppDataInfo,
  AppFootprintReport,
  AppSettings,
  AtomicRemediationPlan,
  AtomicRemediationReport,
  CachePreview,
  CleanupActionMode,
  CleanupHistoryEntry,
  CleanupSummary,
  CloudHashReport,
  DaemonMode,
  DaemonStatus,
  DiskScanReport,
  DuplicateGroup,
  FrozenExitPayload,
  GuardSettings,
  HardwareHealthReport,
  IdleTrapFinding,
  LeftoverScanReport,
  MediaUsageEntry,
  NetworkAuditFinding,
  NetworkConnection,
  OverviewSummary,
  PrivacyAlertEvent,
  PrivacyAlertsSnapshot,
  PrivacySettings,
  ProcessControlAction,
  ProcessDeepScanReport,
  ProcessSnapshot,
  QuarantineEntry,
  RuleDbStatus,
  ScanMode,
  ScanProgressPayload,
  SecurityScanProgressPayload,
  SecurityScanReport,
  SecuritySettings,
  SmartProfile,
  StartupEntry,
  TamperFinding,
  TamperKind,
  TamperRepairResult,
  ThreatVerdict,
  TimelineReport,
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

  startSecurityScan: (
    mode: ScanMode,
    roots: string[],
  ): Promise<SecurityScanReport> =>
    invoke<SecurityScanReport>("start_security_scan", { mode, roots }),

  cancelSecurityScan: (): Promise<void> =>
    invoke<void>("cancel_security_scan"),

  scanProcessesDeep: (
    includeRam: boolean,
    allowElevation: boolean,
  ): Promise<ProcessDeepScanReport> =>
    invoke<ProcessDeepScanReport>("scan_processes_deep", {
      includeRam,
      allowElevation,
    }),

  quarantineThreat: (
    path: string,
    verdict: ThreatVerdict,
  ): Promise<QuarantineEntry> =>
    invoke<QuarantineEntry>("quarantine_threat", { path, verdict }),

  listQuarantine: (): Promise<QuarantineEntry[]> =>
    invoke<QuarantineEntry[]>("list_quarantine"),

  restoreQuarantine: (
    id: string,
    destOverride: string | null,
  ): Promise<string> =>
    invoke<string>("restore_quarantine", { id, destOverride }),

  deleteQuarantine: (id: string): Promise<void> =>
    invoke<void>("delete_quarantine", { id }),

  listAllowlist: (): Promise<AllowlistEntry[]> =>
    invoke<AllowlistEntry[]>("list_allowlist"),

  addAllowlistEntry: (
    kind: AllowlistKind,
    value: string,
    note: string | null,
  ): Promise<AllowlistEntry> =>
    invoke<AllowlistEntry>("add_allowlist_entry", { kind, value, note }),

  removeAllowlistEntry: (id: number): Promise<void> =>
    invoke<void>("remove_allowlist_entry", { id }),

  getRuleDbStatus: (): Promise<RuleDbStatus> =>
    invoke<RuleDbStatus>("get_rule_db_status"),

  applySignedDbBundle: (
    bundleDir: string,
    trustedPubkeyHex: string,
  ): Promise<RuleDbStatus> =>
    invoke<RuleDbStatus>("apply_signed_db_bundle", {
      bundleDir,
      trustedPubkeyHex,
    }),

  getSecuritySettings: (): Promise<SecuritySettings> =>
    invoke<SecuritySettings>("get_security_settings"),

  saveSecuritySettings: (
    settings: SecuritySettings,
  ): Promise<SecuritySettings> =>
    invoke<SecuritySettings>("save_security_settings", { settings }),

  setVirustotalApiKey: (apiKey: string): Promise<SecuritySettings> =>
    invoke<SecuritySettings>("set_virustotal_api_key", { apiKey }),

  lookupCloudHash: (sha256: string): Promise<CloudHashReport[]> =>
    invoke<CloudHashReport[]>("lookup_cloud_hash", { sha256 }),

  setDownloadUsbGuard: (enabled: boolean): Promise<SecuritySettings> =>
    invoke<SecuritySettings>("set_download_usb_guard", { enabled }),

  onSecurityScanProgress: (
    handler: (payload: SecurityScanProgressPayload) => void,
  ): Promise<UnlistenFn> =>
    listen<SecurityScanProgressPayload>(
      "krait://security-scan-progress",
      (event) => {
        handler(event.payload);
      },
    ),

  onGuardAlert: (
    handler: (payload: ThreatVerdict) => void,
  ): Promise<UnlistenFn> =>
    listen<ThreatVerdict>("krait://guard-alert", (event) => {
      handler(event.payload);
    }),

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

  getDaemonStatus: (): Promise<DaemonStatus> =>
    invoke<DaemonStatus>("get_daemon_status"),

  setDaemonMode: (mode: DaemonMode): Promise<DaemonStatus> =>
    invoke<DaemonStatus>("set_daemon_mode", { mode }),

  uninstallDaemonService: (): Promise<DaemonStatus> =>
    invoke<DaemonStatus>("uninstall_daemon_service"),

  getGuardSettings: (): Promise<GuardSettings> =>
    invoke<GuardSettings>("get_guard_settings"),

  saveGuardSettings: (settings: GuardSettings): Promise<GuardSettings> =>
    invoke<GuardSettings>("save_guard_settings", { settings }),

  setSmartProfile: (profile: SmartProfile): Promise<DaemonStatus> =>
    invoke<DaemonStatus>("set_smart_profile", { profile }),

  getPerformanceTimeline: (windowSecs: number): Promise<TimelineReport> =>
    invoke<TimelineReport>("get_performance_timeline", { windowSecs }),

  listIdleTrapFindings: (): Promise<IdleTrapFinding[]> =>
    invoke<IdleTrapFinding[]>("list_idle_trap_findings"),

  auditSystemTampering: (): Promise<TamperFinding[]> =>
    invoke<TamperFinding[]>("audit_system_tampering"),

  repairTamperingFinding: (
    kind: TamperKind,
    target: string,
    allowElevation: boolean,
  ): Promise<TamperRepairResult> =>
    invoke<TamperRepairResult>("repair_tampering_finding", {
      kind,
      target,
      allowElevation,
    }),

  previewAtomicRemediation: (
    rootPid: number,
  ): Promise<AtomicRemediationPlan> =>
    invoke<AtomicRemediationPlan>("preview_atomic_remediation", { rootPid }),

  executeAtomicRemediation: (
    rootPid: number,
    allowElevation: boolean,
  ): Promise<AtomicRemediationReport> =>
    invoke<AtomicRemediationReport>("execute_atomic_remediation", {
      rootPid,
      allowElevation,
    }),

  listNetworkConnections: (): Promise<NetworkConnection[]> =>
    invoke<NetworkConnection[]>("list_network_connections"),

  auditNetworkConfig: (): Promise<NetworkAuditFinding[]> =>
    invoke<NetworkAuditFinding[]>("audit_network_config"),

  listMediaUsage: (): Promise<MediaUsageEntry[]> =>
    invoke<MediaUsageEntry[]>("list_media_usage"),

  getPrivacySettings: (): Promise<PrivacySettings> =>
    invoke<PrivacySettings>("get_privacy_settings"),

  savePrivacySettings: (
    settings: PrivacySettings,
  ): Promise<PrivacySettings> =>
    invoke<PrivacySettings>("save_privacy_settings", { settings }),

  listPrivacyAlerts: (): Promise<PrivacyAlertsSnapshot> =>
    invoke<PrivacyAlertsSnapshot>("list_privacy_alerts"),

  onPrivacyAlert: (
    handler: (payload: PrivacyAlertEvent) => void,
  ): Promise<UnlistenFn> =>
    listen<PrivacyAlertEvent>("krait://privacy-alert", (event) => {
      handler(event.payload);
    }),

  scanOrphanedLeftovers: (): Promise<LeftoverScanReport> =>
    invoke<LeftoverScanReport>("scan_orphaned_leftovers"),

  inspectAppFootprint: (appId: string): Promise<AppFootprintReport> =>
    invoke<AppFootprintReport>("inspect_app_footprint", { appId }),

  cleanLeftoverItems: (
    paths: string[],
    mode: CleanupActionMode,
  ): Promise<CleanupSummary> =>
    invoke<CleanupSummary>("clean_leftover_items", { paths, mode }),
};
