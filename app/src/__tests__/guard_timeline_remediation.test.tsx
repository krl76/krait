import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import type {
  AtomicRemediationPlan,
  AtomicRemediationReport,
  DaemonStatus,
  GuardSettings,
  IdleTrapFinding,
  ProcessSnapshot,
  TamperFinding,
  TimelineReport,
} from "../types/krait";

const mockApi = vi.hoisted(() => ({
  getSettings: vi.fn(),
  saveSettings: vi.fn(),
  getMacosFdaStatus: vi.fn(),
  openMacosFdaSettings: vi.fn(),
  listFrozenPids: vi.fn(),
  unfreezeAllAndQuit: vi.fn(),
  forceQuitApp: vi.fn(),
  onConfirmExitFrozen: vi.fn(),
  onGuardAlert: vi.fn(),
  onSecurityScanProgress: vi.fn(),
  getOverviewSummary: vi.fn(),
  previewSafeCaches: vi.fn(),
  getSecuritySettings: vi.fn(),
  saveSecuritySettings: vi.fn(),
  setVirustotalApiKey: vi.fn(),
  lookupCloudHash: vi.fn(),
  setDownloadUsbGuard: vi.fn(),
  getRuleDbStatus: vi.fn(),
  applySignedDbBundle: vi.fn(),
  startSecurityScan: vi.fn(),
  cancelSecurityScan: vi.fn(),
  scanProcessesDeep: vi.fn(),
  quarantineThreat: vi.fn(),
  listQuarantine: vi.fn(),
  restoreQuarantine: vi.fn(),
  deleteQuarantine: vi.fn(),
  listAllowlist: vi.fn(),
  addAllowlistEntry: vi.fn(),
  removeAllowlistEntry: vi.fn(),
  listExclusions: vi.fn(),
  addExclusion: vi.fn(),
  removeExclusion: vi.fn(),
  pickDirectory: vi.fn(),
  getAppDataInfo: vi.fn(),
  sampleProcesses: vi.fn(),
  controlProcess: vi.fn(),
  unfreezeAllProcesses: vi.fn(),
  revealPath: vi.fn(),
  // Wave 3A APIs
  getDaemonStatus: vi.fn(),
  setDaemonMode: vi.fn(),
  uninstallDaemonService: vi.fn(),
  getGuardSettings: vi.fn(),
  saveGuardSettings: vi.fn(),
  setSmartProfile: vi.fn(),
  getPerformanceTimeline: vi.fn(),
  listIdleTrapFindings: vi.fn(),
  auditSystemTampering: vi.fn(),
  repairTamperingFinding: vi.fn(),
  previewAtomicRemediation: vi.fn(),
  executeAtomicRemediation: vi.fn(),
}));

vi.mock("../api/tauri", () => ({
  kraitApi: mockApi,
}));

import { App } from "../App";
import { AtomicRemediationModal } from "../components/AtomicRemediationModal";
import { i18n } from "../i18n";
import { ProcessesPage } from "../pages/ProcessesPage";
import { SecurityPage } from "../pages/SecurityPage";

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

const DEFAULT_DAEMON_STATUS: DaemonStatus = {
  mode: "Off",
  running: false,
  service_installed: false,
  pid: null,
  profile: "Standard",
  ipc_endpoint: "\\\\.\\pipe\\kraitd-test",
  uptime_secs: 0,
};

const DEFAULT_GUARD_SETTINGS: GuardSettings = {
  daemon_mode: "Off",
  active_profile: "Standard",
  idle_trap_enabled: true,
  idle_threshold_secs: 120,
  idle_cpu_threshold: 60,
  idle_gpu_threshold: 50,
  focus_throttle_hogs: false,
};

const SAMPLE_PROCESS_SNAPSHOT: ProcessSnapshot = {
  raw: [],
  groups: [],
  heavy_disk_writers: [],
};

const SAMPLE_TIMELINE_REPORT: TimelineReport = {
  samples: [
    {
      timestamp_unix_secs: 1766665000,
      cpu_percent: 88.5,
      memory_used_bytes: 8 * GIB,
      memory_total_bytes: 16 * GIB,
      disk_write_bytes_per_sec: 4 * MIB,
      gpu_utilization_percent: 91.0,
      user_idle_secs: 240,
      top_processes: [
        {
          pid: 7070,
          name: "stealth-miner.exe",
          cpu_percent: 84.0,
          memory_bytes: 256 * MIB,
          disk_write_bytes_per_sec: 0,
        },
      ],
    },
  ],
  spikes: [
    {
      start_unix_secs: 1766664800,
      end_unix_secs: 1766665000,
      peak_cpu_percent: 88.5,
      peak_gpu_percent: 91.0,
      peak_disk_write_bytes_per_sec: 4 * MIB,
      primary_process_name: "stealth-miner.exe",
      primary_pid: 7070,
      during_idle: true,
      summary: {
        key: "timeline.spike_summary_idle_cpu",
        params: {
          process: "stealth-miner.exe",
          cpu: "88.5",
          duration: "3m 20s",
        },
      },
    },
  ],
  gpus: [
    {
      name: "NVIDIA RTX 4070",
      vendor: "NVIDIA",
      utilization_percent: 64.0,
      memory_used_bytes: 4 * GIB,
      memory_total_bytes: 12 * GIB,
      temperature_celsius: 62,
    },
  ],
};

const SAMPLE_IDLE_TRAP_FINDING: IdleTrapFinding = {
  id: "idle-trap-7070",
  pid: 7070,
  process_name: "stealth-miner.exe",
  exe_path: "C:\\Users\\alice\\AppData\\Local\\Temp\\stealth-miner.exe",
  cmdline: ["stealth-miner.exe", "--donate-level=1"],
  parent_pid: 1,
  sha256: "d".repeat(64),
  idle_secs_before_drop: 240,
  peak_cpu_percent: 84.0,
  peak_gpu_percent: 91.0,
  post_input_cpu_percent: 0.4,
  drop_percent: 83.6,
  drop_latency_secs: 2,
  ram_matches: [
    {
      rule_name: "Krait_Miner_Stratum_Memory",
      severity_weight: 50,
      region_address: 0x7ff600100000,
      region_size: 4096,
    },
  ],
  detected_unix_secs: 1766665010,
  score: 92,
  verdict: "Malicious",
  evidence: [
    {
      layer: "IdleTrap",
      weight: 60,
      summary: {
        key: "evidence.idle_trap_evasion",
        params: {
          peak_cpu: "84.0",
          idle_secs: "240",
          drop_percent: "83.6",
          latency_secs: "2",
        },
      },
      technical_detail: "pid=7070; drop=83.6%; latency=2s",
    },
  ],
};

const SAMPLE_TAMPER_FINDINGS: TamperFinding[] = [
  {
    id: "hosts-hijack-1",
    kind: "HostsHijack",
    severity: "Critical",
    target: "127.0.0.1 virustotal.com",
    repairable: true,
    summary: {
      key: "tamper.hosts_hijack",
      params: { domain: "virustotal.com", ip: "127.0.0.1" },
    },
    technical_detail: "C:\\Windows\\System32\\drivers\\etc\\hosts line 24",
  },
  {
    id: "sip-disabled-1",
    kind: "SipDisabled",
    severity: "Warning",
    target: "csrutil",
    repairable: false,
    summary: { key: "tamper.sip_disabled" },
    technical_detail: "System Integrity Protection status: disabled.",
  },
];

const SAMPLE_ATOMIC_PLAN: AtomicRemediationPlan = {
  root_pid: 7070,
  process_tree: [
    {
      pid: 7070,
      name: "stealth-miner.exe",
      exe_path: "C:\\Users\\alice\\AppData\\Local\\Temp\\stealth-miner.exe",
    },
    {
      pid: 7071,
      name: "stealth-watchdog.exe",
      exe_path: "C:\\Users\\alice\\AppData\\Local\\Temp\\stealth-miner.exe",
    },
  ],
  matching_startup_entries: [
    {
      id: "hkcu-miner-1",
      name: "StealthPersist",
      command: "C:\\Users\\alice\\AppData\\Local\\Temp\\stealth-miner.exe",
      executable_path:
        "C:\\Users\\alice\\AppData\\Local\\Temp\\stealth-miner.exe",
      declared_publisher: null,
      verified_signature: false,
      signature_status: { status: "Unsigned" },
      origin: "UserTempOrDownloads",
      impact: "High",
      impact_is_estimate: true,
      scope: "User",
      source_kind: "Registry Run",
      source_location: "HKCU\\Run",
      enabled: true,
      requires_elevation: false,
    },
  ],
  binaries_to_quarantine: [
    "C:\\Users\\alice\\AppData\\Local\\Temp\\stealth-miner.exe",
  ],
};

const SAMPLE_ATOMIC_REPORT: AtomicRemediationReport = {
  steps_executed: [
    "FreezeTree",
    "RemovePersistence",
    "QuarantineBinaries",
    "TerminateTree",
    "AuditTampering",
  ],
  frozen_pids: [7070, 7071],
  disabled_startup_ids: ["hkcu-miner-1"],
  quarantined_ids: ["q-atomic-1"],
  terminated_pids: [7070, 7071],
  tamper_findings: [],
  warnings: [],
};

describe("Wave 3A Background Guard, 24h Timeline, Tamper Audit & Atomic Remediation", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  beforeEach(async () => {
    await i18n.changeLanguage("en");
    mockApi.getSettings.mockResolvedValue({
      locale: "en",
      theme: "System",
      stale_days_threshold: 30,
      large_file_min_mb: 100,
      duplicate_min_mb: 1,
    });
    mockApi.saveSettings.mockResolvedValue(undefined);
    mockApi.getMacosFdaStatus.mockResolvedValue(null);
    mockApi.openMacosFdaSettings.mockResolvedValue(undefined);
    mockApi.listFrozenPids.mockResolvedValue([]);
    mockApi.unfreezeAllAndQuit.mockResolvedValue([]);
    mockApi.forceQuitApp.mockResolvedValue(undefined);
    mockApi.onConfirmExitFrozen.mockResolvedValue(() => {});
    mockApi.onGuardAlert.mockResolvedValue(() => {});
    mockApi.onSecurityScanProgress.mockResolvedValue(() => {});
    mockApi.getOverviewSummary.mockResolvedValue({
      reclaimable_cache_bytes: 0,
      cache_categories_count: 0,
      active_startup_count: 0,
      total_processes: 10,
      resource_hog_count: 0,
      cpu_usage_percent: 5,
      memory_used_bytes: 1024,
      memory_total_bytes: 4096,
      drives: [],
      battery: null,
      has_critical_issue: false,
      security_rule_count: 14,
      security_using_bundled_starter: true,
      download_usb_guard_enabled: true,
      quarantine_count: 0,
    });
    mockApi.previewSafeCaches.mockResolvedValue([]);
    mockApi.getSecuritySettings.mockResolvedValue({
      download_usb_guard_enabled: true,
      cloud_lookup_enabled: false,
      malwarebazaar_enabled: true,
      virustotal_api_key_configured: false,
    });
    mockApi.saveSecuritySettings.mockImplementation(async (s) => s);
    mockApi.getRuleDbStatus.mockResolvedValue({
      version: "starter-0.1.0",
      rule_count: 14,
      hash_count: 0,
      signed_by_key_id: null,
      updated_unix_secs: 0,
      using_bundled_starter: true,
    });
    mockApi.listQuarantine.mockResolvedValue([]);
    mockApi.listAllowlist.mockResolvedValue([]);
    mockApi.listExclusions.mockResolvedValue([]);
    mockApi.getAppDataInfo.mockResolvedValue({
      data_dir: "/tmp/krait",
      version: "0.1.0",
      background_service_installed: false,
    });
    mockApi.sampleProcesses.mockResolvedValue(SAMPLE_PROCESS_SNAPSHOT);
    mockApi.controlProcess.mockResolvedValue(undefined);
    mockApi.unfreezeAllProcesses.mockResolvedValue([]);
    mockApi.revealPath.mockResolvedValue(undefined);
    mockApi.getDaemonStatus.mockResolvedValue(DEFAULT_DAEMON_STATUS);
    mockApi.setDaemonMode.mockImplementation(async (mode) => ({
      ...DEFAULT_DAEMON_STATUS,
      mode,
      running: mode !== "Off",
      service_installed: mode === "SystemService",
    }));
    mockApi.uninstallDaemonService.mockResolvedValue(DEFAULT_DAEMON_STATUS);
    mockApi.getGuardSettings.mockResolvedValue(DEFAULT_GUARD_SETTINGS);
    mockApi.saveGuardSettings.mockImplementation(async (s) => s);
    mockApi.setSmartProfile.mockImplementation(async (profile) => ({
      ...DEFAULT_DAEMON_STATUS,
      profile,
    }));
    mockApi.getPerformanceTimeline.mockResolvedValue(SAMPLE_TIMELINE_REPORT);
    mockApi.listIdleTrapFindings.mockResolvedValue([SAMPLE_IDLE_TRAP_FINDING]);
    mockApi.auditSystemTampering.mockResolvedValue(SAMPLE_TAMPER_FINDINGS);
    mockApi.repairTamperingFinding.mockResolvedValue({
      finding_id: "hosts-hijack-1",
      repaired: true,
      detail: { key: "tamper.repaired_hosts_line" },
    });
    mockApi.previewAtomicRemediation.mockResolvedValue(SAMPLE_ATOMIC_PLAN);
    mockApi.executeAtomicRemediation.mockResolvedValue(SAMPLE_ATOMIC_REPORT);
  });

  it("test_background_guard_defaults_off_and_profile_switcher_updates_mode", async () => {
    const user = userEvent.setup();
    render(<App />);

    // Header pill defaults to 0% background and Standard profile
    const header = screen.getByRole("banner");
    await waitFor(() => {
      expect(within(header).getByText("0% background")).toBeInTheDocument();
    });
    const standardBtn = within(header).getByRole("button", {
      name: "Standard",
    });
    expect(standardBtn).toHaveAttribute("aria-pressed", "true");

    // Switch smart profile to AFK Guard
    const afkBtn = within(header).getByRole("button", { name: "AFK Guard" });
    await user.click(afkBtn);
    await waitFor(() => {
      expect(mockApi.setSmartProfile).toHaveBeenCalledWith("AfkGuard");
      expect(afkBtn).toHaveAttribute("aria-pressed", "true");
    });

    // Clicking the status pill navigates to Settings -> Background Guard card
    await user.click(
      within(header).getByRole("button", { name: "0% background" }),
    );
    await waitFor(() => {
      expect(screen.getByText("Background Guard (kraitd)")).toBeInTheDocument();
    });

    // Background Guard defaults strictly to Off (0% background)
    const offRadio = screen.getByRole("radio", { name: /Off \(0% background\)/i });
    expect(offRadio).toBeChecked();

    // Stop & Uninstall Service Cleanly button requires confirmation then invokes IPC
    await user.click(
      screen.getByRole("button", { name: "Stop & Uninstall Service Cleanly" }),
    );
    const dialog = screen.getByRole("dialog");
    await user.click(
      within(dialog).getByRole("button", {
        name: "Stop & Uninstall Service Cleanly",
      }),
    );
    await waitFor(() => {
      expect(mockApi.uninstallDaemonService).toHaveBeenCalledTimes(1);
      expect(
        screen.getByText(
          "Background Guard stopped and removed cleanly with zero leftovers.",
        ),
      ).toBeInTheDocument();
    });
  });

  it("test_timeline_tab_shows_24h_spikes_gpu_and_idle_trap_finding", async () => {
    const user = userEvent.setup();
    render(<ProcessesPage />);

    const timelineTab = await screen.findByRole("tab", {
      name: "24h Timeline & Idle-Trap",
    });
    await user.click(timelineTab);

    await waitFor(() => {
      expect(mockApi.getPerformanceTimeline).toHaveBeenCalledWith(86400);
      expect(mockApi.listIdleTrapFindings).toHaveBeenCalled();
      expect(screen.getByText("NVIDIA RTX 4070")).toBeInTheDocument();
    });

    // GPU telemetry metrics
    expect(screen.getByText("Utilization: 64%")).toBeInTheDocument();
    expect(screen.getByText("Temp: 62 °C")).toBeInTheDocument();

    // 24h load spike card
    expect(
      screen.getByText(
        "stealth-miner.exe ran CPU at 88.5% while your PC was idle (3m 20s).",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Occurred while PC was idle")).toBeInTheDocument();

    // Idle-Trap finding with collapsible details and 1-click 5-Step Atomic Cleanup
    expect(screen.getByText("Idle-Trap Stealth Miner Findings")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Idle 240s · Peak 84% → 0.4% (dropped 83.6% in 2s)",
      ),
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: "5-Step Atomic Cleanup" }),
    );
    await waitFor(() => {
      expect(mockApi.previewAtomicRemediation).toHaveBeenCalledWith(7070);
      expect(screen.getByRole("dialog")).toBeInTheDocument();
    });
  });

  it("test_tamper_audit_tab_lists_findings_and_repairs_hosts_hijack", async () => {
    mockApi.repairTamperingFinding
      .mockRejectedValueOnce({
        code: "elevation_required",
        message: { key: "error.elevation_required" },
      })
      .mockResolvedValueOnce({
        finding_id: "hosts-hijack-1",
        repaired: true,
        detail: { key: "tamper.repaired_hosts_line" },
      });

    const user = userEvent.setup();
    render(<SecurityPage />);

    const tamperTab = await screen.findByRole("tab", {
      name: "System Tamper Audit",
    });
    await user.click(tamperTab);

    await waitFor(() => {
      expect(mockApi.auditSystemTampering).toHaveBeenCalled();
      expect(
        screen.getByText(
          'Hosts file redirects security or update domain "virustotal.com" to 127.0.0.1.',
        ),
      ).toBeInTheDocument();
    });

    // Non-repairable SIP finding shows manual recovery guidance instead of a repair button
    expect(
      screen.getByText("macOS System Integrity Protection (SIP) is disabled."),
    ).toBeInTheDocument();
    expect(screen.getByText("Manual OS recovery required")).toBeInTheDocument();

    // Clicking Repair Safely triggers unprivileged attempt, then elevation retry
    await user.click(screen.getByRole("button", { name: "Repair Safely" }));
    await waitFor(() => {
      expect(mockApi.repairTamperingFinding).toHaveBeenNthCalledWith(
        1,
        "HostsHijack",
        "127.0.0.1 virustotal.com",
        false,
      );
      expect(
        screen.getByRole("button", { name: "Retry with administrator approval" }),
      ).toBeInTheDocument();
    });

    mockApi.auditSystemTampering.mockResolvedValueOnce([
      SAMPLE_TAMPER_FINDINGS[1]!,
    ]);
    await user.click(
      screen.getByRole("button", { name: "Retry with administrator approval" }),
    );
    await waitFor(() => {
      expect(mockApi.repairTamperingFinding).toHaveBeenNthCalledWith(
        2,
        "HostsHijack",
        "127.0.0.1 virustotal.com",
        true,
      );
      expect(
        screen.getByText("Repaired safely: 127.0.0.1 virustotal.com"),
      ).toBeInTheDocument();
    });
  });

  it("test_atomic_remediation_modal_shows_five_steps_and_executes", async () => {
    mockApi.executeAtomicRemediation
      .mockRejectedValueOnce({
        code: "elevation_required",
        message: { key: "error.elevation_required" },
      })
      .mockResolvedValueOnce(SAMPLE_ATOMIC_REPORT);

    const onCompleted = vi.fn();
    const user = userEvent.setup();
    render(
      <AtomicRemediationModal
        open={true}
        rootPid={7070}
        targetName="stealth-miner.exe"
        onClose={vi.fn()}
        onCompleted={onCompleted}
      />,
    );

    await waitFor(() => {
      expect(mockApi.previewAtomicRemediation).toHaveBeenCalledWith(7070);
      expect(
        screen.getByText("1. Freeze process & watchdog tree"),
      ).toBeInTheDocument();
    });

    // All 5 strict steps rendered
    expect(
      screen.getByText("2. Disable matching startup persistence"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("3. Encrypt & quarantine binaries"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("4. Terminate frozen process tree"),
    ).toBeInTheDocument();
    expect(screen.getByText("5. Audit OS tampering")).toBeInTheDocument();

    // Preview counts & items rendered
    expect(
      screen.getByText("Processes to freeze & stop (2)"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Startup entries to disable (1)"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Binaries to quarantine (1)"),
    ).toBeInTheDocument();
    expect(screen.getByText(/stealth-watchdog\.exe/)).toBeInTheDocument();

    // First click hits elevation_required -> retries cleanly with allowElevation=true
    await user.click(
      screen.getByRole("button", { name: "Run Atomic Remediation" }),
    );
    await waitFor(() => {
      expect(mockApi.executeAtomicRemediation).toHaveBeenNthCalledWith(
        1,
        7070,
        false,
      );
      expect(
        screen.getByRole("button", { name: "Retry with administrator approval" }),
      ).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole("button", { name: "Retry with administrator approval" }),
    );
    await waitFor(() => {
      expect(mockApi.executeAtomicRemediation).toHaveBeenNthCalledWith(
        2,
        7070,
        true,
      );
      expect(
        screen.getByText(
          "Atomic remediation completed: 2 stopped, 1 startup disabled, 1 quarantined.",
        ),
      ).toBeInTheDocument();
    });
    expect(onCompleted).toHaveBeenCalledWith(SAMPLE_ATOMIC_REPORT);
  });

  it("test_header_profile_switch_does_not_reload_overview_and_persists_through_settings_save", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("All good")).toBeInTheDocument();
    });
    expect(mockApi.getOverviewSummary).toHaveBeenCalledTimes(1);

    // Switch header profile while on Overview -> must NOT reload OverviewSummary
    const header = screen.getByRole("banner");
    await user.click(within(header).getByRole("button", { name: "AFK Guard" }));
    await waitFor(() => {
      expect(mockApi.setSmartProfile).toHaveBeenCalledWith("AfkGuard");
      expect(
        within(header).getByRole("button", { name: "AFK Guard" }),
      ).toHaveAttribute("aria-pressed", "true");
    });
    expect(mockApi.getOverviewSummary).toHaveBeenCalledTimes(1);

    // Navigate to Settings and save Idle-Trap thresholds -> active_profile stays AfkGuard
    await user.click(screen.getByRole("button", { name: "Settings" }));
    const thresholdInput = await screen.findByLabelText(
      "Idle threshold before monitoring (seconds)",
    );
    fireEvent.change(thresholdInput, { target: { value: "180" } });
    await user.click(
      screen.getByRole("button", { name: "Save Guard settings" }),
    );

    await waitFor(() => {
      expect(mockApi.saveGuardSettings).toHaveBeenCalledWith(
        expect.objectContaining({
          active_profile: "AfkGuard",
          idle_threshold_secs: 180,
        }),
      );
    });
  });

  it("test_timeline_buckets_full_24h_samples_and_guards_window_switch_race", async () => {
    const startTs = 1766600000;
    const samples120 = Array.from({ length: 120 }, (_, idx) => ({
      timestamp_unix_secs: startTs + idx * 720,
      cpu_percent: idx === 0 ? 96.0 : 12.0,
      memory_used_bytes: 6 * GIB,
      memory_total_bytes: 16 * GIB,
      disk_write_bytes_per_sec: 0,
      gpu_utilization_percent: idx === 0 ? 88.0 : 5.0,
      user_idle_secs: idx === 0 ? 300 : 0,
      top_processes: [],
    }));

    let resolveSlow6h!: (report: TimelineReport) => void;
    const slow6hPromise = new Promise<TimelineReport>((resolve) => {
      resolveSlow6h = resolve;
    });

    const fast1hReport: TimelineReport = {
      samples: [
        {
          timestamp_unix_secs: startTs + 86000,
          cpu_percent: 33.0,
          memory_used_bytes: 4 * GIB,
          memory_total_bytes: 16 * GIB,
          disk_write_bytes_per_sec: 0,
          gpu_utilization_percent: 10.0,
          user_idle_secs: 0,
          top_processes: [],
        },
      ],
      spikes: [],
      gpus: [],
    };

    mockApi.getPerformanceTimeline
      .mockResolvedValueOnce({
        samples: samples120,
        spikes: [],
        gpus: [],
      })
      .mockReturnValueOnce(slow6hPromise)
      .mockResolvedValueOnce(fast1hReport);

    const user = userEvent.setup();
    render(<ProcessesPage />);

    await user.click(
      await screen.findByRole("tab", { name: "24h Timeline & Idle-Trap" }),
    );

    await waitFor(() => {
      expect(screen.getAllByTestId("timeline-bar")).toHaveLength(60);
    });

    // Early 96% spike from 24h ago must be preserved in the first bucketed bar
    const bars = screen.getAllByTestId("timeline-bar");
    expect(bars[0]).toHaveAttribute("data-peak-cpu", "96");

    // Rapid window switch: 6h (slow) -> 1h (fast); late 6h resolution must not overwrite 1h
    await user.click(screen.getByRole("button", { name: "6h" }));
    await user.click(screen.getByRole("button", { name: "1h" }));

    await waitFor(() => {
      const currentBars = screen.getAllByTestId("timeline-bar");
      expect(currentBars).toHaveLength(1);
      expect(currentBars[0]).toHaveAttribute("data-peak-cpu", "33");
    });

    await act(async () => {
      resolveSlow6h({
        samples: [
          {
            timestamp_unix_secs: startTs + 70000,
            cpu_percent: 77.0,
            memory_used_bytes: 5 * GIB,
            memory_total_bytes: 16 * GIB,
            disk_write_bytes_per_sec: 0,
            gpu_utilization_percent: null,
            user_idle_secs: 0,
            top_processes: [],
          },
        ],
        spikes: [],
        gpus: [],
      });
    });

    const finalBars = screen.getAllByTestId("timeline-bar");
    expect(finalBars).toHaveLength(1);
    expect(finalBars[0]).toHaveAttribute("data-peak-cpu", "33");
  });

  it("test_settings_running_null_pid_badge_and_non_stale_mount_closure", async () => {
    const { SettingsPage } = await import("../pages/SettingsPage");

    let resolveGuardSettings!: (settings: GuardSettings) => void;
    const slowGuardSettings = new Promise<GuardSettings>((resolve) => {
      resolveGuardSettings = resolve;
    });
    mockApi.getGuardSettings.mockReturnValueOnce(slowGuardSettings);

    const initialStatus: DaemonStatus = {
      ...DEFAULT_DAEMON_STATUS,
      mode: "SystemService",
      running: true,
      service_installed: true,
      pid: null,
      profile: "Standard",
    };

    const { rerender } = render(
      <SettingsPage
        settings={{
          locale: "en",
          theme: "System",
          stale_days_threshold: 30,
          large_file_min_mb: 100,
          duplicate_min_mb: 1,
        }}
        macosFdaStatus={null}
        daemonStatus={initialStatus}
        onSettingsChange={vi.fn()}
        onOpenMacosFdaSettings={vi.fn()}
      />,
    );

    // Running daemon with pid === null must render Guard active (service), NEVER "Not running".
    expect(screen.getByText("Guard active (service)")).toBeInTheDocument();
    expect(screen.queryByText("Not running")).not.toBeInTheDocument();

    // Update daemonStatus prop BEFORE getGuardSettings resolves.
    rerender(
      <SettingsPage
        settings={{
          locale: "en",
          theme: "System",
          stale_days_threshold: 30,
          large_file_min_mb: 100,
          duplicate_min_mb: 1,
        }}
        macosFdaStatus={null}
        daemonStatus={{
          ...initialStatus,
          mode: "Session",
          service_installed: false,
          profile: "AfkGuard",
        }}
        onSettingsChange={vi.fn()}
        onOpenMacosFdaSettings={vi.fn()}
      />,
    );

    expect(screen.getByText("Guard active (session)")).toBeInTheDocument();

    // Now resolve the mount-time getGuardSettings with stale Off/Standard values -> must NOT clobber latest prop!
    await act(async () => {
      resolveGuardSettings({
        ...DEFAULT_GUARD_SETTINGS,
        daemon_mode: "Off",
        active_profile: "Standard",
      });
    });

    const sessionRadio = screen.getByRole("radio", { name: /^Session Mode/i });
    expect(sessionRadio).toBeChecked();
  });

  it("test_security_page_atomic_remediation_removes_all_terminated_watchdog_siblings", async () => {
    mockApi.scanProcessesDeep.mockResolvedValueOnce({
      findings: [
        {
          target_path: "C:\\Users\\alice\\AppData\\Local\\Temp\\stealth-miner.exe",
          target_pid: 7070,
          target_name: "stealth-miner.exe",
          sha256: "a".repeat(64),
          score: 95,
          verdict: "Malicious",
          signature_status: { status: "Unsigned" },
          evidence: [],
          scanned_unix_secs: 1766665000,
        },
        {
          target_path: "C:\\Users\\alice\\AppData\\Local\\Temp\\stealth-miner.exe",
          target_pid: 7071,
          target_name: "stealth-watchdog.exe",
          sha256: "a".repeat(64),
          score: 90,
          verdict: "Malicious",
          signature_status: { status: "Unsigned" },
          evidence: [],
          scanned_unix_secs: 1766665000,
        },
      ],
      ram_skipped_elevation_count: 0,
    });

    const user = userEvent.setup();
    render(<SecurityPage />);

    await user.click(
      await screen.findByRole("button", { name: "Deep Process & RAM Scan" }),
    );
    await waitFor(() => {
      expect(screen.getByText("stealth-miner.exe")).toBeInTheDocument();
      expect(screen.getByText("stealth-watchdog.exe")).toBeInTheDocument();
    });

    const atomicButtons = screen.getAllByRole("button", {
      name: "5-Step Atomic Cleanup",
    });
    await user.click(atomicButtons[0]!);
    await waitFor(() => {
      expect(screen.getByRole("dialog")).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole("button", { name: "Run Atomic Remediation" }),
    );
    await waitFor(() => {
      expect(mockApi.executeAtomicRemediation).toHaveBeenCalledWith(7070, false);
    });

    await user.click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() => {
      expect(screen.queryByText("stealth-miner.exe")).not.toBeInTheDocument();
      expect(
        screen.queryByText("stealth-watchdog.exe"),
      ).not.toBeInTheDocument();
    });
  });

  it("test_settings_allows_starting_stopped_session_daemon_and_validates_idle_trap_strictly", async () => {
    const { SettingsPage } = await import("../pages/SettingsPage");

    const stoppedSessionStatus: DaemonStatus = {
      ...DEFAULT_DAEMON_STATUS,
      mode: "Session",
      running: false,
      service_installed: false,
      pid: null,
      profile: "Standard",
    };
    mockApi.getGuardSettings.mockResolvedValueOnce({
      ...DEFAULT_GUARD_SETTINGS,
      daemon_mode: "Session",
    });
    mockApi.setDaemonMode.mockResolvedValueOnce({
      ...stoppedSessionStatus,
      running: true,
      pid: 4321,
    });

    const onDaemonStatusChange = vi.fn();
    const user = userEvent.setup();
    render(
      <SettingsPage
        settings={{
          locale: "en",
          theme: "System",
          stale_days_threshold: 30,
          large_file_min_mb: 100,
          duplicate_min_mb: 1,
        }}
        macosFdaStatus={null}
        daemonStatus={stoppedSessionStatus}
        onSettingsChange={vi.fn()}
        onOpenMacosFdaSettings={vi.fn()}
        onDaemonStatusChange={onDaemonStatusChange}
      />,
    );

    const startBtn = await screen.findByRole("button", {
      name: "Start Session Guard",
    });
    await user.click(startBtn);
    await waitFor(() => {
      expect(mockApi.setDaemonMode).toHaveBeenCalledWith("Session");
      expect(onDaemonStatusChange).toHaveBeenCalledWith(
        expect.objectContaining({ mode: "Session", running: true, pid: 4321 }),
      );
    });

    // Strict Idle-Trap numeric validation: reject fractional seconds and trailing garbage
    const idleSecsInput = screen.getByLabelText(
      "Idle threshold before monitoring (seconds)",
    );
    const idleCpuInput = screen.getByLabelText("CPU spike threshold (%)");
    const idleGpuInput = screen.getByLabelText("GPU spike threshold (%)");
    const saveGuardBtn = screen.getByRole("button", {
      name: "Save Guard settings",
    });

    // Fractional seconds ("120.5") and scientific notation ("120e1") must be rejected
    fireEvent.change(idleSecsInput, { target: { value: "120.5" } });
    await user.click(saveGuardBtn);
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Enter valid Idle-Trap thresholds (10–86400 seconds and 1–100%).",
    );
    expect(mockApi.saveGuardSettings).not.toHaveBeenCalled();

    fireEvent.change(idleSecsInput, { target: { value: "120e1" } });
    await user.click(saveGuardBtn);
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Enter valid Idle-Trap thresholds (10–86400 seconds and 1–100%).",
    );
    expect(mockApi.saveGuardSettings).not.toHaveBeenCalled();

    // Negative / out-of-range GPU % must be rejected
    fireEvent.change(idleSecsInput, { target: { value: "120" } });
    fireEvent.change(idleGpuInput, { target: { value: "105" } });
    await user.click(saveGuardBtn);
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Enter valid Idle-Trap thresholds (10–86400 seconds and 1–100%).",
    );
    expect(mockApi.saveGuardSettings).not.toHaveBeenCalled();

    // Non-numeric suffix on CPU % (using input type bypass via fireEvent) must be rejected
    fireEvent.change(idleGpuInput, { target: { value: "50" } });
    // Note: type="number" inputs coerce non-numeric strings in DOM to ""; verify empty/non-numeric is rejected
    fireEvent.change(idleCpuInput, { target: { value: "-5" } });
    await user.click(saveGuardBtn);
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Enter valid Idle-Trap thresholds (10–86400 seconds and 1–100%).",
    );
    expect(mockApi.saveGuardSettings).not.toHaveBeenCalled();

    // Valid integer seconds + finite decimal percent succeeds
    fireEvent.change(idleSecsInput, { target: { value: "90" } });
    fireEvent.change(idleCpuInput, { target: { value: "62.5" } });
    fireEvent.change(idleGpuInput, { target: { value: "48" } });
    await user.click(saveGuardBtn);
    await waitFor(() => {
      expect(mockApi.saveGuardSettings).toHaveBeenCalledWith(
        expect.objectContaining({
          idle_threshold_secs: 90,
          idle_cpu_threshold: 62.5,
          idle_gpu_threshold: 48,
        }),
      );
    });
  });

  it("test_security_page_disables_all_tamper_repair_buttons_while_repair_is_in_flight", async () => {
    const twoRepairableFindings: TamperFinding[] = [
      SAMPLE_TAMPER_FINDINGS[0]!,
      {
        id: "hosts-hijack-2",
        kind: "HostsHijack",
        severity: "Critical",
        target: "127.0.0.1 malwarebytes.com",
        repairable: true,
        summary: {
          key: "tamper.hosts_hijack",
          params: { domain: "malwarebytes.com", ip: "127.0.0.1" },
        },
        technical_detail: "C:\\Windows\\System32\\drivers\\etc\\hosts line 25",
      },
    ];
    mockApi.auditSystemTampering.mockResolvedValue(twoRepairableFindings);

    let resolveRepair!: (res: {
      finding_id: string;
      repaired: boolean;
      detail: { key: string };
    }) => void;
    mockApi.repairTamperingFinding.mockReturnValueOnce(
      new Promise((resolve) => {
        resolveRepair = resolve;
      }),
    );

    const user = userEvent.setup();
    render(<SecurityPage />);

    await user.click(
      await screen.findByRole("tab", { name: "System Tamper Audit" }),
    );
    const repairButtons = await screen.findAllByRole("button", {
      name: "Repair Safely",
    });
    expect(repairButtons).toHaveLength(2);
    expect(repairButtons[0]).toBeEnabled();
    expect(repairButtons[1]).toBeEnabled();

    // Click first repair button -> BOTH repair buttons must be disabled while in flight
    await user.click(repairButtons[0]!);
    expect(repairButtons[0]).toBeDisabled();
    expect(repairButtons[1]).toBeDisabled();

    // Resolve repair -> buttons re-enable after audit refresh
    await act(async () => {
      resolveRepair({
        finding_id: "hosts-hijack-1",
        repaired: true,
        detail: { key: "tamper.repaired_hosts_line" },
      });
    });

    await waitFor(() => {
      const updatedButtons = screen.getAllByRole("button", {
        name: "Repair Safely",
      });
      expect(updatedButtons[0]).toBeEnabled();
      expect(updatedButtons[1]).toBeEnabled();
    });
  });
});
