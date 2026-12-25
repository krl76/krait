import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import type {
  AppFootprintReport,
  CleanupSummary,
  ClipperAlert,
  LeftoverScanReport,
  MediaUsageEntry,
  NetworkAuditFinding,
  NetworkConnection,
  PrivacyAlertEvent,
  PrivacyAlertsSnapshot,
  PrivacySettings,
} from "../types/krait";

const mockApi = vi.hoisted(() => ({
  // App shell hydration
  getSettings: vi.fn(),
  saveSettings: vi.fn(),
  getMacosFdaStatus: vi.fn(),
  openMacosFdaSettings: vi.fn(),
  onConfirmExitFrozen: vi.fn(),
  onGuardAlert: vi.fn(),
  getDaemonStatus: vi.fn(),
  setSmartProfile: vi.fn(),
  unfreezeAllAndQuit: vi.fn(),
  forceQuitApp: vi.fn(),
  getOverviewSummary: vi.fn(),
  // NetWatch & Privacy Wave 3B
  listNetworkConnections: vi.fn(),
  auditNetworkConfig: vi.fn(),
  listMediaUsage: vi.fn(),
  getPrivacySettings: vi.fn(),
  savePrivacySettings: vi.fn(),
  listPrivacyAlerts: vi.fn(),
  onPrivacyAlert: vi.fn(),
  // Leftovers & Storage
  scanOrphanedLeftovers: vi.fn(),
  inspectAppFootprint: vi.fn(),
  cleanLeftoverItems: vi.fn(),
  previewSafeCaches: vi.fn(),
  applySafeCaches: vi.fn(),
  startDiskScan: vi.fn(),
  cancelDiskScan: vi.fn(),
  startDuplicateScan: vi.fn(),
  cancelDuplicateScan: vi.fn(),
  executeUserFileCleanup: vi.fn(),
  onDiskScanProgress: vi.fn(),
  onDuplicateScanProgress: vi.fn(),
  // Shared actions
  controlProcess: vi.fn(),
  revealPath: vi.fn(),
  addExclusion: vi.fn(),
  pickDirectory: vi.fn(),
}));

vi.mock("../api/tauri", () => ({
  kraitApi: mockApi,
}));

import { App } from "../App";
import { i18n } from "../i18n";
import { NetPrivacyPage } from "../pages/NetPrivacyPage";
import { StoragePage } from "../pages/StoragePage";
import { formatBytes } from "../utils/format";

const MIB = 1024 * 1024;

const SAMPLE_CONNECTIONS: NetworkConnection[] = [
  {
    pid: 5150,
    process_name: "hidden-miner.exe",
    exe_path: "C:\\Temp\\hidden-miner.exe",
    protocol: "Tcp",
    local_addr: "192.168.1.10",
    local_port: 51000,
    remote_addr: "xmr.nanopool.org",
    remote_port: 14444,
    state: "Established",
    risk: "MiningPoolHost",
    risk_summary: {
      key: "netwatch.summary_mining_pool_host",
      params: { process: "hidden-miner.exe", host: "xmr.nanopool.org" },
    },
  },
  {
    pid: 1200,
    process_name: "browser.exe",
    exe_path: "C:\\Program Files\\Browser\\browser.exe",
    protocol: "Tcp",
    local_addr: "192.168.1.10",
    local_port: 52345,
    remote_addr: "93.184.216.34",
    remote_port: 443,
    state: "Established",
    risk: null,
    risk_summary: null,
  },
];

const SAMPLE_AUDIT_FINDINGS: NetworkAuditFinding[] = [
  {
    id: "proxy-1",
    kind: "SystemProxy",
    severity: "Warning",
    target: "http://127.0.0.1:8080",
    summary: {
      key: "net_audit.summary_system_proxy",
      params: { proxy: "http://127.0.0.1:8080" },
    },
    technical_detail: "ProxyEnable=1 ProxyServer=http://127.0.0.1:8080",
  },
  {
    id: "root-ca-1",
    kind: "UserRootCa",
    severity: "Critical",
    target: "CN=Suspicious Interception Root",
    summary: {
      key: "net_audit.summary_user_root_ca",
      params: { subject: "CN=Suspicious Interception Root" },
    },
    technical_detail: "Thumbprint=AABBCCDD11223344",
  },
];

const SAMPLE_MEDIA_USAGE: MediaUsageEntry[] = [
  {
    device: "Camera",
    pid: 2200,
    app_name: "MeetApp",
    exe_path: "C:\\Apps\\MeetApp.exe",
    active: true,
    detail: "Active webcam stream",
  },
];

const SAMPLE_CLIPPER_ALERT: ClipperAlert = {
  id: "clipper-1",
  asset: "Bitcoin",
  original_redacted: "bc1q…9xyz",
  replaced_redacted: "bc1q…evil",
  swap_latency_ms: 140,
  detected_unix_secs: 1766666400,
  summary: {
    key: "clipper.alert_summary",
    params: {
      asset: "Bitcoin",
      original: "bc1q…9xyz",
      replaced: "bc1q…evil",
      ms: "140",
    },
  },
};

const SAMPLE_LEFTOVER_REPORT: LeftoverScanReport = {
  installed_apps: [
    {
      id: "acme-editor",
      display_name: "Acme Editor",
      publisher: "Acme Corp",
      install_location: "C:\\Program Files\\AcmeEditor",
      bundle_id: null,
    },
  ],
  orphaned_items: [
    {
      id: "leftover-1",
      app_name: "OldUninstalledTool",
      kind: "OrphanedAppData",
      path: "C:\\Users\\alice\\AppData\\Roaming\\OldUninstalledTool",
      size_bytes: 24 * MIB,
      orphaned: true,
      summary: {
        key: "leftovers.orphaned_summary",
        params: { name: "OldUninstalledTool", size: "24.0 MB" },
      },
    },
    {
      id: "leftover-2",
      app_name: "LegacyGameLauncher",
      kind: "OrphanedAppData",
      path: "C:\\Users\\alice\\AppData\\Local\\LegacyGameLauncher",
      size_bytes: 40 * MIB,
      orphaned: true,
      summary: {
        key: "leftovers.orphaned_summary",
        params: { name: "LegacyGameLauncher", size: "40.0 MB" },
      },
    },
  ],
  total_orphaned_bytes: 64 * MIB,
  scanned_roots: ["C:\\Users\\alice\\AppData\\Roaming"],
  warnings: [],
};

const SAMPLE_FOOTPRINT_REPORT: AppFootprintReport = {
  app: SAMPLE_LEFTOVER_REPORT.installed_apps[0]!,
  data_items: [
    {
      id: "fp-1",
      app_name: "Acme Editor",
      kind: "AppConfig",
      path: "C:\\Users\\alice\\AppData\\Roaming\\AcmeEditor",
      size_bytes: 12 * MIB,
      orphaned: false,
      summary: {
        key: "leftovers.footprint_item_summary",
        params: { app: "Acme Editor", size: "12.0 MB" },
      },
    },
  ],
  startup_entries: [],
  total_bytes: 12 * MIB,
};

describe("Wave 3B: NetPrivacyPage & App Leftovers", () => {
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
    mockApi.onConfirmExitFrozen.mockResolvedValue(() => {});
    mockApi.onGuardAlert.mockResolvedValue(() => {});
    mockApi.getDaemonStatus.mockResolvedValue({
      mode: "Off",
      running: false,
      service_installed: false,
      pid: null,
      profile: "Standard",
      ipc_endpoint: "",
      uptime_secs: 0,
    });
    mockApi.setSmartProfile.mockResolvedValue({
      mode: "Off",
      running: false,
      service_installed: false,
      pid: null,
      profile: "Standard",
      ipc_endpoint: "",
      uptime_secs: 0,
    });
    mockApi.unfreezeAllAndQuit.mockResolvedValue([]);
    mockApi.forceQuitApp.mockResolvedValue(undefined);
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
    mockApi.listNetworkConnections.mockResolvedValue(SAMPLE_CONNECTIONS);
    mockApi.auditNetworkConfig.mockResolvedValue(SAMPLE_AUDIT_FINDINGS);
    mockApi.listMediaUsage.mockResolvedValue(SAMPLE_MEDIA_USAGE);
    mockApi.getPrivacySettings.mockResolvedValue({
      clipper_guard_enabled: false,
      sensitive_folder_watch_enabled: false,
      watched_folders: [],
    } satisfies PrivacySettings);
    mockApi.savePrivacySettings.mockImplementation(
      async (settings: PrivacySettings) => settings,
    );
    mockApi.listPrivacyAlerts.mockResolvedValue({
      clipper_alerts: [SAMPLE_CLIPPER_ALERT],
      folder_alerts: [],
    } satisfies PrivacyAlertsSnapshot);
    mockApi.onPrivacyAlert.mockResolvedValue(() => {});
    mockApi.scanOrphanedLeftovers.mockResolvedValue(SAMPLE_LEFTOVER_REPORT);
    mockApi.inspectAppFootprint.mockResolvedValue(SAMPLE_FOOTPRINT_REPORT);
    mockApi.cleanLeftoverItems.mockResolvedValue({
      removed_count: 1,
      freed_bytes: 0,
      moved_to_trash_bytes: 24 * MIB,
      skipped_count: 0,
      skipped_reasons: [],
    } satisfies CleanupSummary);
    mockApi.previewSafeCaches.mockResolvedValue([]);
    mockApi.onDiskScanProgress.mockResolvedValue(() => {});
    mockApi.onDuplicateScanProgress.mockResolvedValue(() => {});
    mockApi.controlProcess.mockResolvedValue(undefined);
    mockApi.revealPath.mockResolvedValue(undefined);
    mockApi.pickDirectory.mockResolvedValue("C:\\Users\\alice\\.ssh");
  });

  it("test_netwatch_renders_connections_and_network_audit_findings", async () => {
    const user = userEvent.setup();
    render(<NetPrivacyPage />);

    await waitFor(() => {
      expect(screen.getByText("hidden-miner.exe")).toBeInTheDocument();
      expect(screen.getByText("browser.exe")).toBeInTheDocument();
    });

    expect(screen.getByText("Mining pool host")).toBeInTheDocument();
    expect(screen.getByText("xmr.nanopool.org:14444")).toBeInTheDocument();

    // Filter to Flagged only hides normal browser connection
    await user.click(screen.getByRole("button", { name: "Flagged only" }));
    expect(screen.getByText("hidden-miner.exe")).toBeInTheDocument();
    expect(screen.queryByText("browser.exe")).not.toBeInTheDocument();

    // Freeze action calls controlProcess
    await user.click(screen.getByRole("button", { name: "Freeze" }));
    await waitFor(() => {
      expect(mockApi.controlProcess).toHaveBeenCalledWith(
        5150,
        "hidden-miner.exe",
        "Freeze",
        false,
      );
    });

    // Switch to Network Audit tab
    await user.click(screen.getByRole("tab", { name: "Network Audit" }));
    await waitFor(() => {
      expect(screen.getByText("System Proxy")).toBeInTheDocument();
      expect(screen.getByText("User Root Certificate")).toBeInTheDocument();
    });
    expect(
      screen.getByText(
        "System network traffic is routed through a manual proxy (http://127.0.0.1:8080). Review if you did not configure this.",
      ),
    ).toBeInTheDocument();

    // Expand collapsible technical details
    const detailToggles = screen.getAllByRole("button", {
      name: "Show technical details",
    });
    await user.click(detailToggles[0]!);
    expect(
      screen.getByText("ProxyEnable=1 ProxyServer=http://127.0.0.1:8080"),
    ).toBeInTheDocument();
  });

  it("test_privacy_tab_defaults_opt_in_off_shows_camera_mic_and_redacted_clipper_alert", async () => {
    const user = userEvent.setup();
    render(<NetPrivacyPage clipperAlerts={[SAMPLE_CLIPPER_ALERT]} />);

    await user.click(
      screen.getByRole("tab", { name: "Privacy & Clipper Guard" }),
    );

    await waitFor(() => {
      expect(screen.getByText("MeetApp")).toBeInTheDocument();
    });
    expect(screen.getByText("Camera")).toBeInTheDocument();
    expect(screen.getByText("In use now")).toBeInTheDocument();

    // Both opt-in toggles default strictly OFF
    const clipperToggle = screen.getByRole("checkbox", {
      name: "Enable Clipboard Crypto-Clipper Guard while Krait is open",
    });
    const folderToggle = screen.getByRole("checkbox", {
      name: "Watch selected sensitive folders while Krait is open",
    });
    expect(clipperToggle).not.toBeChecked();
    expect(folderToggle).not.toBeChecked();

    // Zero-logging badge and redacted clipper alert are displayed
    expect(
      screen.getByText("Zero clipboard logging · In-memory only"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "Possible crypto-clipper replaced a Bitcoin address (bc1q…9xyz → bc1q…evil) in 140 ms. Double-check before pasting!",
      ),
    ).toBeInTheDocument();

    // Enabling clipper guard persists via savePrivacySettings
    await user.click(clipperToggle);
    await waitFor(() => {
      expect(mockApi.savePrivacySettings).toHaveBeenCalledWith({
        clipper_guard_enabled: true,
        sensitive_folder_watch_enabled: false,
        watched_folders: [],
      });
    });
  });

  it("test_app_leftovers_tab_nothing_preselected_and_moves_to_trash_with_summary", async () => {
    const user = userEvent.setup();
    render(<StoragePage />);

    await user.click(screen.getByRole("tab", { name: "App Leftovers" }));
    await user.click(
      screen.getByRole("button", { name: "Scan for Leftovers" }),
    );

    await waitFor(() => {
      expect(screen.getByText("OldUninstalledTool")).toBeInTheDocument();
      expect(screen.getByText("LegacyGameLauncher")).toBeInTheDocument();
    });

    const cb1 = screen.getByRole("checkbox", {
      name: "Select leftover C:\\Users\\alice\\AppData\\Roaming\\OldUninstalledTool",
    });
    const cb2 = screen.getByRole("checkbox", {
      name: "Select leftover C:\\Users\\alice\\AppData\\Local\\LegacyGameLauncher",
    });

    // Zero items pre-selected
    expect(cb1).not.toBeChecked();
    expect(cb2).not.toBeChecked();

    const trashBtn = screen.getByRole("button", { name: "Move to Trash" });
    const permBtn = screen.getByRole("button", { name: "Delete Permanently" });
    expect(trashBtn).toBeDisabled();
    expect(permBtn).toBeDisabled();

    // Selecting first leftover updates live sticky bar
    await user.click(cb1);
    expect(
      screen.getByText(`1 selected · ${formatBytes(24 * MIB)}`),
    ).toBeInTheDocument();
    expect(trashBtn).toBeEnabled();

    // Move to Trash invokes cleanLeftoverItems, shows summary, and prunes removed item
    await user.click(trashBtn);
    await waitFor(() => {
      expect(mockApi.cleanLeftoverItems).toHaveBeenCalledWith(
        ["C:\\Users\\alice\\AppData\\Roaming\\OldUninstalledTool"],
        "Trash",
      );
      expect(screen.getByText("Cleanup Summary")).toBeInTheDocument();
    });
    expect(
      screen.queryByText("OldUninstalledTool"),
    ).not.toBeInTheDocument();
    expect(screen.getByText("LegacyGameLauncher")).toBeInTheDocument();

    // Delete Permanently requires irreversible confirmation modal
    await user.click(cb2);
    await user.click(permBtn);
    const dialog = screen.getByRole("dialog");
    expect(dialog).toBeInTheDocument();
    expect(
      within(dialog).getByText(
        `This permanently removes 1 items (${formatBytes(40 * MIB)}). This action cannot be undone.`,
      ),
    ).toBeInTheDocument();
  });

  it("test_network_audit_failure_does_not_loop_and_hides_clean_banner", async () => {
    mockApi.auditNetworkConfig.mockRejectedValueOnce({
      code: "io",
      message: { key: "error.io", params: { detail: "net audit unavailable" } },
    });

    const user = userEvent.setup();
    render(<NetPrivacyPage />);

    await user.click(screen.getByRole("tab", { name: "Network Audit" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "net audit unavailable",
      );
    });

    // Must NOT show the green clean-state banner when audit failed
    expect(
      screen.queryByText(
        "No suspicious proxy, DNS, root certificate, or open-port issues detected.",
      ),
    ).not.toBeInTheDocument();

    // Must NOT loop retrying after failure (called exactly once until user manually clicks Run)
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(mockApi.auditNetworkConfig).toHaveBeenCalledTimes(1);

    // Manual retry succeeds and then renders findings cleanly
    mockApi.auditNetworkConfig.mockResolvedValueOnce([]);
    await user.click(
      screen.getByRole("button", { name: "Run Network Audit" }),
    );
    await waitFor(() => {
      expect(
        screen.getByText(
          "No suspicious proxy, DNS, root certificate, or open-port issues detected.",
        ),
      ).toBeInTheDocument();
    });
    expect(mockApi.auditNetworkConfig).toHaveBeenCalledTimes(2);
  });

  it("test_incoming_privacy_alerts_do_not_trigger_media_refetch_storm_and_picker_uses_latest_settings", async () => {
    let resolvePicker!: (path: string | null) => void;
    mockApi.pickDirectory.mockReturnValueOnce(
      new Promise<string | null>((resolve) => {
        resolvePicker = resolve;
      }),
    );

    const user = userEvent.setup();
    const { rerender } = render(
      <NetPrivacyPage clipperAlerts={[]} folderAlerts={[]} />,
    );

    await user.click(
      screen.getByRole("tab", { name: "Privacy & Clipper Guard" }),
    );
    await waitFor(() => {
      expect(screen.getByText("MeetApp")).toBeInTheDocument();
    });
    expect(mockApi.listMediaUsage).toHaveBeenCalledTimes(1);
    expect(mockApi.getPrivacySettings).toHaveBeenCalledTimes(1);

    // Live krait://privacy-alert updates arrive with new array references -> must NOT refetch media/settings
    rerender(
      <NetPrivacyPage
        clipperAlerts={[SAMPLE_CLIPPER_ALERT]}
        folderAlerts={[]}
      />,
    );
    rerender(
      <NetPrivacyPage
        clipperAlerts={[
          { ...SAMPLE_CLIPPER_ALERT, id: "clipper-2" },
          SAMPLE_CLIPPER_ALERT,
        ]}
        folderAlerts={[]}
      />,
    );
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(mockApi.listMediaUsage).toHaveBeenCalledTimes(1);
    expect(mockApi.getPrivacySettings).toHaveBeenCalledTimes(1);

    // Open folder picker, toggle clipper ON while picker is open, then resolve picker:
    // picked folder must merge with latest clipper_guard_enabled=true (no stale closure clobber).
    await user.click(screen.getByRole("button", { name: "Add folder" }));
    const clipperToggle = screen.getByRole("checkbox", {
      name: "Enable Clipboard Crypto-Clipper Guard while Krait is open",
    });
    await user.click(clipperToggle);
    await waitFor(() => {
      expect(mockApi.savePrivacySettings).toHaveBeenCalledWith({
        clipper_guard_enabled: true,
        sensitive_folder_watch_enabled: false,
        watched_folders: [],
      });
    });

    resolvePicker("C:\\Users\\alice\\.ssh");
    await waitFor(() => {
      expect(mockApi.savePrivacySettings).toHaveBeenLastCalledWith({
        clipper_guard_enabled: true,
        sensitive_folder_watch_enabled: false,
        watched_folders: ["C:\\Users\\alice\\.ssh"],
      });
    });
  });

  it("test_partial_skip_leftover_cleanup_refreshes_list_and_footprint_switch_clears_stale_state", async () => {
    mockApi.cleanLeftoverItems.mockResolvedValueOnce({
      removed_count: 1,
      freed_bytes: 0,
      moved_to_trash_bytes: 24 * MIB,
      skipped_count: 1,
      skipped_reasons: [{ key: "cleanup.skipped_locked" }],
    } satisfies CleanupSummary);
    mockApi.scanOrphanedLeftovers
      .mockResolvedValueOnce(SAMPLE_LEFTOVER_REPORT)
      .mockResolvedValueOnce({
        ...SAMPLE_LEFTOVER_REPORT,
        orphaned_items: [SAMPLE_LEFTOVER_REPORT.orphaned_items[1]!],
        total_orphaned_bytes: 40 * MIB,
      });

    const user = userEvent.setup();
    render(<StoragePage />);

    await user.click(screen.getByRole("tab", { name: "App Leftovers" }));
    await user.click(
      screen.getByRole("button", { name: "Scan for Leftovers" }),
    );
    await waitFor(() => {
      expect(screen.getByText("OldUninstalledTool")).toBeInTheDocument();
      expect(screen.getByText("LegacyGameLauncher")).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole("checkbox", {
        name: "Select leftover C:\\Users\\alice\\AppData\\Roaming\\OldUninstalledTool",
      }),
    );
    await user.click(
      screen.getByRole("checkbox", {
        name: "Select leftover C:\\Users\\alice\\AppData\\Local\\LegacyGameLauncher",
      }),
    );
    await user.click(screen.getByRole("button", { name: "Move to Trash" }));

    // Partial skip refreshes list in place while preserving CleanupSummaryCard
    await waitFor(() => {
      expect(mockApi.scanOrphanedLeftovers).toHaveBeenCalledTimes(2);
      expect(screen.getByText("Cleanup Summary")).toBeInTheDocument();
      expect(
        screen.queryByText("OldUninstalledTool"),
      ).not.toBeInTheDocument();
    });
    expect(screen.getByText("LegacyGameLauncher")).toBeInTheDocument();

    // Footprint switch: selecting App B after App A fails -> must clear App A's footprint report
    mockApi.scanOrphanedLeftovers.mockResolvedValueOnce({
      ...SAMPLE_LEFTOVER_REPORT,
      installed_apps: [
        SAMPLE_LEFTOVER_REPORT.installed_apps[0]!,
        {
          id: "broken-app",
          display_name: "Broken App",
          publisher: null,
          install_location: null,
          bundle_id: null,
        },
      ],
    });
    await user.click(
      screen.getByRole("button", { name: "Scan for Leftovers" }),
    );
    await user.click(
      screen.getByRole("button", { name: "Installed App Footprint Inspector" }),
    );

    const select = await screen.findByLabelText("Select an installed app");
    await user.selectOptions(select, "acme-editor");
    await waitFor(() => {
      expect(
        screen.getByText("C:\\Users\\alice\\AppData\\Roaming\\AcmeEditor"),
      ).toBeInTheDocument();
    });

    mockApi.inspectAppFootprint.mockRejectedValueOnce({
      code: "not_found",
      message: { key: "error.not_found", params: { target: "broken-app" } },
    });
    await user.selectOptions(select, "broken-app");
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("broken-app");
    });
    expect(
      screen.queryByText("C:\\Users\\alice\\AppData\\Roaming\\AcmeEditor"),
    ).not.toBeInTheDocument();
  });

  it("test_silent_poll_overlapping_initial_load_clears_conn_loading", async () => {
    vi.useFakeTimers();
    try {
      let resolveFirst!: (conns: NetworkConnection[]) => void;
      const firstReq = new Promise<NetworkConnection[]>((resolve) => {
        resolveFirst = resolve;
      });
      mockApi.listNetworkConnections
        .mockReturnValueOnce(firstReq)
        .mockResolvedValueOnce(SAMPLE_CONNECTIONS);

      render(<NetPrivacyPage />);

      const refreshBtn = screen.getByRole("button", { name: "Refresh" });
      expect(refreshBtn).toBeDisabled();
      expect(mockApi.listNetworkConnections).toHaveBeenCalledTimes(1);

      // Advance 5s so the silent poll (seq=2) fires and resolves BEFORE seq=1 finishes
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });
      expect(mockApi.listNetworkConnections).toHaveBeenCalledTimes(2);
      expect(refreshBtn).toBeEnabled();
      expect(screen.getByText("hidden-miner.exe")).toBeInTheDocument();

      // Resolving stale seq=1 afterwards must not re-lock or overwrite newer state
      await act(async () => {
        resolveFirst([]);
        await Promise.resolve();
      });
      expect(refreshBtn).toBeEnabled();
      expect(screen.getByText("hidden-miner.exe")).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("test_netwatch_conn_error_hides_empty_banner_and_early_live_privacy_alerts_survive_hydration", async () => {
    // 1. Connection-load error must hide the empty-connections banner
    mockApi.listNetworkConnections.mockRejectedValueOnce({
      code: "io",
      message: { key: "error.io", params: { detail: "netwatch offline" } },
    });

    const { unmount } = render(<NetPrivacyPage />);
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("netwatch offline");
    });
    expect(
      screen.queryByText("No active network connections match your filter."),
    ).not.toBeInTheDocument();
    unmount();

    // 2. Early live krait://privacy-alert arriving before listPrivacyAlerts resolves must survive hydration
    let resolveSnapshot!: (snap: PrivacyAlertsSnapshot) => void;
    mockApi.listPrivacyAlerts.mockReturnValueOnce(
      new Promise<PrivacyAlertsSnapshot>((resolve) => {
        resolveSnapshot = resolve;
      }),
    );
    let emitPrivacyAlert: ((event: PrivacyAlertEvent) => void) | undefined;
    mockApi.onPrivacyAlert.mockImplementationOnce(
      async (cb: (event: PrivacyAlertEvent) => void) => {
        emitPrivacyAlert = cb;
        return () => {};
      },
    );

    const earlyLiveAlert: ClipperAlert = {
      id: "clipper-early-live",
      asset: "Ethereum",
      original_redacted: "0x1111…aaaa",
      replaced_redacted: "0x9999…evil",
      swap_latency_ms: 95,
      detected_unix_secs: 1766666500,
      summary: {
        key: "clipper.alert_summary",
        params: {
          asset: "Ethereum",
          original: "0x1111…aaaa",
          replaced: "0x9999…evil",
          ms: "95",
        },
      },
    };

    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(emitPrivacyAlert).toBeDefined();
    });

    // Live alert arrives BEFORE initial snapshot hydration completes
    act(() => {
      emitPrivacyAlert?.({ kind: "Clipper", alert: earlyLiveAlert });
    });

    // Snapshot resolves with an older alert + duplicate of earlyLiveAlert
    await act(async () => {
      resolveSnapshot({
        clipper_alerts: [SAMPLE_CLIPPER_ALERT, earlyLiveAlert],
        folder_alerts: [],
      });
      await Promise.resolve();
    });

    await user.click(
      within(screen.getByRole("navigation")).getByRole("button", {
        name: /Network & Privacy/i,
      }),
    );
    await user.click(
      screen.getByRole("tab", { name: "Privacy & Clipper Guard" }),
    );

    await waitFor(() => {
      expect(
        screen.getByText(
          "Possible crypto-clipper replaced a Ethereum address (0x1111…aaaa → 0x9999…evil) in 95 ms. Double-check before pasting!",
        ),
      ).toBeInTheDocument();
      expect(
        screen.getByText(
          "Possible crypto-clipper replaced a Bitcoin address (bc1q…9xyz → bc1q…evil) in 140 ms. Double-check before pasting!",
        ),
      ).toBeInTheDocument();
    });
    // Deduplicated: earlyLiveAlert appears exactly once
    expect(
      screen.getAllByText(/0x1111…aaaa → 0x9999…evil/),
    ).toHaveLength(1);
  });

  it("test_netwatch_silent_poll_preserves_action_error_banner", async () => {
    vi.useFakeTimers();
    try {
      mockApi.controlProcess.mockRejectedValueOnce({
        code: "permission_denied",
        message: {
          key: "error.permission_denied",
          params: { target: "PID 5150", macos_fda_hint: "false" },
        },
      });

      render(<NetPrivacyPage />);

      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(screen.getByText("hidden-miner.exe")).toBeInTheDocument();

      // Trigger a Freeze action error
      const freezeButtons = screen.getAllByRole("button", { name: "Freeze" });
      await act(async () => {
        freezeButtons[0]!.click();
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(screen.getByRole("alert")).toHaveTextContent("PID 5150");

      // Advance 5s so silent background poll fires and succeeds
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });
      expect(mockApi.listNetworkConnections).toHaveBeenCalledTimes(2);
      // Action error banner must NOT be wiped by silent polling
      expect(screen.getByRole("alert")).toHaveTextContent("PID 5150");

      // Dismissing manually clears the action error banner
      await act(async () => {
        screen.getByRole("button", { name: "Dismiss" }).click();
      });
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("test_leftovers_scan_ignores_stale_overlapping_response", async () => {
    let resolveFirst!: (report: LeftoverScanReport) => void;
    let resolveSecond!: (report: LeftoverScanReport) => void;
    const firstScan = new Promise<LeftoverScanReport>((resolve) => {
      resolveFirst = resolve;
    });
    const secondScan = new Promise<LeftoverScanReport>((resolve) => {
      resolveSecond = resolve;
    });
    mockApi.scanOrphanedLeftovers
      .mockReturnValueOnce(firstScan)
      .mockReturnValueOnce(secondScan);

    const user = userEvent.setup();
    render(<StoragePage />);

    await user.click(screen.getByRole("tab", { name: "App Leftovers" }));

    // Trigger two overlapping scans in the same render batch (Scan button + Footprint tab switch)
    const scanBtn = screen.getByRole("button", { name: "Scan for Leftovers" });
    const footprintBtn = screen.getByRole("button", {
      name: "Installed App Footprint Inspector",
    });
    act(() => {
      scanBtn.click();
      footprintBtn.click();
    });
    expect(mockApi.scanOrphanedLeftovers).toHaveBeenCalledTimes(2);

    // Switch back to orphaned view so we can observe the rendered list
    await user.click(
      screen.getByRole("button", { name: "Orphaned App Leftovers" }),
    );

    // Resolve the newer scan (#2) first with a distinct report
    const newerReport: LeftoverScanReport = {
      ...SAMPLE_LEFTOVER_REPORT,
      orphaned_items: [
        {
          id: "leftover-newer",
          app_name: "NewerScanApp",
          kind: "OrphanedAppData",
          path: "C:\\Users\\alice\\AppData\\Roaming\\NewerScanApp",
          size_bytes: 8 * MIB,
          orphaned: true,
          summary: {
            key: "leftovers.orphaned_summary",
            params: { name: "NewerScanApp", size: "8.0 MB" },
          },
        },
      ],
      total_orphaned_bytes: 8 * MIB,
    };
    await act(async () => {
      resolveSecond(newerReport);
      await Promise.resolve();
    });
    await waitFor(() => {
      expect(screen.getByText("NewerScanApp")).toBeInTheDocument();
    });

    // Stale scan (#1) resolving late must NOT overwrite scan (#2)'s results
    await act(async () => {
      resolveFirst(SAMPLE_LEFTOVER_REPORT);
      await Promise.resolve();
    });
    expect(screen.getByText("NewerScanApp")).toBeInTheDocument();
    expect(screen.queryByText("OldUninstalledTool")).not.toBeInTheDocument();
  });
});
