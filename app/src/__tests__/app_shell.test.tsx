import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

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
  getRuleDbStatus: vi.fn(),
  listQuarantine: vi.fn(),
  listAllowlist: vi.fn(),
  listExclusions: vi.fn(),
  addExclusion: vi.fn(),
  removeExclusion: vi.fn(),
  pickDirectory: vi.fn(),
  getAppDataInfo: vi.fn(),
  getDaemonStatus: vi.fn(),
  setDaemonMode: vi.fn(),
  uninstallDaemonService: vi.fn(),
  getGuardSettings: vi.fn(),
  saveGuardSettings: vi.fn(),
  setSmartProfile: vi.fn(),
  getPerformanceTimeline: vi.fn(),
  listNetworkConnections: vi.fn(),
  auditNetworkConfig: vi.fn(),
  listMediaUsage: vi.fn(),
  getPrivacySettings: vi.fn(),
  savePrivacySettings: vi.fn(),
  listPrivacyAlerts: vi.fn(),
  onPrivacyAlert: vi.fn(),
  scanOrphanedLeftovers: vi.fn(),
  inspectAppFootprint: vi.fn(),
  cleanLeftoverItems: vi.fn(),
}));

vi.mock("../api/tauri", () => ({
  kraitApi: mockApi,
}));

import { App } from "../App";
import { i18n } from "../i18n";

describe("App shell", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  beforeEach(async () => {
    await i18n.changeLanguage("en");
    document.documentElement.classList.remove("dark");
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
    mockApi.getSecuritySettings.mockResolvedValue({
      download_usb_guard_enabled: true,
      cloud_lookup_enabled: false,
      malwarebazaar_enabled: true,
      virustotal_api_key_configured: false,
    });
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
    mockApi.listExclusions.mockResolvedValue([]);
    mockApi.addExclusion.mockResolvedValue(undefined);
    mockApi.removeExclusion.mockResolvedValue(undefined);
    mockApi.pickDirectory.mockResolvedValue(null);
    mockApi.getAppDataInfo.mockResolvedValue({
      data_dir: "/tmp/krait",
      version: "0.1.0",
      background_service_installed: false,
    });
    mockApi.getDaemonStatus.mockResolvedValue({
      mode: "Off",
      running: false,
      service_installed: false,
      pid: null,
      profile: "Standard",
      ipc_endpoint: "",
      uptime_secs: 0,
    });
    mockApi.getGuardSettings.mockResolvedValue({
      daemon_mode: "Off",
      active_profile: "Standard",
      idle_trap_enabled: true,
      idle_threshold_secs: 120,
      idle_cpu_threshold: 60,
      idle_gpu_threshold: 50,
      focus_throttle_hogs: false,
    });
    mockApi.setSmartProfile.mockImplementation(async (profile) => ({
      mode: "Off",
      running: false,
      service_installed: false,
      pid: null,
      profile,
      ipc_endpoint: "",
      uptime_secs: 0,
    }));
    mockApi.getPerformanceTimeline.mockResolvedValue({
      samples: [],
      spikes: [],
      gpus: [],
    });
    mockApi.listNetworkConnections.mockResolvedValue([]);
    mockApi.auditNetworkConfig.mockResolvedValue([]);
    mockApi.listMediaUsage.mockResolvedValue([]);
    mockApi.getPrivacySettings.mockResolvedValue({
      clipper_guard_enabled: false,
      sensitive_folder_watch_enabled: false,
      watched_folders: [],
    });
    mockApi.savePrivacySettings.mockImplementation(async (s) => s);
    mockApi.listPrivacyAlerts.mockResolvedValue({
      clipper_alerts: [],
      folder_alerts: [],
    });
    mockApi.onPrivacyAlert.mockResolvedValue(() => {});
    mockApi.scanOrphanedLeftovers.mockResolvedValue({
      installed_apps: [],
      orphaned_items: [],
      total_orphaned_bytes: 0,
      scanned_roots: [],
      warnings: [],
    });
    mockApi.inspectAppFootprint.mockResolvedValue({
      app: {
        id: "demo",
        display_name: "Demo",
        publisher: null,
        install_location: null,
        bundle_id: null,
      },
      data_items: [],
      startup_entries: [],
      total_bytes: 0,
    });
    mockApi.cleanLeftoverItems.mockResolvedValue({
      removed_count: 0,
      freed_bytes: 0,
      moved_to_trash_bytes: 0,
      skipped_count: 0,
      skipped_reasons: [],
    });
  });

  it("renders all 8 nav sections with no locked/Pro tabs and switches across all 4 locales", async () => {
    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Overview" })).toBeInTheDocument();
    });

    const nav = screen.getByRole("navigation");
    const buttons = nav.querySelectorAll("button");
    expect(buttons).toHaveLength(8);
    expect(screen.getByRole("button", { name: "Security & Threats" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Network & Privacy" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Storage & Cleanup" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Processes & Speed" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Startup" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Hardware & Power" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Settings" })).toBeInTheDocument();

    expect(screen.queryByText(/\bpro\b/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/locked/i)).not.toBeInTheDocument();

    // Switch across all 4 supported locales via the Settings view selector
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Settings" }));

    const langSelect = await screen.findByLabelText(/language/i);
    await user.selectOptions(langSelect, "ru");
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Обзор" })).toBeInTheDocument();
    });

    await user.selectOptions(langSelect, "es");
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Resumen" })).toBeInTheDocument();
    });

    await user.selectOptions(langSelect, "zh-CN");
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "概览" })).toBeInTheDocument();
    });
  });

  it("shows MacOsFdaBanner only when get_macos_fda_status returns false and hides when null or true", async () => {
    mockApi.getMacosFdaStatus.mockResolvedValueOnce(false);
    const { unmount } = render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Optional: Full Disk Access on macOS")).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: "Dismiss" })).toBeInTheDocument();
    unmount();

    mockApi.getMacosFdaStatus.mockResolvedValueOnce(null);
    const nullRender = render(<App />);
    await waitFor(() => {
      expect(mockApi.getMacosFdaStatus).toHaveBeenCalledTimes(2);
    });
    expect(screen.queryByText("Optional: Full Disk Access on macOS")).not.toBeInTheDocument();
    nullRender.unmount();

    mockApi.getMacosFdaStatus.mockResolvedValueOnce(true);
    render(<App />);
    await waitFor(() => {
      expect(mockApi.getMacosFdaStatus).toHaveBeenCalledTimes(3);
    });
    expect(screen.queryByText("Optional: Full Disk Access on macOS")).not.toBeInTheDocument();
  });

  it("surfaces localized error and retries with elevation in frozen-exit modal", async () => {
    let exitHandler: ((payload: { pids: number[] }) => void) | undefined;
    mockApi.onConfirmExitFrozen.mockImplementation(
      async (handler: (payload: { pids: number[] }) => void) => {
        exitHandler = handler;
        return () => {};
      },
    );
    mockApi.unfreezeAllAndQuit
      .mockRejectedValueOnce({
        code: "elevation_required",
        message: { key: "error.elevation_required" },
      })
      .mockResolvedValueOnce([4242]);

    render(<App />);
    await waitFor(() => {
      expect(mockApi.onConfirmExitFrozen).toHaveBeenCalledTimes(1);
    });

    await act(async () => {
      exitHandler?.({ pids: [4242] });
    });

    expect(
      screen.getByText(
        "Some apps are still frozen. Unfreeze them before quitting so they keep working normally.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Quit anyway" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Unfreeze all & quit" }));

    await waitFor(() => {
      expect(mockApi.unfreezeAllAndQuit).toHaveBeenNthCalledWith(1, false);
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Could not unfreeze all apps: Administrator approval is required for this action.",
      );
    });

    const retryBtn = screen.getByRole("button", {
      name: "Retry with administrator approval",
    });
    await user.click(retryBtn);
    await waitFor(() => {
      expect(mockApi.unfreezeAllAndQuit).toHaveBeenNthCalledWith(2, true);
    });
  });

  it("does not offer elevation retry in frozen-exit modal for non-elevation errors", async () => {
    let exitHandler: ((payload: { pids: number[] }) => void) | undefined;
    mockApi.onConfirmExitFrozen.mockImplementation(
      async (handler: (payload: { pids: number[] }) => void) => {
        exitHandler = handler;
        return () => {};
      },
    );
    mockApi.unfreezeAllAndQuit.mockRejectedValueOnce({
      code: "io",
      message: { key: "error.io", params: { detail: "pipe closed" } },
    });

    render(<App />);
    await waitFor(() => {
      expect(mockApi.onConfirmExitFrozen).toHaveBeenCalledTimes(1);
    });

    await act(async () => {
      exitHandler?.({ pids: [4242] });
    });

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Unfreeze all & quit" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("pipe closed");
    });
    expect(
      screen.queryByRole("button", { name: "Retry with administrator approval" }),
    ).not.toBeInTheDocument();
  });

  it("rolls back settings to latest committed value without stale closure overwrite", async () => {
    let rejectFirst!: (err: unknown) => void;
    const firstSave = new Promise<void>((_, reject) => {
      rejectFirst = reject;
    });
    mockApi.saveSettings
      .mockReturnValueOnce(firstSave)
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce({
        code: "io_error",
        message: { key: "error.io", params: { detail: "read-only" } },
      });

    render(<App />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Settings" }));

    const langSelect = await screen.findByLabelText(/language/i);
    // Edit 1 (ru) hangs, Edit 2 (es) succeeds -> committed is now "es"
    await user.selectOptions(langSelect, "ru");
    await user.selectOptions(langSelect, "es");
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Resumen" })).toBeInTheDocument();
    });

    // Late failure of Edit 1 must NOT roll back Edit 2
    await act(async () => {
      rejectFirst({
        code: "io_error",
        message: { key: "error.io", params: { detail: "stale failure" } },
      });
    });
    expect(screen.getByRole("button", { name: "Resumen" })).toBeInTheDocument();

    // Edit 3 (zh-CN) fails -> rolls back to latest committed "es", NOT initial "en"
    await user.selectOptions(langSelect, "zh-CN");
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Resumen" })).toBeInTheDocument();
      expect(screen.getByRole("alert")).toBeInTheDocument();
    });
  });

  it("retains guard alerts emitted on OverviewPage, shows sidebar badge, and displays them on SecurityPage", async () => {
    let alertHandler: ((payload: {
      target_path: string | null;
      target_pid: number | null;
      target_name: string;
      sha256: string | null;
      score: number;
      verdict: "Clean" | "Suspicious" | "Malicious";
      signature_status: { status: "Unsigned" };
      evidence: [];
      scanned_unix_secs: number;
    }) => void) | undefined;

    mockApi.onGuardAlert.mockImplementation(async (handler) => {
      alertHandler = handler;
      return () => {};
    });

    render(<App />);
    await waitFor(() => {
      expect(mockApi.onGuardAlert).toHaveBeenCalledTimes(1);
    });
    expect(
      screen.queryByTestId("sidebar-security-alert-count"),
    ).not.toBeInTheDocument();

    await act(async () => {
      alertHandler?.({
        target_path: "C:\\Users\\alice\\Downloads\\suspicious-drop.ps1",
        target_pid: null,
        target_name: "suspicious-drop.ps1",
        sha256: "b".repeat(64),
        score: 70,
        verdict: "Malicious",
        signature_status: { status: "Unsigned" },
        evidence: [],
        scanned_unix_secs: 1766666300,
      });
    });

    expect(screen.getByTestId("sidebar-security-alert-count")).toHaveTextContent(
      "1",
    );

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /Security & Threats/ }));

    await waitFor(() => {
      expect(
        screen.getByText(
          'Review "suspicious-drop.ps1" in Security & Threats before opening it.',
        ),
      ).toBeInTheDocument();
    });
  });

  it("lifts krait://privacy-alert events into the sidebar badge without reloading OverviewPage", async () => {
    let privacyHandler:
      | ((payload: {
          kind: "Clipper";
          alert: {
            id: string;
            asset: "Bitcoin";
            original_redacted: string;
            replaced_redacted: string;
            swap_latency_ms: number;
            detected_unix_secs: number;
            summary: { key: string; params: Record<string, string> };
          };
        }) => void)
      | undefined;

    mockApi.onPrivacyAlert.mockImplementation(async (handler) => {
      privacyHandler = handler;
      return () => {};
    });

    render(<App />);
    await waitFor(() => {
      expect(mockApi.onPrivacyAlert).toHaveBeenCalledTimes(1);
      expect(mockApi.getOverviewSummary).toHaveBeenCalledTimes(1);
    });
    expect(
      screen.queryByTestId("sidebar-privacy-alert-count"),
    ).not.toBeInTheDocument();

    await act(async () => {
      privacyHandler?.({
        kind: "Clipper",
        alert: {
          id: "clipper-live-1",
          asset: "Bitcoin",
          original_redacted: "bc1q…9xyz",
          replaced_redacted: "bc1q…evil",
          swap_latency_ms: 120,
          detected_unix_secs: 1766666400,
          summary: {
            key: "clipper.alert_summary",
            params: {
              asset: "Bitcoin",
              original: "bc1q…9xyz",
              replaced: "bc1q…evil",
              ms: "120",
            },
          },
        },
      });
    });

    expect(
      screen.getByTestId("sidebar-privacy-alert-count"),
    ).toHaveTextContent("1");
    expect(mockApi.getOverviewSummary).toHaveBeenCalledTimes(1);
  });

  it("surfaces a dismissible error notice when switching smart profile rejects", async () => {
    mockApi.setSmartProfile.mockRejectedValueOnce({
      code: "io",
      message: { key: "error.io", params: { detail: "ipc unavailable" } },
    });

    const user = userEvent.setup();
    render(<App />);

    const afkBtn = await screen.findByRole("button", { name: "AFK Guard" });
    await user.click(afkBtn);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("ipc unavailable");

    await user.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});
