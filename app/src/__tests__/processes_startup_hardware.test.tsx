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
  AppDataInfo,
  AppSettings,
  HardwareHealthReport,
  ProcessSnapshot,
  StartupEntry,
} from "../types/krait";

const mockApi = vi.hoisted(() => ({
  sampleProcesses: vi.fn(),
  controlProcess: vi.fn(),
  unfreezeAllProcesses: vi.fn(),
  revealPath: vi.fn(),
  listStartupEntries: vi.fn(),
  toggleStartupEntry: vi.fn(),
  getHardwareHealth: vi.fn(),
  saveSettings: vi.fn(),
  listExclusions: vi.fn(),
  addExclusion: vi.fn(),
  removeExclusion: vi.fn(),
  pickDirectory: vi.fn(),
  getAppDataInfo: vi.fn(),
  openMacosFdaSettings: vi.fn(),
}));

vi.mock("../api/tauri", () => ({
  kraitApi: mockApi,
}));

import { i18n } from "../i18n";
import { HardwarePage } from "../pages/HardwarePage";
import { ProcessesPage } from "../pages/ProcessesPage";
import { SettingsPage } from "../pages/SettingsPage";
import { StartupPage } from "../pages/StartupPage";

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;

const BASE_PROCESS_SNAPSHOT: ProcessSnapshot = {
  raw: [
    {
      pid: 101,
      parent_pid: 1,
      name: "chrome.exe",
      exe_path: "C:\\Program Files\\Google\\Chrome\\chrome.exe",
      cpu_percent: 22.5,
      memory_bytes: 900 * MIB,
      disk_write_bytes_per_sec: 2 * MIB,
      disk_written_total_bytes: 50 * MIB,
      is_frozen: false,
      is_throttled: false,
      is_protected: false,
      hogs: ["Cpu", "Memory"],
    },
    {
      pid: 102,
      parent_pid: 101,
      name: "chrome.exe",
      exe_path: "C:\\Program Files\\Google\\Chrome\\chrome.exe",
      cpu_percent: 12.0,
      memory_bytes: 600 * MIB,
      disk_write_bytes_per_sec: 1 * MIB,
      disk_written_total_bytes: 20 * MIB,
      is_frozen: false,
      is_throttled: false,
      is_protected: false,
      hogs: ["Memory"],
    },
    {
      pid: 200,
      parent_pid: 1,
      name: "ffmpeg.exe",
      exe_path: "C:\\Tools\\ffmpeg.exe",
      cpu_percent: 65.0,
      memory_bytes: 400 * MIB,
      disk_write_bytes_per_sec: 15 * MIB,
      disk_written_total_bytes: 500 * MIB,
      is_frozen: false,
      is_throttled: false,
      is_protected: false,
      hogs: ["Cpu", "DiskWrite"],
    },
    {
      pid: 4,
      parent_pid: null,
      name: "System",
      exe_path: null,
      cpu_percent: 1.5,
      memory_bytes: 128 * MIB,
      disk_write_bytes_per_sec: 0,
      disk_written_total_bytes: 0,
      is_frozen: false,
      is_throttled: false,
      is_protected: true,
      hogs: [],
    },
  ],
  groups: [
    {
      app_name: "chrome.exe",
      exe_path: "C:\\Program Files\\Google\\Chrome\\chrome.exe",
      pids: [101, 102],
      total_cpu_percent: 34.5,
      total_memory_bytes: 1500 * MIB,
      total_disk_write_bytes_per_sec: 3 * MIB,
      any_frozen: false,
      any_throttled: false,
      is_protected: false,
      hogs: ["Cpu", "Memory"],
    },
    {
      app_name: "ffmpeg.exe",
      exe_path: "C:\\Tools\\ffmpeg.exe",
      pids: [200],
      total_cpu_percent: 65.0,
      total_memory_bytes: 400 * MIB,
      total_disk_write_bytes_per_sec: 15 * MIB,
      any_frozen: false,
      any_throttled: false,
      is_protected: false,
      hogs: ["Cpu", "DiskWrite"],
    },
    {
      app_name: "System",
      exe_path: null,
      pids: [4],
      total_cpu_percent: 1.5,
      total_memory_bytes: 128 * MIB,
      total_disk_write_bytes_per_sec: 0,
      any_frozen: false,
      any_throttled: false,
      is_protected: true,
      hogs: [],
    },
  ],
  heavy_disk_writers: [],
};

const FROZEN_PROCESS_SNAPSHOT: ProcessSnapshot = {
  ...BASE_PROCESS_SNAPSHOT,
  raw: BASE_PROCESS_SNAPSHOT.raw.map((proc) =>
    proc.pid === 200 ? { ...proc, is_frozen: true } : proc,
  ),
  groups: BASE_PROCESS_SNAPSHOT.groups.map((group) =>
    group.app_name === "ffmpeg.exe" ? { ...group, any_frozen: true } : group,
  ),
};

const SAMPLE_STARTUP_ENTRIES: StartupEntry[] = [
  {
    id: "hkcu-helper",
    name: "QuickHelper",
    command: "C:\\Users\\alice\\Downloads\\quick-helper.exe --background",
    executable_path: "C:\\Users\\alice\\Downloads\\quick-helper.exe",
    declared_publisher: "Example Studio",
    verified_signature: false,
    signature_status: { status: "Unsigned" },
    origin: "UserTempOrDownloads",
    impact: "High",
    impact_is_estimate: true,
    scope: "User",
    source_kind: "Registry Run",
    source_location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    enabled: true,
    requires_elevation: false,
  },
  {
    id: "hklm-audio",
    name: "AudioTray",
    command: "C:\\Program Files\\AudioVendor\\tray.exe",
    executable_path: "C:\\Program Files\\AudioVendor\\tray.exe",
    declared_publisher: "AudioVendor Inc.",
    verified_signature: true,
    signature_status: {
      status: "Verified",
      publisher: "AudioVendor Inc.",
      authority: "DigiCert",
    },
    origin: "StandardInstallDir",
    impact: "Low",
    impact_is_estimate: true,
    scope: "System",
    source_kind: "Registry Run",
    source_location: "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    enabled: true,
    requires_elevation: true,
  },
];

const INITIAL_HARDWARE_REPORT: HardwareHealthReport = {
  drives: [
    {
      name: "NVMe SSD",
      mount_point: "C:\\",
      file_system: "NTFS",
      total_bytes: 1000 * GIB,
      available_bytes: 420 * GIB,
      is_removable: false,
      basic_health: "Healthy",
    },
  ],
  smart: [],
  smart_requires_elevation: true,
  heavy_disk_writers: [
    {
      pid: 200,
      parent_pid: 1,
      name: "ffmpeg.exe",
      exe_path: "C:\\Tools\\ffmpeg.exe",
      cpu_percent: 65,
      memory_bytes: 400 * MIB,
      disk_write_bytes_per_sec: 25 * MIB,
      disk_written_total_bytes: 2 * GIB,
      is_frozen: false,
      is_throttled: false,
      is_protected: false,
      hogs: ["DiskWrite"],
    },
  ],
  battery: null,
  sleep_blockers: [],
  sleep_blockers_require_elevation: true,
};

const ELEVATED_SMART_REPORT: HardwareHealthReport = {
  ...INITIAL_HARDWARE_REPORT,
  smart: [
    {
      device_id: "nvme0",
      model: "Samsung 990 Pro",
      healthy: true,
      temperature_celsius: 39,
      wear_percent_used: 4,
      power_on_hours: 1240,
      media_errors: 0,
    },
  ],
  smart_requires_elevation: false,
};

const BASE_SETTINGS: AppSettings = {
  locale: "en",
  theme: "System",
  stale_days_threshold: 30,
  large_file_min_mb: 100,
  duplicate_min_mb: 1,
};

const BASE_APP_DATA: AppDataInfo = {
  data_dir: "C:\\Users\\alice\\AppData\\Local\\Krait",
  version: "0.1.0",
  background_service_installed: false,
};

describe("Processes, Startup, Hardware & Settings pages", () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  beforeEach(async () => {
    await i18n.changeLanguage("en");
    mockApi.sampleProcesses.mockResolvedValue(BASE_PROCESS_SNAPSHOT);
    mockApi.controlProcess.mockResolvedValue(undefined);
    mockApi.unfreezeAllProcesses.mockResolvedValue([200]);
    mockApi.revealPath.mockResolvedValue(undefined);
    mockApi.listStartupEntries.mockResolvedValue(SAMPLE_STARTUP_ENTRIES);
    mockApi.toggleStartupEntry.mockImplementation(
      async (entry: StartupEntry, enabled: boolean) => ({
        ...entry,
        enabled,
      }),
    );
    mockApi.getHardwareHealth.mockResolvedValue(INITIAL_HARDWARE_REPORT);
    mockApi.saveSettings.mockResolvedValue(undefined);
    mockApi.listExclusions.mockResolvedValue(["C:\\Users\\alice\\Keep"]);
    mockApi.addExclusion.mockResolvedValue(undefined);
    mockApi.removeExclusion.mockResolvedValue(undefined);
    mockApi.pickDirectory.mockResolvedValue("D:\\Backups");
    mockApi.getAppDataInfo.mockResolvedValue(BASE_APP_DATA);
    mockApi.openMacosFdaSettings.mockResolvedValue(undefined);
  });

  it("test_processes_grouping_toggle_freeze_and_protected_guard", async () => {
    mockApi.sampleProcesses
      .mockResolvedValueOnce(BASE_PROCESS_SNAPSHOT)
      .mockResolvedValueOnce(FROZEN_PROCESS_SNAPSHOT)
      .mockResolvedValue(BASE_PROCESS_SNAPSHOT);

    const user = userEvent.setup();
    const { unmount } = render(<ProcessesPage />);

    // Default view is App-grouped, merging Chrome PIDs 101 and 102 into one row
    await waitFor(() => {
      expect(screen.getByText("chrome.exe")).toBeInTheDocument();
    });
    expect(screen.getAllByText("chrome.exe")).toHaveLength(1);
    expect(screen.getByText("2 processes")).toBeInTheDocument();

    // Freeze ffmpeg.exe and verify Unfreeze All appears and works
    const ffmpegCard = screen.getByTestId("process-group-ffmpeg.exe");
    await user.click(
      within(ffmpegCard).getByRole("button", { name: "Freeze" }),
    );

    await waitFor(() => {
      expect(mockApi.controlProcess).toHaveBeenCalledWith(
        200,
        "ffmpeg.exe",
        "Freeze",
        false,
      );
      expect(
        screen.getByRole("button", { name: "Unfreeze All" }),
      ).toBeInTheDocument();
    });
    expect(within(ffmpegCard).getByText("Frozen")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Unfreeze All" }));
    await waitFor(() => {
      expect(mockApi.unfreezeAllProcesses).toHaveBeenCalledWith(false);
    });

    // Protected OS process controls are disabled in grouped view
    const systemCard = screen.getByTestId("process-group-System");
    expect(
      within(systemCard).getByRole("button", { name: "Freeze" }),
    ).toBeDisabled();
    expect(
      within(systemCard).getByRole("button", { name: "Eco-Throttle" }),
    ).toBeDisabled();
    expect(
      within(systemCard).getByRole("button", { name: "Terminate" }),
    ).toBeDisabled();

    // Terminate requires ConfirmModal confirmation before invoking IPC
    await user.click(
      within(ffmpegCard).getByRole("button", { name: "Terminate" }),
    );
    const dialog = screen.getByRole("dialog");
    expect(mockApi.controlProcess).not.toHaveBeenCalledWith(
      200,
      "ffmpeg.exe",
      "Terminate",
      false,
    );
    await user.click(
      within(dialog).getByRole("button", { name: "Terminate" }),
    );
    await waitFor(() => {
      expect(mockApi.controlProcess).toHaveBeenCalledWith(
        200,
        "ffmpeg.exe",
        "Terminate",
        false,
      );
    });

    // Switch to flat process list (@tanstack/react-table + @tanstack/react-virtual)
    await user.click(screen.getByRole("button", { name: "All processes" }));
    await waitFor(() => {
      expect(screen.getByRole("table")).toBeInTheDocument();
      expect(screen.getByText("101")).toBeInTheDocument();
      expect(screen.getByText("102")).toBeInTheDocument();
    });

    const systemRow = screen.getByTestId("process-row-4");
    expect(
      within(systemRow).getByRole("button", { name: "Freeze" }),
    ).toBeDisabled();
    expect(
      within(systemRow).getByRole("button", { name: "Eco-Throttle" }),
    ).toBeDisabled();
    expect(
      within(systemRow).getByRole("button", { name: "Terminate" }),
    ).toBeDisabled();

    unmount();
  });

  it("test_processes_cleans_up_polling_timer_on_unmount", async () => {
    vi.useFakeTimers();
    const { unmount } = render(<ProcessesPage />);

    await act(async () => {
      await Promise.resolve();
    });
    expect(mockApi.sampleProcesses).toHaveBeenCalledTimes(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(mockApi.sampleProcesses).toHaveBeenCalledTimes(2);

    unmount();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(6000);
    });
    expect(mockApi.sampleProcesses).toHaveBeenCalledTimes(2);
  });

  it("test_startup_displays_real_signature_statuses_and_toggles_reversibly", async () => {
    const user = userEvent.setup();
    render(<StartupPage />);

    await waitFor(() => {
      expect(screen.getByText("QuickHelper")).toBeInTheDocument();
      expect(screen.getByText("AudioTray")).toBeInTheDocument();
    });

    // Path origin + real cryptographic signature badges
    expect(
      screen.getByText("User Temp / Downloads — review"),
    ).toBeInTheDocument();
    expect(screen.getByText("Standard Program Folder")).toBeInTheDocument();
    expect(screen.getByText("Unsigned")).toBeInTheDocument();
    expect(screen.getByText("Verified: AudioVendor Inc.")).toBeInTheDocument();
    expect(screen.getByText("Authority: DigiCert")).toBeInTheDocument();
    expect(
      screen.queryByText(/cryptographic verification arrives in Wave 2/i),
    ).not.toBeInTheDocument();

    // Estimated impact copy
    expect(screen.getByText("Estimated impact: High")).toBeInTheDocument();

    // Expand command details
    const quickCard = screen.getByTestId("startup-entry-hkcu-helper");
    await user.click(within(quickCard).getByText("Details"));
    expect(
      within(quickCard).getByText(
        "C:\\Users\\alice\\Downloads\\quick-helper.exe --background",
      ),
    ).toBeVisible();

    // Toggle user startup entry cleanly
    const toggle = within(quickCard).getByRole("switch");
    expect(toggle).toHaveAttribute("aria-checked", "true");
    await user.click(toggle);

    await waitFor(() => {
      expect(mockApi.toggleStartupEntry).toHaveBeenCalledWith(
        SAMPLE_STARTUP_ENTRIES[0],
        false,
        false,
      );
      expect(toggle).toHaveAttribute("aria-checked", "false");
    });
  });

  it("test_hardware_handles_desktop_no_battery_and_smart_elevation_button", async () => {
    mockApi.getHardwareHealth
      .mockResolvedValueOnce(INITIAL_HARDWARE_REPORT)
      .mockResolvedValueOnce(ELEVATED_SMART_REPORT)
      .mockResolvedValueOnce({
        ...ELEVATED_SMART_REPORT,
        sleep_blockers: [
          {
            category: "DISPLAY",
            process_or_source: "video-player.exe",
            reason: "Playing video",
          },
        ],
        sleep_blockers_require_elevation: false,
      });

    const user = userEvent.setup();
    render(<HardwarePage />);

    await waitFor(() => {
      expect(screen.getByText("NVMe SSD")).toBeInTheDocument();
    });

    // Initial load must NEVER request elevation automatically
    expect(mockApi.getHardwareHealth).toHaveBeenCalledTimes(1);
    expect(mockApi.getHardwareHealth).toHaveBeenNthCalledWith(1, false, false);

    // Desktop PC with battery == null renders calm copy
    expect(
      screen.getByText("No battery detected on this system."),
    ).toBeInTheDocument();

    // Heavy disk writer appears honestly
    expect(screen.getByText("ffmpeg.exe")).toBeInTheDocument();

    // Clicking Inspect Detailed S.M.A.R.T. triggers getHardwareHealth(true, true)
    await user.click(
      screen.getByRole("button", { name: "Inspect Detailed S.M.A.R.T." }),
    );

    await waitFor(() => {
      expect(mockApi.getHardwareHealth).toHaveBeenNthCalledWith(2, true, true);
      expect(screen.getByText("Samsung 990 Pro")).toBeInTheDocument();
    });
    expect(screen.getByText("39 °C")).toBeInTheDocument();
    expect(screen.getByText("4%")).toBeInTheDocument();
    expect(screen.getByText("1240 h")).toBeInTheDocument();
    expect(screen.getByText("0")).toBeInTheDocument();

    // Clicking sleep blockers check triggers getHardwareHealth(false, true)
    await user.click(
      screen.getByRole("button", { name: "Check with administrator approval" }),
    );
    await waitFor(() => {
      expect(mockApi.getHardwareHealth).toHaveBeenNthCalledWith(3, false, true);
      expect(screen.getByText("video-player.exe")).toBeInTheDocument();
    });
  });

  it("test_settings_persists_exclusions_thresholds_and_switches_language", async () => {
    const onSettingsChange = vi.fn(async (next: AppSettings) => {
      await i18n.changeLanguage(next.locale);
      await mockApi.saveSettings(next);
    });

    const user = userEvent.setup();
    const { rerender } = render(
      <SettingsPage
        settings={BASE_SETTINGS}
        macosFdaStatus={null}
        onSettingsChange={onSettingsChange}
        onOpenMacosFdaSettings={mockApi.openMacosFdaSettings}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText("C:\\Users\\alice\\Keep")).toBeInTheDocument();
      expect(
        screen.getByText("C:\\Users\\alice\\AppData\\Local\\Krait"),
      ).toBeInTheDocument();
    });

    // macOS card hidden when macosFdaStatus === null
    expect(
      screen.queryByText("Optional: Full Disk Access on macOS"),
    ).not.toBeInTheDocument();

    // Uninstall transparency info
    expect(screen.getByText("0.1.0")).toBeInTheDocument();
    expect(
      screen.getByText("Background services installed: 0"),
    ).toBeInTheDocument();
    expect(screen.getByText("Cloud telemetry: None")).toBeInTheDocument();

    // Update scan threshold and save
    const staleInput = screen.getByLabelText("Stale file threshold (days)");
    fireEvent.change(staleInput, { target: { value: "60" } });
    await user.click(screen.getByRole("button", { name: "Save scan defaults" }));

    await waitFor(() => {
      expect(mockApi.saveSettings).toHaveBeenCalledWith({
        ...BASE_SETTINGS,
        stale_days_threshold: 60,
      });
    });

    // Add exclusion via manual input and remove existing exclusion
    const exclInput = screen.getByPlaceholderText("Enter path to exclude...");
    await user.type(exclInput, "E:\\Archive");
    await user.click(screen.getByRole("button", { name: "Add exclusion" }));
    await waitFor(() => {
      expect(mockApi.addExclusion).toHaveBeenCalledWith("E:\\Archive");
      expect(screen.getByText("E:\\Archive")).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole("button", {
        name: "Remove exclusion C:\\Users\\alice\\Keep",
      }),
    );
    await waitFor(() => {
      expect(mockApi.removeExclusion).toHaveBeenCalledWith(
        "C:\\Users\\alice\\Keep",
      );
      expect(
        screen.queryByText("C:\\Users\\alice\\Keep"),
      ).not.toBeInTheDocument();
    });

    // Switch language to Russian
    await user.selectOptions(screen.getByLabelText(/language/i), "ru");
    await waitFor(() => {
      expect(mockApi.saveSettings).toHaveBeenCalledWith({
        ...BASE_SETTINGS,
        locale: "ru",
      });
      expect(screen.getByText("Язык")).toBeInTheDocument();
    });

    // Show macOS FDA card only when macosFdaStatus !== null
    rerender(
      <SettingsPage
        settings={{ ...BASE_SETTINGS, locale: "en" }}
        macosFdaStatus={false}
        onSettingsChange={onSettingsChange}
        onOpenMacosFdaSettings={mockApi.openMacosFdaSettings}
      />,
    );
    await act(async () => {
      await i18n.changeLanguage("en");
    });
    expect(
      screen.getByText("Optional: Full Disk Access on macOS"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Full Disk Access is not enabled"),
    ).toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "Open Privacy & Security Settings" }),
    );
    expect(mockApi.openMacosFdaSettings).toHaveBeenCalledTimes(1);
  });

  it("test_hardware_localizes_unknown_drive_health_and_guards_overlapping_refresh", async () => {
    let resolveRefresh!: (value: HardwareHealthReport) => void;
    const deferredRefresh = new Promise<HardwareHealthReport>((resolve) => {
      resolveRefresh = resolve;
    });

    const unknownDriveReport: HardwareHealthReport = {
      ...INITIAL_HARDWARE_REPORT,
      drives: [
        {
          ...INITIAL_HARDWARE_REPORT.drives[0]!,
          basic_health: "unknown",
        },
      ],
    };

    const fullElevatedReport: HardwareHealthReport = {
      ...unknownDriveReport,
      smart: ELEVATED_SMART_REPORT.smart,
      smart_requires_elevation: false,
      sleep_blockers: [
        {
          category: "DISPLAY",
          process_or_source: "video-player.exe",
          reason: "Playing video",
        },
      ],
      sleep_blockers_require_elevation: false,
    };

    mockApi.getHardwareHealth
      .mockResolvedValueOnce(unknownDriveReport)
      .mockResolvedValueOnce(fullElevatedReport)
      .mockReturnValueOnce(deferredRefresh);

    const user = userEvent.setup();
    render(<HardwarePage />);

    // "unknown" renders localized in neutral slate pill, never raw "unknown" or green emerald
    await waitFor(() => {
      expect(screen.getByText("Health unknown")).toBeInTheDocument();
    });
    expect(screen.queryByText("unknown")).not.toBeInTheDocument();
    const badge = screen.getByText("Health unknown");
    expect(badge.className).toContain("slate");
    expect(badge.className).not.toContain("emerald");

    // Switch locale to Russian and confirm localized unknown health string updates
    await act(async () => {
      await i18n.changeLanguage("ru");
    });
    expect(screen.getByText("Статус неизвестен")).toBeInTheDocument();
    await act(async () => {
      await i18n.changeLanguage("en");
    });

    // Load both S.M.A.R.T. and sleep blockers, then trigger overlapping unprivileged refresh
    await user.click(
      screen.getByRole("button", { name: "Inspect Detailed S.M.A.R.T." }),
    );
    await waitFor(() => {
      expect(screen.getByText("Samsung 990 Pro")).toBeInTheDocument();
      expect(screen.getByText("video-player.exe")).toBeInTheDocument();
    });

    const refreshButtons = screen.getAllByRole("button", { name: /Refresh/i });
    await user.click(refreshButtons[0]!);

    // Both Refresh buttons are disabled while the request is in flight
    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Refresh" }),
      ).toBeDisabled();
      expect(
        screen.getByRole("button", { name: "Refresh Sleep Blockers" }),
      ).toBeDisabled();
    });

    // Unprivileged refresh returning empty/elevation-required preserves both S.M.A.R.T. and sleep blockers
    await act(async () => {
      resolveRefresh(unknownDriveReport);
    });
    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Refresh" }),
      ).toBeEnabled();
    });
    expect(screen.getByText("Samsung 990 Pro")).toBeInTheDocument();
    expect(screen.getByText("video-player.exe")).toBeInTheDocument();
  });

  it("test_settings_surfaces_language_save_error_at_top_level", async () => {
    const onSettingsChange = vi.fn().mockRejectedValueOnce({
      code: "io_error",
      message: { key: "error.io", params: { detail: "disk full" } },
    });

    const user = userEvent.setup();
    render(
      <SettingsPage
        settings={BASE_SETTINGS}
        macosFdaStatus={null}
        onSettingsChange={onSettingsChange}
        onOpenMacosFdaSettings={mockApi.openMacosFdaSettings}
      />,
    );

    await user.selectOptions(screen.getByLabelText(/language/i), "ru");

    await waitFor(() => {
      const alert = screen.getByRole("alert");
      expect(alert).toHaveTextContent("Could not save settings");
      expect(alert.closest("form")).toBeNull();
    });
  });

  it("test_settings_rejects_oversized_thresholds_with_friendly_validation", async () => {
    const onSettingsChange = vi.fn();
    const user = userEvent.setup();
    render(
      <SettingsPage
        settings={BASE_SETTINGS}
        macosFdaStatus={null}
        onSettingsChange={onSettingsChange}
        onOpenMacosFdaSettings={mockApi.openMacosFdaSettings}
      />,
    );

    const staleInput = screen.getByLabelText("Stale file threshold (days)");
    fireEvent.change(staleInput, { target: { value: "36501" } });
    await user.click(screen.getByRole("button", { name: "Save scan defaults" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("36500");
    });
    expect(onSettingsChange).not.toHaveBeenCalled();

    fireEvent.change(staleInput, { target: { value: "30" } });
    const largeInput = screen.getByLabelText("Large file minimum (MB)");
    fireEvent.change(largeInput, { target: { value: "1000001" } });
    await user.click(screen.getByRole("button", { name: "Save scan defaults" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("1000000");
    });
    expect(onSettingsChange).not.toHaveBeenCalled();
  });
});
