import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import type {
  CachePreview,
  CleanupSummary,
  DiskScanReport,
  DuplicateGroup,
  OverviewSummary,
} from "../types/krait";

const mockApi = vi.hoisted(() => ({
  getOverviewSummary: vi.fn(),
  previewSafeCaches: vi.fn(),
  applySafeCaches: vi.fn(),
  startDiskScan: vi.fn(),
  cancelDiskScan: vi.fn(),
  startDuplicateScan: vi.fn(),
  cancelDuplicateScan: vi.fn(),
  executeUserFileCleanup: vi.fn(),
  revealPath: vi.fn(),
  addExclusion: vi.fn(),
  pickDirectory: vi.fn(),
  onDiskScanProgress: vi.fn(),
  onDuplicateScanProgress: vi.fn(),
}));

vi.mock("../api/tauri", () => ({
  kraitApi: mockApi,
}));

import { i18n } from "../i18n";
import { OverviewPage } from "../pages/OverviewPage";
import { StoragePage } from "../pages/StoragePage";
import { formatBytes } from "../utils/format";

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;

const BASE_OVERVIEW: OverviewSummary = {
  reclaimable_cache_bytes: 120 * MIB,
  cache_categories_count: 2,
  active_startup_count: 4,
  total_processes: 84,
  resource_hog_count: 0,
  cpu_usage_percent: 12.4,
  memory_used_bytes: 6 * GIB,
  memory_total_bytes: 16 * GIB,
  drives: [
    {
      name: "System SSD",
      mount_point: "C:\\",
      file_system: "NTFS",
      total_bytes: 512 * GIB,
      available_bytes: 280 * GIB,
      is_removable: false,
      basic_health: "Healthy",
    },
  ],
  battery: {
    charge_percent: 88,
    is_charging: false,
    health_percent: 94,
    cycle_count: 110,
    design_capacity_mwh: 60000,
    full_charge_capacity_mwh: 56400,
  },
  has_critical_issue: false,
  security_rule_count: 14,
  security_using_bundled_starter: true,
  download_usb_guard_enabled: true,
  quarantine_count: 0,
};

const SAMPLE_DISK_REPORT: DiskScanReport = {
  root_tree: {
    name: "Downloads",
    path: "/Users/alice/Downloads",
    total_bytes: 500 * MIB,
    file_count: 3,
    is_dir: true,
    children: [
      {
        name: "installers",
        path: "/Users/alice/Downloads/installers",
        total_bytes: 300 * MIB,
        file_count: 2,
        is_dir: true,
        children: [
          {
            name: "old-installer.dmg",
            path: "/Users/alice/Downloads/installers/old-installer.dmg",
            total_bytes: 200 * MIB,
            file_count: 1,
            is_dir: false,
            children: [],
          },
          {
            name: "archive.zip",
            path: "/Users/alice/Downloads/installers/archive.zip",
            total_bytes: 100 * MIB,
            file_count: 1,
            is_dir: false,
            children: [],
          },
        ],
      },
      {
        name: "huge-video.mp4",
        path: "/Users/alice/Downloads/huge-video.mp4",
        total_bytes: 200 * MIB,
        file_count: 1,
        is_dir: false,
        children: [],
      },
    ],
  },
  stale_items: [
    {
      path: "/Users/alice/Downloads/installers/old-installer.dmg",
      name: "old-installer.dmg",
      size_bytes: 200 * MIB,
      modified_unix_secs: 1700000000,
      category: "OldInstallerOrArchive",
      is_dir: false,
    },
    {
      path: "/Users/alice/Downloads/installers/archive.zip",
      name: "archive.zip",
      size_bytes: 100 * MIB,
      modified_unix_secs: 1705000000,
      category: "OldInstallerOrArchive",
      is_dir: false,
    },
    {
      path: "/Users/alice/Downloads/huge-video.mp4",
      name: "huge-video.mp4",
      size_bytes: 200 * MIB,
      modified_unix_secs: 1702000000,
      category: "LargeUntouched",
      is_dir: false,
    },
  ],
  total_scanned_files: 3,
  total_scanned_bytes: 500 * MIB,
  skipped_entries: 0,
  cancelled: false,
};

const SAMPLE_DUPLICATES: DuplicateGroup[] = [
  {
    hash: "sha256-abc123",
    size_bytes: 50 * MIB,
    files: [
      {
        path: "/Users/alice/Photos/trip-oldest.jpg",
        modified_unix_secs: 1690000000,
      },
      {
        path: "/Users/alice/Photos/trip-middle.jpg",
        modified_unix_secs: 1700000000,
      },
      {
        path: "/Users/alice/Photos/trip-newest.jpg",
        modified_unix_secs: 1710000000,
      },
    ],
  },
];

describe("OverviewPage & StoragePage", () => {
  afterEach(() => {
    cleanup();
  });

  beforeEach(async () => {
    await i18n.changeLanguage("en");
    mockApi.getOverviewSummary.mockResolvedValue(BASE_OVERVIEW);
    mockApi.previewSafeCaches.mockResolvedValue([]);
    mockApi.applySafeCaches.mockResolvedValue({
      removed_count: 1,
      freed_bytes: 10 * MIB,
      moved_to_trash_bytes: 0,
      skipped_count: 0,
      skipped_reasons: [],
    } satisfies CleanupSummary);
    mockApi.startDiskScan.mockResolvedValue(SAMPLE_DISK_REPORT);
    mockApi.cancelDiskScan.mockResolvedValue(undefined);
    mockApi.startDuplicateScan.mockResolvedValue(SAMPLE_DUPLICATES);
    mockApi.cancelDuplicateScan.mockResolvedValue(undefined);
    mockApi.executeUserFileCleanup.mockResolvedValue({
      removed_count: 2,
      freed_bytes: 0,
      moved_to_trash_bytes: 300 * MIB,
      skipped_count: 0,
      skipped_reasons: [],
    } satisfies CleanupSummary);
    mockApi.revealPath.mockResolvedValue(undefined);
    mockApi.addExclusion.mockResolvedValue(undefined);
    mockApi.pickDirectory.mockResolvedValue("/Users/alice/Downloads");
    mockApi.onDiskScanProgress.mockResolvedValue(() => {});
    mockApi.onDuplicateScanProgress.mockResolvedValue(() => {});
  });

  it("test_overview_renders_calm_status_and_quick_health_check", async () => {
    const onNavigate = vi.fn();
    mockApi.previewSafeCaches.mockResolvedValueOnce([
      {
        id: "os_temp",
        category: "OsTemp",
        label: { key: "cache.os_temp.label" },
        description: { key: "cache.os_temp.desc" },
        is_dev_cache: false,
        is_docker_prune: false,
        file_count: 12,
        total_bytes: 150 * MIB,
        sample_paths: ["/tmp/a"],
      } satisfies CachePreview,
    ]);

    render(<OverviewPage onNavigate={onNavigate} />);

    await waitFor(() => {
      expect(screen.getByText("All good")).toBeInTheDocument();
    });

    expect(
      screen.getByText("Reclaimable Cache & Clutter"),
    ).toBeInTheDocument();
    expect(screen.getByText("Security & Protection")).toBeInTheDocument();
    expect(screen.getByText("Current CPU / RAM Load")).toBeInTheDocument();
    expect(screen.getByText("Active Startup Items")).toBeInTheDocument();
    expect(screen.getByText("Disk & Battery Health")).toBeInTheDocument();
    expect(screen.getByText(formatBytes(120 * MIB))).toBeInTheDocument();

    const user = userEvent.setup();
    await user.click(
      screen.getByRole("button", { name: "Quick Health Check" }),
    );

    await waitFor(() => {
      expect(mockApi.getOverviewSummary).toHaveBeenCalledTimes(2);
      expect(mockApi.previewSafeCaches).toHaveBeenCalledTimes(1);
    });
    expect(screen.getByText("Quick health check updated")).toBeInTheDocument();

    // Navigate via actionable card link
    const storageCard = screen
      .getByText("Reclaimable Cache & Clutter")
      .closest("button");
    expect(storageCard).not.toBeNull();
    await user.click(storageCard!);
    expect(onNavigate).toHaveBeenCalledWith("storage");
  });

  it("test_stale_files_nothing_preselected_and_sticky_bar_updates_live", async () => {
    const user = userEvent.setup();
    render(<StoragePage />);

    await user.click(
      screen.getByRole("tab", { name: "Stale & Large Files" }),
    );
    await user.click(screen.getByRole("button", { name: "Add folder" }));
    await user.click(screen.getByRole("button", { name: "Scan" }));

    await waitFor(() => {
      expect(
        screen.getByRole("checkbox", {
          name: "Select /Users/alice/Downloads/installers/old-installer.dmg",
        }),
      ).toBeInTheDocument();
      expect(
        screen.getByRole("checkbox", {
          name: "Select /Users/alice/Downloads/installers/archive.zip",
        }),
      ).toBeInTheDocument();
      expect(
        screen.getByRole("checkbox", {
          name: "Select /Users/alice/Downloads/huge-video.mp4",
        }),
      ).toBeInTheDocument();
    });

    const cb1 = screen.getByRole("checkbox", {
      name: "Select /Users/alice/Downloads/installers/old-installer.dmg",
    });
    const cb2 = screen.getByRole("checkbox", {
      name: "Select /Users/alice/Downloads/installers/archive.zip",
    });
    const cb3 = screen.getByRole("checkbox", {
      name: "Select /Users/alice/Downloads/huge-video.mp4",
    });

    expect(cb1).not.toBeChecked();
    expect(cb2).not.toBeChecked();
    expect(cb3).not.toBeChecked();

    const trashBtn = screen.getByRole("button", { name: "Move to Trash" });
    const permBtn = screen.getByRole("button", { name: "Delete Permanently" });
    expect(trashBtn).toBeDisabled();
    expect(permBtn).toBeDisabled();

    await user.click(cb1);
    await user.click(cb2);

    expect(
      screen.getByText(`2 selected · ${formatBytes(300 * MIB)}`),
    ).toBeInTheDocument();
    expect(trashBtn).toBeEnabled();
    expect(permBtn).toBeEnabled();

    await user.click(trashBtn);

    await waitFor(() => {
      expect(mockApi.executeUserFileCleanup).toHaveBeenCalledWith(
        [
          "/Users/alice/Downloads/installers/old-installer.dmg",
          "/Users/alice/Downloads/installers/archive.zip",
        ],
        "Trash",
        "stale",
      );
      expect(screen.getByText("Cleanup Summary")).toBeInTheDocument();
    });
    expect(screen.getByText("Processed items: 2")).toBeInTheDocument();
    expect(
      screen.getByText(`Moved to Trash: ${formatBytes(300 * MIB)}`),
    ).toBeInTheDocument();
  });

  it("test_delete_permanently_requires_irreversible_confirmation_and_shows_summary", async () => {
    mockApi.executeUserFileCleanup.mockResolvedValueOnce({
      removed_count: 1,
      freed_bytes: 200 * MIB,
      moved_to_trash_bytes: 0,
      skipped_count: 1,
      skipped_reasons: [{ key: "cleanup.skipped_locked" }],
    } satisfies CleanupSummary);

    const user = userEvent.setup();
    render(<StoragePage />);

    await user.click(
      screen.getByRole("tab", { name: "Stale & Large Files" }),
    );
    await user.click(screen.getByRole("button", { name: "Add folder" }));
    await user.click(screen.getByRole("button", { name: "Scan" }));

    await waitFor(() => {
      expect(screen.getByText("old-installer.dmg")).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole("checkbox", {
        name: "Select /Users/alice/Downloads/installers/old-installer.dmg",
      }),
    );
    await user.click(
      screen.getByRole("checkbox", {
        name: "Select /Users/alice/Downloads/huge-video.mp4",
      }),
    );

    await user.click(
      screen.getByRole("button", { name: "Delete Permanently" }),
    );

    const dialog = screen.getByRole("dialog");
    expect(dialog).toBeInTheDocument();
    expect(
      within(dialog).getByText(
        `This permanently removes 2 items (${formatBytes(400 * MIB)}). This action cannot be undone.`,
      ),
    ).toBeInTheDocument();
    expect(mockApi.executeUserFileCleanup).not.toHaveBeenCalled();

    await user.click(
      within(dialog).getByRole("button", { name: "Delete Permanently" }),
    );

    await waitFor(() => {
      expect(mockApi.executeUserFileCleanup).toHaveBeenCalledWith(
        [
          "/Users/alice/Downloads/installers/old-installer.dmg",
          "/Users/alice/Downloads/huge-video.mp4",
        ],
        "Permanent",
        "stale",
      );
      expect(screen.getByText("Cleanup Summary")).toBeInTheDocument();
    });

    expect(screen.getByText("Processed items: 1")).toBeInTheDocument();
    expect(
      screen.getByText(`Freed immediately: ${formatBytes(200 * MIB)}`),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Skipped (in use or restricted): 1"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Skipped because the file is currently in use"),
    ).toBeInTheDocument();
  });

  it("test_duplicates_enforces_at_least_one_copy_kept", async () => {
    const user = userEvent.setup();
    render(<StoragePage />);

    await user.click(screen.getByRole("tab", { name: "Duplicates" }));
    await user.click(screen.getByRole("button", { name: "Add folder" }));
    await user.click(screen.getByRole("button", { name: "Scan" }));

    await waitFor(() => {
      expect(
        screen.getByText("/Users/alice/Photos/trip-oldest.jpg"),
      ).toBeInTheDocument();
    });

    const oldestCb = screen.getByRole("checkbox", {
      name: "Select duplicate /Users/alice/Photos/trip-oldest.jpg",
    });
    const middleCb = screen.getByRole("checkbox", {
      name: "Select duplicate /Users/alice/Photos/trip-middle.jpg",
    });
    const newestCb = screen.getByRole("checkbox", {
      name: "Select duplicate /Users/alice/Photos/trip-newest.jpg",
    });

    await user.click(screen.getByRole("button", { name: "Keep oldest" }));

    expect(oldestCb).not.toBeChecked();
    expect(middleCb).toBeChecked();
    expect(newestCb).toBeChecked();
    expect(oldestCb).toBeDisabled();

    // Attempting to click the disabled last copy must not select it
    await user.click(oldestCb);
    expect(oldestCb).not.toBeChecked();
    expect(
      screen.getByText(`2 selected · ${formatBytes(100 * MIB)}`),
    ).toBeInTheDocument();

    // Switch to Keep newest and confirm newest becomes the protected unchecked copy
    await user.click(screen.getByRole("button", { name: "Keep newest" }));
    expect(oldestCb).toBeChecked();
    expect(middleCb).toBeChecked();
    expect(newestCb).not.toBeChecked();
    expect(newestCb).toBeDisabled();
  });

  it("test_safe_caches_hides_absent_dev_caches_and_isolates_docker_checkbox", async () => {
    const caches: CachePreview[] = [
      {
        id: "os_temp",
        category: "OsTemp",
        label: { key: "cache.os_temp.label" },
        description: { key: "cache.os_temp.desc" },
        is_dev_cache: false,
        is_docker_prune: false,
        file_count: 8,
        total_bytes: 64 * MIB,
        sample_paths: ["/tmp/cache-1"],
      },
      {
        id: "docker_build",
        category: "DockerBuildCache",
        label: { key: "cache.docker.label" },
        description: { key: "cache.docker.desc" },
        is_dev_cache: true,
        is_docker_prune: true,
        file_count: 0,
        total_bytes: 128 * MIB,
        sample_paths: [],
      },
    ];
    mockApi.previewSafeCaches.mockResolvedValue(caches);

    const user = userEvent.setup();
    render(<StoragePage />);

    await waitFor(() => {
      expect(screen.getByText("Temporary OS Files")).toBeInTheDocument();
    });

    // Absent dev caches must not appear
    expect(screen.queryByText("Developer Caches")).not.toBeInTheDocument();

    // Docker preview displays localized label, description, and reclaimable size
    expect(screen.getByText("Docker Build Cache")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Dangling Docker build layers cleared permanently via Docker CLI.",
      ),
    ).toBeInTheDocument();
    expect(screen.getAllByText(formatBytes(128 * MIB)).length).toBeGreaterThan(
      0,
    );

    const osTempCb = screen.getByRole("checkbox", {
      name: "Select cache Temporary OS Files",
    });
    const dockerCb = screen.getByRole("checkbox", {
      name: "Permanent prune via Docker (docker builder prune --force)",
    });

    expect(osTempCb).not.toBeChecked();
    expect(dockerCb).not.toBeChecked();

    await user.click(osTempCb);
    await user.click(
      screen.getByRole("button", { name: "Clean selected caches" }),
    );

    await waitFor(() => {
      expect(mockApi.applySafeCaches).toHaveBeenNthCalledWith(
        1,
        ["os_temp"],
        false,
      );
    });

    // Explicitly check the isolated Docker checkbox together with os_temp
    await waitFor(() => {
      expect(osTempCb).not.toBeChecked();
      expect(dockerCb).not.toBeChecked();
    });
    await user.click(osTempCb);
    await user.click(dockerCb);
    await user.click(
      screen.getByRole("button", { name: "Clean selected caches" }),
    );

    await waitFor(() => {
      expect(mockApi.applySafeCaches).toHaveBeenNthCalledWith(
        2,
        ["os_temp", "docker_build"],
        true,
      );
    });

    // Docker-only cleanup also includes the docker_build target id
    await waitFor(() => {
      expect(osTempCb).not.toBeChecked();
      expect(dockerCb).not.toBeChecked();
    });
    await user.click(dockerCb);
    await user.click(
      screen.getByRole("button", { name: "Clean selected caches" }),
    );

    await waitFor(() => {
      expect(mockApi.applySafeCaches).toHaveBeenNthCalledWith(
        3,
        ["docker_build"],
        true,
      );
    });
  });

  it("test_duplicates_post_cleanup_prunes_rows_and_guards_partial_skips", async () => {
    // First cleanup deletes 1 of 3 copies cleanly -> 2 copies remain, still guarded.
    mockApi.executeUserFileCleanup
      .mockResolvedValueOnce({
        removed_count: 1,
        freed_bytes: 0,
        moved_to_trash_bytes: 50 * MIB,
        skipped_count: 0,
        skipped_reasons: [],
      } satisfies CleanupSummary)
      .mockResolvedValueOnce({
        removed_count: 0,
        freed_bytes: 0,
        moved_to_trash_bytes: 0,
        skipped_count: 1,
        skipped_reasons: [{ key: "cleanup.skipped_locked" }],
      } satisfies CleanupSummary);

    const user = userEvent.setup();
    render(<StoragePage />);

    await user.click(screen.getByRole("tab", { name: "Duplicates" }));
    await user.click(screen.getByRole("button", { name: "Add folder" }));
    await user.click(screen.getByRole("button", { name: "Scan" }));

    await waitFor(() => {
      expect(
        screen.getByText("/Users/alice/Photos/trip-newest.jpg"),
      ).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole("checkbox", {
        name: "Select duplicate /Users/alice/Photos/trip-newest.jpg",
      }),
    );
    await user.click(screen.getByRole("button", { name: "Move to Trash" }));

    await waitFor(() => {
      expect(
        screen.queryByText("/Users/alice/Photos/trip-newest.jpg"),
      ).not.toBeInTheDocument();
    });
    expect(
      screen.getByText("/Users/alice/Photos/trip-oldest.jpg"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("/Users/alice/Photos/trip-middle.jpg"),
    ).toBeInTheDocument();

    // Selecting one of the 2 remaining copies disables the last surviving copy.
    const oldestCb = screen.getByRole("checkbox", {
      name: "Select duplicate /Users/alice/Photos/trip-oldest.jpg",
    });
    const middleCb = screen.getByRole("checkbox", {
      name: "Select duplicate /Users/alice/Photos/trip-middle.jpg",
    });
    await user.click(middleCb);
    expect(oldestCb).toBeDisabled();

    // Partial skip clears stale duplicate rows and shows calm re-scan prompt.
    await user.click(screen.getByRole("button", { name: "Move to Trash" }));
    await waitFor(() => {
      expect(
        screen.getByText(
          "Some items were skipped during cleanup. Re-scan before deleting more duplicates so at least one copy always stays safe.",
        ),
      ).toBeInTheDocument();
    });
    expect(
      screen.queryByText("/Users/alice/Photos/trip-oldest.jpg"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText("/Users/alice/Photos/trip-middle.jpg"),
    ).not.toBeInTheDocument();
  });

  it("test_adding_exclusion_removes_item_from_stale_list", async () => {
    const user = userEvent.setup();
    render(<StoragePage />);

    await user.click(
      screen.getByRole("tab", { name: "Stale & Large Files" }),
    );
    await user.click(screen.getByRole("button", { name: "Add folder" }));
    await user.click(screen.getByRole("button", { name: "Scan" }));

    await waitFor(() => {
      expect(screen.getByText("old-installer.dmg")).toBeInTheDocument();
    });

    const excludeButtons = screen.getAllByRole("button", {
      name: "Add to Exclusions",
    });
    await user.click(excludeButtons[0]!);

    await waitFor(() => {
      expect(mockApi.addExclusion).toHaveBeenCalledWith(
        "/Users/alice/Downloads/installers/old-installer.dmg",
      );
      expect(screen.queryByText("old-installer.dmg")).not.toBeInTheDocument();
    });
    expect(screen.getByText("archive.zip")).toBeInTheDocument();
  });

  it("test_overview_shows_neutral_unknown_drive_health", async () => {
    mockApi.getOverviewSummary.mockResolvedValueOnce({
      ...BASE_OVERVIEW,
      drives: [
        {
          ...BASE_OVERVIEW.drives[0]!,
          basic_health: "unknown",
        },
      ],
    });

    render(<OverviewPage onNavigate={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText("Health unknown")).toBeInTheDocument();
    });
    expect(screen.queryByText("Healthy")).not.toBeInTheDocument();
    expect(screen.getByText("Health unknown").className).toContain("slate");
  });
});
