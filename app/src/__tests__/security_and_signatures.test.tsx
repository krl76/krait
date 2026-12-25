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
  AllowlistEntry,
  CloudHashReport,
  QuarantineEntry,
  RuleDbStatus,
  SecurityScanReport,
  SecuritySettings,
  StartupEntry,
  ThreatVerdict,
} from "../types/krait";

const mockApi = vi.hoisted(() => ({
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
  getRuleDbStatus: vi.fn(),
  applySignedDbBundle: vi.fn(),
  getSecuritySettings: vi.fn(),
  saveSecuritySettings: vi.fn(),
  setVirustotalApiKey: vi.fn(),
  lookupCloudHash: vi.fn(),
  setDownloadUsbGuard: vi.fn(),
  revealPath: vi.fn(),
  pickDirectory: vi.fn(),
  onSecurityScanProgress: vi.fn(),
  onGuardAlert: vi.fn(),
  listStartupEntries: vi.fn(),
  toggleStartupEntry: vi.fn(),
}));

vi.mock("../api/tauri", () => ({
  kraitApi: mockApi,
}));

import { i18n } from "../i18n";
import { SecurityPage } from "../pages/SecurityPage";
import { StartupPage } from "../pages/StartupPage";

const SAMPLE_SHA256 = "a".repeat(64);

const SAMPLE_VERDICT: ThreatVerdict = {
  target_path: "C:\\Users\\alice\\Downloads\\miner-config.json",
  target_pid: null,
  target_name: "miner-config.json",
  sha256: SAMPLE_SHA256,
  score: 85,
  verdict: "Malicious",
  signature_status: { status: "Unsigned" },
  evidence: [
    {
      layer: "YaraX",
      weight: 85,
      summary: {
        key: "evidence.yara_match",
        params: { rule: "Krait_Miner_XMRig_Config" },
      },
      technical_detail:
        "rule=Krait_Miner_XMRig_Config; critical=false; Stratum miner config",
    },
  ],
  scanned_unix_secs: 1766666000,
};

const SAMPLE_SCAN_REPORT: SecurityScanReport = {
  mode: "Quick",
  scanned_files: 42,
  skipped_files: 1,
  cached_clean_files: 10,
  findings: [SAMPLE_VERDICT],
  duration_ms: 120,
  cancelled: false,
};

const SAMPLE_QUARANTINE_ENTRY: QuarantineEntry = {
  id: "q-entry-1",
  original_path: "C:\\Users\\alice\\Downloads\\miner-config.json",
  sha256: SAMPLE_SHA256,
  size_bytes: 512,
  score: 85,
  verdict: "Malicious",
  summary: {
    key: "evidence.yara_match",
    params: { rule: "Krait_Miner_XMRig_Config" },
  },
  quarantined_unix_secs: 1766666100,
};

const SAMPLE_DB_STATUS: RuleDbStatus = {
  version: "starter-0.1.0",
  rule_count: 14,
  hash_count: 0,
  signed_by_key_id: null,
  updated_unix_secs: 0,
  using_bundled_starter: true,
};

const DEFAULT_SECURITY_SETTINGS: SecuritySettings = {
  download_usb_guard_enabled: true,
  cloud_lookup_enabled: false,
  malwarebazaar_enabled: true,
  virustotal_api_key_configured: false,
};

const SAMPLE_CLOUD_REPORTS: CloudHashReport[] = [
  {
    provider: "MalwareBazaar",
    sha256: SAMPLE_SHA256,
    found: true,
    detections: null,
    total_engines: null,
    family: "XMRig",
    permalink: null,
  },
  {
    provider: "VirusTotal",
    sha256: SAMPLE_SHA256,
    found: true,
    detections: 12,
    total_engines: 70,
    family: "miner.xmrig",
    permalink: null,
  },
];

const STARTUP_WITH_SIGNATURES: StartupEntry[] = [
  {
    id: "sig-verified",
    name: "TrustedHelper",
    command: "C:\\Program Files\\Vendor\\trusted.exe",
    executable_path: "C:\\Program Files\\Vendor\\trusted.exe",
    declared_publisher: "Vendor Inc.",
    verified_signature: true,
    signature_status: {
      status: "Verified",
      publisher: "Vendor Inc.",
      authority: "DigiCert",
    },
    origin: "StandardInstallDir",
    impact: "Low",
    impact_is_estimate: true,
    scope: "User",
    source_kind: "Registry Run",
    source_location: "HKCU\\Run",
    enabled: true,
    requires_elevation: false,
  },
  {
    id: "sig-unsigned",
    name: "LocalScript",
    command: "C:\\Users\\alice\\tool.exe",
    executable_path: "C:\\Users\\alice\\tool.exe",
    declared_publisher: null,
    verified_signature: false,
    signature_status: { status: "Unsigned" },
    origin: "UserProfile",
    impact: "Medium",
    impact_is_estimate: true,
    scope: "User",
    source_kind: "Registry Run",
    source_location: "HKCU\\Run",
    enabled: true,
    requires_elevation: false,
  },
  {
    id: "sig-invalid",
    name: "TamperedApp",
    command: "C:\\Users\\alice\\Downloads\\tampered.exe",
    executable_path: "C:\\Users\\alice\\Downloads\\tampered.exe",
    declared_publisher: "Fake Corp",
    verified_signature: false,
    signature_status: {
      status: "InvalidOrTampered",
      reason: "signature hash mismatch",
    },
    origin: "UserTempOrDownloads",
    impact: "High",
    impact_is_estimate: true,
    scope: "User",
    source_kind: "Registry Run",
    source_location: "HKCU\\Run",
    enabled: true,
    requires_elevation: false,
  },
];

describe("SecurityPage & Startup cryptographic signatures", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  beforeEach(async () => {
    await i18n.changeLanguage("en");
    mockApi.startSecurityScan.mockResolvedValue(SAMPLE_SCAN_REPORT);
    mockApi.cancelSecurityScan.mockResolvedValue(undefined);
    mockApi.scanProcessesDeep.mockResolvedValue({
      findings: [],
      ram_skipped_elevation_count: 0,
    });
    mockApi.quarantineThreat.mockResolvedValue(SAMPLE_QUARANTINE_ENTRY);
    mockApi.listQuarantine.mockResolvedValue([]);
    mockApi.restoreQuarantine.mockResolvedValue(
      SAMPLE_QUARANTINE_ENTRY.original_path,
    );
    mockApi.deleteQuarantine.mockResolvedValue(undefined);
    mockApi.listAllowlist.mockResolvedValue([] satisfies AllowlistEntry[]);
    mockApi.addAllowlistEntry.mockImplementation(
      async (kind: "Path" | "Sha256", value: string, note: string | null) => ({
        id: 1,
        kind,
        value,
        note,
        created_unix_secs: 1766666200,
      }),
    );
    mockApi.removeAllowlistEntry.mockResolvedValue(undefined);
    mockApi.getRuleDbStatus.mockResolvedValue(SAMPLE_DB_STATUS);
    mockApi.applySignedDbBundle.mockResolvedValue({
      ...SAMPLE_DB_STATUS,
      version: "1.0.0",
      signed_by_key_id: "krait-key-1",
      using_bundled_starter: false,
    });
    mockApi.getSecuritySettings.mockResolvedValue(DEFAULT_SECURITY_SETTINGS);
    mockApi.saveSecuritySettings.mockImplementation(
      async (settings: SecuritySettings) => settings,
    );
    mockApi.setVirustotalApiKey.mockImplementation(async (key: string) => ({
      ...DEFAULT_SECURITY_SETTINGS,
      virustotal_api_key_configured: key.trim().length > 0,
    }));
    mockApi.lookupCloudHash.mockResolvedValue(SAMPLE_CLOUD_REPORTS);
    mockApi.setDownloadUsbGuard.mockImplementation(async (enabled: boolean) => ({
      ...DEFAULT_SECURITY_SETTINGS,
      download_usb_guard_enabled: enabled,
    }));
    mockApi.revealPath.mockResolvedValue(undefined);
    mockApi.pickDirectory.mockResolvedValue("C:\\Users\\alice\\Downloads");
    mockApi.onSecurityScanProgress.mockResolvedValue(() => {});
    mockApi.onGuardAlert.mockResolvedValue(() => {});
    mockApi.listStartupEntries.mockResolvedValue(STARTUP_WITH_SIGNATURES);
    mockApi.toggleStartupEntry.mockImplementation(
      async (entry: StartupEntry, enabled: boolean) => ({ ...entry, enabled }),
    );
  });

  it("test_security_scanner_renders_explainable_verdict_and_quarantines", async () => {
    const user = userEvent.setup();
    render(<SecurityPage />);

    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Quick Scan" }),
      ).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: "Quick Scan" }));

    await waitFor(() => {
      expect(mockApi.startSecurityScan).toHaveBeenCalledWith("Quick", []);
      expect(screen.getByText("miner-config.json")).toBeInTheDocument();
    });

    expect(screen.getByText("Threat detected")).toBeInTheDocument();
    expect(screen.getByText("Risk score: 85/100")).toBeInTheDocument();
    expect(
      screen.getAllByText('Matches detection rule "Krait_Miner_XMRig_Config".')
        .length,
    ).toBeGreaterThanOrEqual(1);

    // Expand technical details to verify YARA rule & SHA-256
    const card = screen.getByTestId("threat-card-0");
    await user.click(within(card).getByText("Technical details"));
    expect(
      within(card).getByText(/rule=Krait_Miner_XMRig_Config/),
    ).toBeVisible();
    expect(within(card).getByText(SAMPLE_SHA256)).toBeVisible();

    // Move to quarantine
    mockApi.listQuarantine.mockResolvedValue([SAMPLE_QUARANTINE_ENTRY]);
    await user.click(
      within(card).getByRole("button", { name: "Move to Quarantine" }),
    );

    await waitFor(() => {
      expect(mockApi.quarantineThreat).toHaveBeenCalledWith(
        SAMPLE_VERDICT.target_path,
        SAMPLE_VERDICT,
      );
      expect(
        screen.getByText('Moved "miner-config.json" to encrypted quarantine.'),
      ).toBeInTheDocument();
    });

    // Switch to Quarantine tab and verify Restore & Delete Permanently (gated by ConfirmModal)
    await user.click(screen.getByRole("tab", { name: /Quarantine/i }));
    await waitFor(() => {
      expect(screen.getByText(SAMPLE_SHA256)).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole("button", { name: "Delete permanently" }),
    );
    const dialog = screen.getByRole("dialog");
    expect(mockApi.deleteQuarantine).not.toHaveBeenCalled();
    await user.click(
      within(dialog).getByRole("button", { name: "Delete permanently" }),
    );
    await waitFor(() => {
      expect(mockApi.deleteQuarantine).toHaveBeenCalledWith("q-entry-1");
    });

    // Re-populate and test Restore
    mockApi.listQuarantine.mockResolvedValue([SAMPLE_QUARANTINE_ENTRY]);
    await user.click(screen.getByRole("tab", { name: /Scanner/i }));
    await user.click(screen.getByRole("tab", { name: /Quarantine/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Restore" })).toBeInTheDocument();
    });
    await user.click(screen.getByRole("button", { name: "Restore" }));
    await waitFor(() => {
      expect(mockApi.restoreQuarantine).toHaveBeenCalledWith("q-entry-1", null);
    });
  });

  it("test_cloud_hash_lookup_hidden_by_default_and_sends_only_hash_when_opted_in", async () => {
    const user = userEvent.setup();
    render(<SecurityPage />);

    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Quick Scan" }),
      ).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: "Quick Scan" }));
    await waitFor(() => {
      expect(screen.getByText("miner-config.json")).toBeInTheDocument();
    });

    // Off by default: "Check SHA-256 online" must NOT appear
    expect(
      screen.queryByRole("button", { name: "Check SHA-256 online" }),
    ).not.toBeInTheDocument();

    // Enable opt-in cloud hash lookup in Databases & Guard tab
    await user.click(screen.getByRole("tab", { name: /Databases & Guard/i }));
    const cloudToggle = await screen.findByLabelText(
      "Allow manual SHA-256 hash lookups",
    );
    expect(cloudToggle).not.toBeChecked();

    await user.click(cloudToggle);
    await waitFor(() => {
      expect(mockApi.saveSecuritySettings).toHaveBeenCalledWith({
        ...DEFAULT_SECURITY_SETTINGS,
        cloud_lookup_enabled: true,
      });
    });

    // Back in Scanner tab, button is now visible and sends ONLY the 64-char SHA-256 hex digest
    await user.click(screen.getByRole("tab", { name: /Scanner/i }));
    const checkBtn = await screen.findByRole("button", {
      name: "Check SHA-256 online",
    });
    await user.click(checkBtn);

    await waitFor(() => {
      expect(mockApi.lookupCloudHash).toHaveBeenCalledTimes(1);
      expect(mockApi.lookupCloudHash).toHaveBeenCalledWith(SAMPLE_SHA256);
      expect(
        screen.getByText("VirusTotal: Flagged by 12 of 70 engines."),
      ).toBeInTheDocument();
    });
    expect(screen.getByText(/MalwareBazaar/)).toBeInTheDocument();
  });

  it("test_startup_page_displays_real_cryptographic_signature_badges", async () => {
    const user = userEvent.setup();
    render(<StartupPage />);

    await waitFor(() => {
      expect(screen.getByText("TrustedHelper")).toBeInTheDocument();
      expect(screen.getByText("LocalScript")).toBeInTheDocument();
      expect(screen.getByText("TamperedApp")).toBeInTheDocument();
    });

    // Verified -> emerald pill with publisher + authority
    const verifiedCard = screen.getByTestId("startup-entry-sig-verified");
    const verifiedBadge = within(verifiedCard).getByText(
      "Verified: Vendor Inc.",
    );
    expect(verifiedBadge.className).toContain("emerald");
    expect(
      within(verifiedCard).getByText("Authority: DigiCert"),
    ).toBeInTheDocument();

    // Unsigned -> neutral slate pill
    const unsignedCard = screen.getByTestId("startup-entry-sig-unsigned");
    const unsignedBadge = within(unsignedCard).getByText("Unsigned");
    expect(unsignedBadge.className).toContain("slate");

    // InvalidOrTampered -> rose alert pill with reason inside collapsible details
    const invalidCard = screen.getByTestId("startup-entry-sig-invalid");
    const invalidBadge = within(invalidCard).getByText("Invalid / Tampered");
    expect(invalidBadge.className).toContain("rose");

    await user.click(within(invalidCard).getByText("Details"));
    expect(
      within(invalidCard).getByText(
        "Signature issue: signature hash mismatch",
      ),
    ).toBeVisible();

    // Old Wave 1 placeholder copy is gone
    expect(
      screen.queryByText(/cryptographic verification arrives in Wave 2/i),
    ).not.toBeInTheDocument();
  });

  it("test_ram_elevation_banner_appears_for_clean_on_disk_protected_processes", async () => {
    mockApi.scanProcessesDeep
      .mockResolvedValueOnce({
        findings: [],
        ram_skipped_elevation_count: 2,
      })
      .mockResolvedValueOnce({
        findings: [],
        ram_skipped_elevation_count: 0,
      });

    const user = userEvent.setup();
    render(<SecurityPage />);

    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Deep Process & RAM Scan" }),
      ).toBeInTheDocument();
    });

    await user.click(
      screen.getByLabelText("Include process memory (RAM) scan"),
    );
    await user.click(
      screen.getByRole("button", { name: "Deep Process & RAM Scan" }),
    );

    await waitFor(() => {
      expect(mockApi.scanProcessesDeep).toHaveBeenNthCalledWith(1, true, false);
      expect(
        screen.getByRole("button", {
          name: "Scan memory with administrator approval",
        }),
      ).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole("button", {
        name: "Scan memory with administrator approval",
      }),
    );
    await waitFor(() => {
      expect(mockApi.scanProcessesDeep).toHaveBeenNthCalledWith(2, true, true);
      expect(
        screen.queryByRole("button", {
          name: "Scan memory with administrator approval",
        }),
      ).not.toBeInTheDocument();
    });
  });
});
