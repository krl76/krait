import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Cpu,
  Database,
  ExternalLink,
  FolderOpen,
  Globe,
  HardDrive,
  Lock,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Usb,
  Wrench,
  X,
} from "lucide-react";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "../api/tauri";
import { AtomicRemediationModal } from "../components/AtomicRemediationModal";
import { ConfirmModal } from "../components/ConfirmModal";
import { SignatureBadge } from "../components/SignatureBadge";
import { formatLocalizedText, i18n } from "../i18n";
import type {
  AllowlistEntry,
  AllowlistKind,
  CloudHashReport,
  DetectionLayer,
  QuarantineEntry,
  RuleDbStatus,
  ScanMode,
  SecurityScanProgressPayload,
  SecurityScanReport,
  SecuritySettings,
  TamperFinding,
  ThreatVerdict,
  VerdictKind,
} from "../types/krait";
import {
  formatBytes,
  formatDate,
  formatErrorDetail,
  isApiError,
} from "../utils/format";

type SecurityTab =
  | "scanner"
  | "quarantine"
  | "allowlist"
  | "databases"
  | "tamper";

const SHA256_REGEX = /^[0-9a-fA-F]{64}$/;

const DEFAULT_SECURITY_SETTINGS: SecuritySettings = {
  download_usb_guard_enabled: true,
  cloud_lookup_enabled: false,
  malwarebazaar_enabled: true,
  virustotal_api_key_configured: false,
};

const VERDICT_META: Record<
  VerdictKind,
  { labelKey: string; badgeClass: string; borderClass: string }
> = {
  Clean: {
    labelKey: "security.verdict_clean",
    badgeClass:
      "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200",
    borderClass: "border-slate-200 dark:border-slate-800",
  },
  Suspicious: {
    labelKey: "security.verdict_suspicious",
    badgeClass:
      "bg-amber-100 text-amber-900 dark:bg-amber-900/40 dark:text-amber-200",
    borderClass: "border-amber-200 dark:border-amber-800/70",
  },
  Malicious: {
    labelKey: "security.verdict_malicious",
    badgeClass:
      "bg-rose-100 text-rose-900 dark:bg-rose-900/40 dark:text-rose-200",
    borderClass: "border-rose-200 dark:border-rose-800/70",
  },
};

const LAYER_KEY: Record<DetectionLayer, string> = {
  HashIoc: "security.layer_hash_ioc",
  YaraX: "security.layer_yara_x",
  StaticHeuristics: "security.layer_static_heuristics",
  ScriptCmdline: "security.layer_script_cmdline",
  ProcessRam: "security.layer_process_ram",
  IdleTrap: "security.layer_idle_trap",
  TrustGuard: "security.layer_trust_guard",
  CloudHash: "security.layer_cloud_hash",
};

function findingKey(verdict: ThreatVerdict): string {
  return `${verdict.target_path ?? "proc"}::${verdict.target_pid ?? "file"}::${verdict.sha256 ?? "nohash"}::${verdict.target_name}`;
}

function primaryVerdictSummary(verdict: ThreatVerdict): string {
  const positive = verdict.evidence
    .filter((item) => item.weight > 0)
    .sort((a, b) => b.weight - a.weight)[0];
  if (positive) {
    return formatLocalizedText(positive.summary);
  }
  const first = verdict.evidence[0];
  if (first) {
    return formatLocalizedText(first.summary);
  }
  return i18n.t(VERDICT_META[verdict.verdict].labelKey);
}

interface SecurityPageProps {
  guardAlerts?: ThreatVerdict[];
  onClearGuardAlerts?: () => void;
  onRemoveGuardAlertsForPath?: (path: string) => void;
}

export function SecurityPage({
  guardAlerts: managedGuardAlerts,
  onClearGuardAlerts,
  onRemoveGuardAlertsForPath,
}: SecurityPageProps = {}) {
  const { t } = useTranslation();
  const [activeTab, setActiveTab] = useState<SecurityTab>("scanner");

  const [securitySettings, setSecuritySettings] = useState<SecuritySettings>(
    DEFAULT_SECURITY_SETTINGS,
  );
  const [dbStatus, setDbStatus] = useState<RuleDbStatus | null>(null);
  const [quarantineItems, setQuarantineItems] = useState<QuarantineEntry[]>([]);
  const [allowlistItems, setAllowlistItems] = useState<AllowlistEntry[]>([]);
  const [initialLoading, setInitialLoading] = useState(true);

  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] =
    useState<SecurityScanProgressPayload | null>(null);
  const [scanReport, setScanReport] = useState<SecurityScanReport | null>(null);
  const [findings, setFindings] = useState<ThreatVerdict[]>([]);
  const [includeRam, setIncludeRam] = useState(false);
  const [ramElevationNeeded, setRamElevationNeeded] = useState(false);
  const [localGuardAlerts, setLocalGuardAlerts] = useState<ThreatVerdict[]>([]);
  const alertsControlled = managedGuardAlerts !== undefined;
  const guardAlerts = alertsControlled ? managedGuardAlerts : localGuardAlerts;

  const [cloudResults, setCloudResults] = useState<
    Record<string, CloudHashReport[]>
  >({});
  const [cloudBusyKey, setCloudBusyKey] = useState<string | null>(null);
  const [actionBusyKey, setActionBusyKey] = useState<string | null>(null);

  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<QuarantineEntry | null>(
    null,
  );

  // Allowlist form state
  const [allowKind, setAllowKind] = useState<AllowlistKind>("Path");
  const [allowValue, setAllowValue] = useState("");
  const [allowNote, setAllowNote] = useState("");

  // Signed bundle import form state
  const [bundleDir, setBundleDir] = useState("");
  const [bundlePubkey, setBundlePubkey] = useState("");
  const [importingBundle, setImportingBundle] = useState(false);

  // VirusTotal key form state (never populated from storage)
  const [vtKeyInput, setVtKeyInput] = useState("");
  const [savingSecurity, setSavingSecurity] = useState(false);

  // Wave 3A: System Tamper Audit & Atomic Remediation state
  const [tamperFindings, setTamperFindings] = useState<TamperFinding[]>([]);
  const [tamperAuditing, setTamperAuditing] = useState(false);
  const [tamperLoaded, setTamperLoaded] = useState(false);
  const [repairBusyId, setRepairBusyId] = useState<string | null>(null);
  const [pendingTamperElevation, setPendingTamperElevation] =
    useState<TamperFinding | null>(null);
  const [atomicTarget, setAtomicTarget] = useState<{
    pid: number;
    name: string;
  } | null>(null);

  const runTamperAudit = useCallback(async () => {
    setTamperAuditing(true);
    setError(null);
    setPendingTamperElevation(null);
    try {
      const items = await kraitApi.auditSystemTampering();
      setTamperFindings(items);
      setTamperLoaded(true);
    } catch (err) {
      setError(
        i18n.t("security.action_failed", {
          detail: formatErrorDetail(err, i18n.t("error.unknown")),
        }),
      );
    } finally {
      setTamperAuditing(false);
    }
  }, []);

  const handleRepairTamper = async (
    finding: TamperFinding,
    allowElevation: boolean,
  ) => {
    setRepairBusyId(finding.id);
    setError(null);
    setNotice(null);
    setPendingTamperElevation(null);
    try {
      const result = await kraitApi.repairTamperingFinding(
        finding.kind,
        finding.target,
        allowElevation,
      );
      if (result.repaired) {
        setNotice(t("tamper.repaired_notice", { target: finding.target }));
        await runTamperAudit();
      } else {
        setNotice(formatLocalizedText(result.detail));
      }
    } catch (err) {
      if (isApiError(err) && err.code === "elevation_required") {
        setPendingTamperElevation(finding);
      } else {
        setError(
          t("tamper.repair_failed", {
            detail: formatErrorDetail(err, t("error.unknown")),
          }),
        );
      }
    } finally {
      setRepairBusyId(null);
    }
  };

  const refreshQuarantine = useCallback(async () => {
    try {
      const items = await kraitApi.listQuarantine();
      setQuarantineItems(items);
    } catch (err) {
      setError(
        i18n.t("security.quarantine_load_failed", {
          detail: formatErrorDetail(err, i18n.t("error.unknown")),
        }),
      );
    }
  }, []);

  const refreshAllowlist = useCallback(async () => {
    try {
      const items = await kraitApi.listAllowlist();
      setAllowlistItems(items);
    } catch (err) {
      setError(
        i18n.t("security.allowlist_failed", {
          detail: formatErrorDetail(err, i18n.t("error.unknown")),
        }),
      );
    }
  }, []);

  const loadAll = useCallback(async () => {
    setInitialLoading(true);
    setError(null);
    try {
      const [settings, status, quarantine, allowlist] = await Promise.all([
        kraitApi.getSecuritySettings(),
        kraitApi.getRuleDbStatus(),
        kraitApi.listQuarantine(),
        kraitApi.listAllowlist(),
      ]);
      setSecuritySettings(settings);
      setDbStatus(status);
      setQuarantineItems(quarantine);
      setAllowlistItems(allowlist);
    } catch (err) {
      setError(
        i18n.t("security.action_failed", {
          detail: formatErrorDetail(err, i18n.t("error.unknown")),
        }),
      );
    } finally {
      setInitialLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    void loadAll();

    let unlistenProgress: (() => void) | undefined;
    let unlistenAlert: (() => void) | undefined;

    void kraitApi
      .onSecurityScanProgress((payload) => {
        if (active) {
          setScanProgress(payload);
        }
      })
      .then((fn) => {
        if (active) {
          unlistenProgress = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});

    if (!alertsControlled) {
      void kraitApi
        .onGuardAlert((verdict) => {
          if (active) {
            setLocalGuardAlerts((prev) => [verdict, ...prev].slice(0, 10));
          }
        })
        .then((fn) => {
          if (active) {
            unlistenAlert = fn;
          } else {
            fn();
          }
        })
        .catch(() => {});
    }

    return () => {
      active = false;
      unlistenProgress?.();
      unlistenAlert?.();
    };
  }, [alertsControlled, loadAll]);

  const handleSelectTab = (tab: SecurityTab) => {
    setActiveTab(tab);
    setError(null);
    setNotice(null);
    if (tab === "quarantine") {
      void refreshQuarantine();
    } else if (tab === "allowlist") {
      void refreshAllowlist();
    } else if (tab === "tamper") {
      void runTamperAudit();
    }
  };

  const runFileScan = async (mode: ScanMode, roots: string[]) => {
    setScanning(true);
    setScanProgress({ scannedFiles: 0, scannedBytes: 0 });
    setRamElevationNeeded(false);
    setError(null);
    setNotice(null);
    try {
      const report = await kraitApi.startSecurityScan(mode, roots);
      setScanReport(report);
      setFindings(report.findings);
    } catch (err) {
      setError(
        t("security.scan_error", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setScanning(false);
      setScanProgress(null);
    }
  };

  const handleCustomScan = async () => {
    const selected = await kraitApi.pickDirectory();
    if (!selected) {
      return;
    }
    await runFileScan("Custom", [selected]);
  };

  const handleProcessDeepScan = async (
    ramEnabled: boolean,
    allowElevation: boolean,
  ) => {
    setScanning(true);
    setScanReport(null);
    setScanProgress(null);
    setError(null);
    setNotice(null);
    try {
      const report = await kraitApi.scanProcessesDeep(
        ramEnabled,
        allowElevation,
      );
      setFindings(report.findings);
      setRamElevationNeeded(
        report.ram_skipped_elevation_count > 0 && !allowElevation,
      );
    } catch (err) {
      setError(
        t("security.scan_error", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setScanning(false);
    }
  };

  const handleQuarantine = async (verdict: ThreatVerdict, key: string) => {
    if (!verdict.target_path) {
      return;
    }
    setActionBusyKey(key);
    setError(null);
    setNotice(null);
    try {
      const entry = await kraitApi.quarantineThreat(
        verdict.target_path,
        verdict,
      );
      setQuarantineItems((prev) => [entry, ...prev]);
      setFindings((prev) =>
        prev.filter((item) => item.target_path !== verdict.target_path),
      );
      if (onRemoveGuardAlertsForPath) {
        onRemoveGuardAlertsForPath(verdict.target_path);
      } else {
        setLocalGuardAlerts((prev) =>
          prev.filter((item) => item.target_path !== verdict.target_path),
        );
      }
      setNotice(t("security.quarantined_notice", { name: verdict.target_name }));
    } catch (err) {
      setError(
        t("security.action_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setActionBusyKey(null);
    }
  };

  const handleAllowlistFromVerdict = async (
    verdict: ThreatVerdict,
    key: string,
  ) => {
    const kind: AllowlistKind = verdict.sha256 ? "Sha256" : "Path";
    const value = verdict.sha256 ?? verdict.target_path;
    if (!value) {
      return;
    }
    setActionBusyKey(key);
    setError(null);
    setNotice(null);
    try {
      const entry = await kraitApi.addAllowlistEntry(kind, value, null);
      setAllowlistItems((prev) => [
        ...prev.filter((item) => item.id !== entry.id),
        entry,
      ]);
      setFindings((prev) =>
        prev.filter((item) => findingKey(item) !== key),
      );
      setNotice(t("security.allowlisted_notice", { name: verdict.target_name }));
    } catch (err) {
      setError(
        t("security.allowlist_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setActionBusyKey(null);
    }
  };

  const handleCloudLookup = async (verdict: ThreatVerdict, key: string) => {
    if (!verdict.sha256 || !securitySettings.cloud_lookup_enabled) {
      return;
    }
    setCloudBusyKey(key);
    setError(null);
    try {
      const reports = await kraitApi.lookupCloudHash(verdict.sha256);
      setCloudResults((prev) => ({ ...prev, [key]: reports }));
    } catch (err) {
      setError(
        t("security.cloud_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setCloudBusyKey(null);
    }
  };

  const handleReveal = async (path: string) => {
    setError(null);
    try {
      await kraitApi.revealPath(path);
    } catch (err) {
      setError(
        t("security.action_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const handleRestoreQuarantine = async (entry: QuarantineEntry) => {
    setActionBusyKey(entry.id);
    setError(null);
    setNotice(null);
    try {
      const restoredPath = await kraitApi.restoreQuarantine(entry.id, null);
      setQuarantineItems((prev) => prev.filter((item) => item.id !== entry.id));
      setNotice(
        t("security.quarantine_restored_notice", { path: restoredPath }),
      );
    } catch (err) {
      setError(
        t("security.action_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setActionBusyKey(null);
    }
  };

  const handleConfirmDeleteQuarantine = async () => {
    if (!pendingDelete) {
      return;
    }
    const target = pendingDelete;
    setPendingDelete(null);
    setActionBusyKey(target.id);
    setError(null);
    setNotice(null);
    try {
      await kraitApi.deleteQuarantine(target.id);
      setQuarantineItems((prev) => prev.filter((item) => item.id !== target.id));
      setNotice(t("security.quarantine_deleted_notice"));
    } catch (err) {
      setError(
        t("security.action_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setActionBusyKey(null);
    }
  };

  const handleAddAllowlist = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = allowValue.trim();
    setError(null);
    setNotice(null);
    if (!trimmed) {
      setError(t("security.allowlist_empty_value"));
      return;
    }
    if (allowKind === "Sha256" && !SHA256_REGEX.test(trimmed)) {
      setError(t("security.allowlist_invalid_sha256"));
      return;
    }
    try {
      const entry = await kraitApi.addAllowlistEntry(
        allowKind,
        trimmed,
        allowNote.trim() ? allowNote.trim() : null,
      );
      setAllowlistItems((prev) => [
        ...prev.filter((item) => item.id !== entry.id),
        entry,
      ]);
      setAllowValue("");
      setAllowNote("");
    } catch (err) {
      setError(
        t("security.allowlist_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const handleRemoveAllowlist = async (id: number) => {
    setError(null);
    try {
      await kraitApi.removeAllowlistEntry(id);
      setAllowlistItems((prev) => prev.filter((item) => item.id !== id));
    } catch (err) {
      setError(
        t("security.allowlist_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const handlePickBundleDir = async () => {
    const selected = await kraitApi.pickDirectory();
    if (selected) {
      setBundleDir(selected);
    }
  };

  const handleImportBundle = async (event: FormEvent) => {
    event.preventDefault();
    const dir = bundleDir.trim();
    const keyHex = bundlePubkey.trim();
    setError(null);
    setNotice(null);
    if (!dir || !SHA256_REGEX.test(keyHex)) {
      setError(t("security.db_validation_error"));
      return;
    }
    setImportingBundle(true);
    try {
      const updated = await kraitApi.applySignedDbBundle(dir, keyHex);
      setDbStatus(updated);
      setBundleDir("");
      setBundlePubkey("");
      setNotice(
        t("security.db_import_success", { version: updated.version }),
      );
    } catch (err) {
      setError(
        t("security.db_import_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setImportingBundle(false);
    }
  };

  const handleToggleGuard = async (nextEnabled: boolean) => {
    setSavingSecurity(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await kraitApi.setDownloadUsbGuard(nextEnabled);
      setSecuritySettings(updated);
      setNotice(t("security.cloud_settings_saved"));
    } catch (err) {
      setError(
        t("security.cloud_settings_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setSavingSecurity(false);
    }
  };

  const handleUpdateCloudSettings = async (next: SecuritySettings) => {
    setSavingSecurity(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await kraitApi.saveSecuritySettings(next);
      setSecuritySettings(updated);
      setNotice(t("security.cloud_settings_saved"));
    } catch (err) {
      setError(
        t("security.cloud_settings_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setSavingSecurity(false);
    }
  };

  const handleSaveVtKey = async (event: FormEvent) => {
    event.preventDefault();
    setSavingSecurity(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await kraitApi.setVirustotalApiKey(vtKeyInput);
      setVtKeyInput("");
      setSecuritySettings(updated);
      setNotice(t("security.cloud_vt_key_saved"));
    } catch (err) {
      setError(
        t("security.cloud_settings_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setSavingSecurity(false);
    }
  };

  const handleClearVtKey = async () => {
    setSavingSecurity(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await kraitApi.setVirustotalApiKey("");
      setVtKeyInput("");
      setSecuritySettings(updated);
      setNotice(t("security.cloud_vt_key_cleared"));
    } catch (err) {
      setError(
        t("security.cloud_settings_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      setSavingSecurity(false);
    }
  };

  const tabs: ReadonlyArray<{
    id: SecurityTab;
    label: string;
    Icon: typeof ShieldCheck;
  }> = [
    { id: "scanner", label: t("security.tab_scanner"), Icon: ShieldCheck },
    {
      id: "quarantine",
      label:
        quarantineItems.length > 0
          ? `${t("security.tab_quarantine")} (${quarantineItems.length})`
          : t("security.tab_quarantine"),
      Icon: Archive,
    },
    { id: "allowlist", label: t("security.tab_allowlist"), Icon: CheckCircle2 },
    { id: "databases", label: t("security.tab_databases"), Icon: Database },
    { id: "tamper", label: t("security.tab_tamper"), Icon: Wrench },
  ];

  const renderCloudReportBadge = (report: CloudHashReport, idx: number) => {
    if (!report.found) {
      return (
        <span
          key={`${report.provider}-${idx}`}
          className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-200"
        >
          <Globe className="h-3 w-3 shrink-0" aria-hidden="true" />
          {t("security.cloud_result_not_found", { provider: report.provider })}
        </span>
      );
    }
    if (report.detections !== null && report.total_engines !== null) {
      const flagged = report.detections > 0;
      return (
        <span
          key={`${report.provider}-${idx}`}
          className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-medium ${
            flagged
              ? "bg-rose-100 text-rose-900 dark:bg-rose-900/40 dark:text-rose-200"
              : "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200"
          }`}
        >
          <Globe className="h-3 w-3 shrink-0" aria-hidden="true" />
          {flagged
            ? t("security.cloud_result_flagged", {
                provider: report.provider,
                detections: String(report.detections),
                total: String(report.total_engines),
              })
            : t("security.cloud_result_clean", { provider: report.provider })}
        </span>
      );
    }
    return (
      <span
        key={`${report.provider}-${idx}`}
        className="inline-flex items-center gap-1 rounded-full bg-rose-100 px-2.5 py-1 text-xs font-medium text-rose-900 dark:bg-rose-900/40 dark:text-rose-200"
      >
        <Globe className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t("security.cloud_result_flagged_no_count", {
          provider: report.provider,
          family: report.family ?? report.sha256.slice(0, 12),
        })}
      </span>
    );
  };

  if (initialLoading) {
    return (
      <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 shadow-sm dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
        {t("security.loading")}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div
        role="tablist"
        aria-label={t("security.tabs_aria")}
        className="inline-flex flex-wrap gap-1 rounded-xl border border-slate-200 bg-white p-1 shadow-sm dark:border-slate-800 dark:bg-slate-900"
      >
        {tabs.map(({ id, label, Icon }) => {
          const selected = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={selected}
              onClick={() => handleSelectTab(id)}
              className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
                selected
                  ? "bg-brand-50 text-brand-800 dark:bg-brand-900/40 dark:text-brand-100"
                  : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              {label}
            </button>
          );
        })}
      </div>

      {error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-950 dark:border-rose-800/70 dark:bg-rose-950/40 dark:text-rose-100"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            className="text-xs font-medium underline hover:no-underline"
          >
            {t("common.dismiss")}
          </button>
        </div>
      ) : null}

      {notice ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-950 dark:border-emerald-800/70 dark:bg-emerald-950/40 dark:text-emerald-100"
        >
          <span>{notice}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-xs font-medium underline hover:no-underline"
          >
            {t("common.dismiss")}
          </button>
        </div>
      ) : null}

      {activeTab === "scanner" ? (
        <div className="space-y-5">
          {guardAlerts.length > 0 ? (
            <section
              aria-label={t("security.guard_alerts_title")}
              className="rounded-2xl border border-amber-200 bg-amber-50/80 p-4 dark:border-amber-800/70 dark:bg-amber-950/40"
            >
              <div className="flex items-center justify-between gap-2">
                <h2 className="flex items-center gap-2 text-sm font-semibold text-amber-950 dark:text-amber-100">
                  <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
                  {t("security.guard_alerts_title")}
                </h2>
                <button
                  type="button"
                  onClick={() => {
                    if (onClearGuardAlerts) {
                      onClearGuardAlerts();
                    } else {
                      setLocalGuardAlerts([]);
                    }
                  }}
                  className="text-xs font-medium text-amber-900 underline hover:no-underline dark:text-amber-200"
                >
                  {t("common.dismiss")}
                </button>
              </div>
              <ul className="mt-2 space-y-1.5 text-xs text-amber-900 dark:text-amber-100">
                {guardAlerts.map((alert, idx) => (
                  <li key={`${alert.target_path ?? alert.target_name}-${idx}`}>
                    {t("security.guard_alert_body", { name: alert.target_name })}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}

          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={scanning}
                onClick={() => void runFileScan("Quick", [])}
                className="inline-flex items-center gap-2 rounded-lg bg-brand-700 px-4 py-2 text-sm font-medium text-white shadow-sm hover:bg-brand-800 disabled:opacity-50"
              >
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                {t("security.scan_quick")}
              </button>
              <button
                type="button"
                disabled={scanning}
                onClick={() => void runFileScan("Full", [])}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <HardDrive className="h-4 w-4" aria-hidden="true" />
                {t("security.scan_full")}
              </button>
              <button
                type="button"
                disabled={scanning}
                onClick={() => void handleCustomScan()}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <FolderOpen className="h-4 w-4" aria-hidden="true" />
                {t("security.scan_custom")}
              </button>
              <button
                type="button"
                disabled={scanning}
                onClick={() => void runFileScan("Usb", [])}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <Usb className="h-4 w-4" aria-hidden="true" />
                {t("security.scan_usb")}
              </button>
              <button
                type="button"
                disabled={scanning}
                onClick={() => void handleProcessDeepScan(includeRam, false)}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <Cpu className="h-4 w-4" aria-hidden="true" />
                {t("security.scan_deep_processes")}
              </button>

              {scanning ? (
                <button
                  type="button"
                  onClick={() => void kraitApi.cancelSecurityScan()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-sm font-medium text-rose-800 hover:bg-rose-100 dark:border-rose-800 dark:bg-rose-950/40 dark:text-rose-200"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                  {t("security.cancel_scan")}
                </button>
              ) : null}
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600 dark:text-slate-400">
              <label className="inline-flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  checked={includeRam}
                  onChange={(event) => setIncludeRam(event.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-500"
                />
                {t("security.scan_ram_toggle")}
              </label>

              {!securitySettings.cloud_lookup_enabled ? (
                <span>{t("security.cloud_disabled_hint")}</span>
              ) : null}
            </div>

            {scanning ? (
              <div
                role="status"
                className="mt-4 flex items-center gap-2.5 rounded-xl bg-slate-50 px-4 py-3 text-sm text-slate-700 dark:bg-slate-800/70 dark:text-slate-200"
              >
                <RefreshCw
                  className="h-4 w-4 shrink-0 animate-spin text-brand-600"
                  aria-hidden="true"
                />
                <span>
                  {scanProgress?.totalFiles
                    ? t("security.scan_progress_fraction", {
                        files: String(scanProgress.scannedFiles),
                        total: String(scanProgress.totalFiles),
                      })
                    : scanProgress
                      ? t("security.scan_progress_files", {
                          files: String(scanProgress.scannedFiles),
                        })
                      : t("security.scanning")}
                </span>
              </div>
            ) : null}
          </section>

          {ramElevationNeeded ? (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{t("security.elevation_ram_prompt")}</span>
              </div>
              <button
                type="button"
                disabled={scanning}
                onClick={() => void handleProcessDeepScan(true, true)}
                className="rounded-lg bg-amber-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-900 disabled:opacity-50"
              >
                {t("security.elevation_ram_action")}
              </button>
            </div>
          ) : null}

          {scanReport ? (
            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                {t("security.scan_summary")}
              </h2>
              <div className="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
                <span>
                  {t("security.scan_progress_files", {
                    files: String(scanReport.scanned_files),
                  })}
                </span>
                <span>
                  {t("security.scan_duration", {
                    ms: String(scanReport.duration_ms),
                  })}
                </span>
                {scanReport.skipped_files > 0 ? (
                  <span>
                    {t("security.scan_skipped", {
                      count: String(scanReport.skipped_files),
                    })}
                  </span>
                ) : null}
                {scanReport.cached_clean_files > 0 ? (
                  <span>
                    {t("security.scan_cached_clean", {
                      count: String(scanReport.cached_clean_files),
                    })}
                  </span>
                ) : null}
              </div>
              {scanReport.cancelled ? (
                <p className="mt-2 text-xs font-medium text-amber-800 dark:text-amber-200">
                  {t("security.scan_cancelled")}
                </p>
              ) : null}
              {scanReport.mode === "Usb" &&
              scanReport.scanned_files === 0 &&
              findings.length === 0 ? (
                <p className="mt-3 text-sm text-slate-600 dark:text-slate-300">
                  {t("security.scan_usb_empty")}
                </p>
              ) : findings.length === 0 ? (
                <div className="mt-3 flex items-center gap-2 rounded-xl bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:bg-emerald-950/35 dark:text-emerald-200">
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <div>
                    <div className="font-semibold">
                      {t("security.scan_clean_title")}
                    </div>
                    <div className="text-xs">
                      {t("security.scan_clean_body")}
                    </div>
                  </div>
                </div>
              ) : null}
            </section>
          ) : null}

          {findings.length > 0 ? (
            <div className="space-y-3">
              {findings.map((verdict, index) => {
                const key = findingKey(verdict);
                const meta = VERDICT_META[verdict.verdict];
                const isBusy = actionBusyKey === key;
                const isCloudBusy = cloudBusyKey === key;
                const reports = cloudResults[key] ?? [];

                return (
                  <article
                    key={key}
                    data-testid={`threat-card-${index}`}
                    className={`rounded-2xl border bg-white p-5 shadow-sm dark:bg-slate-900 ${meta.borderClass}`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="min-w-0 flex-1 space-y-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                            {verdict.target_name}
                          </h3>
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${meta.badgeClass}`}
                          >
                            {t(meta.labelKey)}
                          </span>
                          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 tabular-nums dark:bg-slate-800 dark:text-slate-200">
                            {t("security.score_label", {
                              score: String(verdict.score),
                            })}
                          </span>
                          {verdict.target_pid !== null ? (
                            <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 tabular-nums dark:bg-slate-800 dark:text-slate-200">
                              {t("security.target_pid", {
                                pid: String(verdict.target_pid),
                              })}
                            </span>
                          ) : null}
                          <SignatureBadge status={verdict.signature_status} />
                        </div>

                        <p className="text-sm text-slate-700 dark:text-slate-200">
                          {primaryVerdictSummary(verdict)}
                        </p>

                        {reports.length > 0 ? (
                          <div className="flex flex-wrap gap-2 pt-1">
                            {reports.map((report, rIdx) =>
                              renderCloudReportBadge(report, rIdx),
                            )}
                          </div>
                        ) : null}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {verdict.target_pid !== null &&
                        verdict.verdict !== "Clean" ? (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() =>
                              setAtomicTarget({
                                pid: verdict.target_pid!,
                                name: verdict.target_name,
                              })
                            }
                            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-800 disabled:opacity-50"
                          >
                            <ShieldAlert
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                            {t("timeline.remediate_atomic")}
                          </button>
                        ) : null}
                        {verdict.target_path ? (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleQuarantine(verdict, key)}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-800 disabled:opacity-50"
                          >
                            <Archive className="h-3.5 w-3.5" aria-hidden="true" />
                            {t("security.quarantine_action")}
                          </button>
                        ) : null}
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() =>
                            void handleAllowlistFromVerdict(verdict, key)
                          }
                          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                        >
                          <CheckCircle2
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                          {t("security.allowlist_action")}
                        </button>
                        {securitySettings.cloud_lookup_enabled &&
                        verdict.sha256 ? (
                          <button
                            type="button"
                            disabled={isCloudBusy}
                            onClick={() => void handleCloudLookup(verdict, key)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-brand-300 bg-brand-50 px-3 py-1.5 text-xs font-medium text-brand-800 hover:bg-brand-100 disabled:opacity-50 dark:border-brand-700 dark:bg-brand-900/30 dark:text-brand-100"
                          >
                            <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                            {isCloudBusy
                              ? t("security.cloud_checking")
                              : t("security.cloud_check_action")}
                          </button>
                        ) : null}
                      </div>
                    </div>

                    <details className="mt-3 border-t border-slate-100 pt-3 text-xs dark:border-slate-800">
                      <summary className="cursor-pointer select-none font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white">
                        {t("security.technical_details")}
                      </summary>
                      <div className="mt-2.5 space-y-2.5 rounded-xl bg-slate-50 p-3 text-slate-700 dark:bg-slate-800/60 dark:text-slate-200">
                        {verdict.target_path ? (
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <code className="break-all font-mono text-[11px]">
                              {verdict.target_path}
                            </code>
                            <button
                              type="button"
                              onClick={() =>
                                void handleReveal(verdict.target_path!)
                              }
                              className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                            >
                              <ExternalLink
                                className="h-3 w-3"
                                aria-hidden="true"
                              />
                              {t("security.reveal_location")}
                            </button>
                          </div>
                        ) : null}

                        {verdict.sha256 ? (
                          <div>
                            <span className="font-semibold">
                              {t("security.quarantine_sha256")}:{" "}
                            </span>
                            <code className="break-all font-mono text-[11px]">
                              {verdict.sha256}
                            </code>
                          </div>
                        ) : null}

                        {verdict.signature_status.status ===
                        "InvalidOrTampered" ? (
                          <div className="text-rose-800 dark:text-rose-200">
                            {t("signature.invalid_reason", {
                              reason: verdict.signature_status.reason,
                            })}
                          </div>
                        ) : null}

                        <ul className="space-y-1.5 border-t border-slate-200 pt-2 dark:border-slate-700">
                          {verdict.evidence.map((ev, eIdx) => (
                            <li
                              key={`${ev.layer}-${eIdx}`}
                              className="space-y-0.5"
                            >
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-semibold">
                                  {t(LAYER_KEY[ev.layer])}
                                </span>
                                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                                  {t("security.weight_label", {
                                    weight: String(ev.weight),
                                  })}
                                </span>
                              </div>
                              <div>{formatLocalizedText(ev.summary)}</div>
                              {ev.technical_detail ? (
                                <code className="block break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                  {ev.technical_detail}
                                </code>
                              ) : null}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </details>
                  </article>
                );
              })}
            </div>
          ) : !scanReport ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
              {t("security.no_findings")}
            </div>
          ) : null}
        </div>
      ) : null}

      {activeTab === "quarantine" ? (
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                {t("security.quarantine_title")}
              </h2>
              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2.5 py-0.5 text-[11px] font-medium text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200">
                <Lock className="h-3 w-3" aria-hidden="true" />
                {t("security.quarantine_encrypted_badge")}
              </span>
            </div>
            <button
              type="button"
              onClick={() => void refreshQuarantine()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              {t("startup.refresh")}
            </button>
          </div>

          {quarantineItems.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
              {t("security.quarantine_empty")}
            </div>
          ) : (
            <div className="space-y-3">
              {quarantineItems.map((entry) => {
                const isBusy = actionBusyKey === entry.id;
                const displayName =
                  entry.original_path.split(/[/\\]/).pop() ?? entry.id;
                return (
                  <article
                    key={entry.id}
                    className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="min-w-0 flex-1 space-y-1.5 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                            {displayName}
                          </h3>
                          <span
                            className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${VERDICT_META[entry.verdict].badgeClass}`}
                          >
                            {t("security.score_label", {
                              score: String(entry.score),
                            })}
                          </span>
                        </div>
                        <p className="text-sm text-slate-700 dark:text-slate-200">
                          {formatLocalizedText(entry.summary)}
                        </p>
                        <div className="text-slate-600 dark:text-slate-400">
                          <span className="font-semibold">
                            {t("security.quarantine_original_path")}:{" "}
                          </span>
                          <code className="break-all font-mono text-[11px]">
                            {entry.original_path}
                          </code>
                        </div>
                        <div className="text-slate-600 dark:text-slate-400">
                          <span className="font-semibold">
                            {t("security.quarantine_sha256")}:{" "}
                          </span>
                          <code className="break-all font-mono text-[11px]">
                            {entry.sha256}
                          </code>
                        </div>
                        <div className="flex flex-wrap gap-x-4 gap-y-1 text-slate-500 dark:text-slate-400">
                          <span>
                            {`${t("security.quarantine_size")}: ${formatBytes(entry.size_bytes)}`}
                          </span>
                          <span>
                            {`${t("security.quarantine_date")}: ${formatDate(entry.quarantined_unix_secs, i18n.language)}`}
                          </span>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleRestoreQuarantine(entry)}
                          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                        >
                          {t("security.quarantine_restore")}
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => setPendingDelete(entry)}
                          className="inline-flex items-center gap-1 rounded-lg bg-rose-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-800 disabled:opacity-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          {t("security.quarantine_delete")}
                        </button>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>
      ) : null}

      {activeTab === "allowlist" ? (
        <section className="space-y-4">
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              {t("security.allowlist_title")}
            </h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
              {t("security.allowlist_desc")}
            </p>

            <form
              onSubmit={(event) => void handleAddAllowlist(event)}
              className="mt-4 grid gap-3 sm:grid-cols-[160px_1fr]"
            >
              <div>
                <label
                  htmlFor="krait-allowlist-kind"
                  className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300"
                >
                  {t("security.allowlist_kind_label")}
                </label>
                <select
                  id="krait-allowlist-kind"
                  value={allowKind}
                  onChange={(event) =>
                    setAllowKind(event.target.value as AllowlistKind)
                  }
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                >
                  <option value="Path">{t("security.allowlist_add_path")}</option>
                  <option value="Sha256">
                    {t("security.allowlist_add_sha256")}
                  </option>
                </select>
              </div>

              <div className="space-y-2">
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={allowValue}
                    onChange={(event) => setAllowValue(event.target.value)}
                    placeholder={t("security.allowlist_value_placeholder")}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                  />
                  {allowKind === "Path" ? (
                    <button
                      type="button"
                      onClick={() => {
                        void kraitApi.pickDirectory().then((dir) => {
                          if (dir) {
                            setAllowValue(dir);
                          }
                        });
                      }}
                      className="shrink-0 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                    >
                      {t("security.choose_folder")}
                    </button>
                  ) : null}
                </div>

                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={allowNote}
                    aria-label={t("security.allowlist_note_label")}
                    onChange={(event) => setAllowNote(event.target.value)}
                    placeholder={t("security.allowlist_note_placeholder")}
                    className="min-w-[200px] flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                  />
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1.5 rounded-lg bg-brand-700 px-4 py-2 text-sm font-medium text-white hover:bg-brand-800"
                  >
                    <Plus className="h-4 w-4" aria-hidden="true" />
                    {t("security.allowlist_add")}
                  </button>
                </div>
              </div>
            </form>
          </div>

          {allowlistItems.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
              {t("security.allowlist_empty")}
            </div>
          ) : (
            <div className="space-y-2.5">
              {allowlistItems.map((entry) => (
                <div
                  key={entry.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white px-4 py-3 shadow-sm dark:border-slate-800 dark:bg-slate-900"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                        {entry.kind === "Sha256"
                          ? t("security.allowlist_kind_sha256")
                          : t("security.allowlist_kind_path")}
                      </span>
                      <code className="break-all font-mono text-xs text-slate-800 dark:text-slate-200">
                        {entry.value}
                      </code>
                    </div>
                    {entry.note ? (
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        {entry.note}
                      </p>
                    ) : null}
                  </div>
                  <button
                    type="button"
                    aria-label={t("security.allowlist_remove_aria", {
                      value: entry.value,
                    })}
                    onClick={() => void handleRemoveAllowlist(entry.id)}
                    className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                  >
                    {t("security.allowlist_remove")}
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      ) : null}

      {activeTab === "databases" ? (
        <div className="space-y-5">
          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                {t("security.db_title")}
              </h2>
              {dbStatus ? (
                <span
                  className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                    dbStatus.using_bundled_starter
                      ? "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200"
                      : "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200"
                  }`}
                >
                  {dbStatus.using_bundled_starter
                    ? t("security.db_bundled_badge")
                    : t("security.db_signed_badge")}
                </span>
              ) : null}
            </div>

            {dbStatus ? (
              <dl className="mt-3 grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-xl bg-slate-50 p-3 dark:bg-slate-800/60">
                  <dt className="text-slate-500 dark:text-slate-400">
                    {t("security.db_version")}
                  </dt>
                  <dd className="mt-1 font-mono text-sm font-semibold text-slate-900 dark:text-white">
                    {dbStatus.version}
                  </dd>
                </div>
                <div className="rounded-xl bg-slate-50 p-3 dark:bg-slate-800/60">
                  <dt className="text-slate-500 dark:text-slate-400">
                    {t("security.db_rules_count")}
                  </dt>
                  <dd className="mt-1 text-sm font-semibold tabular-nums text-slate-900 dark:text-white">
                    {String(dbStatus.rule_count)}
                  </dd>
                </div>
                <div className="rounded-xl bg-slate-50 p-3 dark:bg-slate-800/60">
                  <dt className="text-slate-500 dark:text-slate-400">
                    {t("security.db_hashes_count")}
                  </dt>
                  <dd className="mt-1 text-sm font-semibold tabular-nums text-slate-900 dark:text-white">
                    {String(dbStatus.hash_count)}
                  </dd>
                </div>
                <div className="rounded-xl bg-slate-50 p-3 dark:bg-slate-800/60">
                  <dt className="text-slate-500 dark:text-slate-400">
                    {t("security.db_updated")}
                  </dt>
                  <dd className="mt-1 text-sm font-semibold text-slate-900 dark:text-white">
                    {dbStatus.updated_unix_secs > 0
                      ? formatDate(dbStatus.updated_unix_secs, i18n.language)
                      : t("security.db_never_updated")}
                  </dd>
                </div>
              </dl>
            ) : null}

            {dbStatus?.signed_by_key_id ? (
              <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">
                {`${t("security.db_signer")}: ${dbStatus.signed_by_key_id}`}
              </p>
            ) : null}

            <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
              {t("security.db_verify_note")}
            </p>

            <form
              onSubmit={(event) => void handleImportBundle(event)}
              className="mt-4 space-y-3 border-t border-slate-100 pt-4 dark:border-slate-800"
            >
              <h3 className="text-sm font-medium text-slate-900 dark:text-white">
                {t("security.db_import_bundle")}
              </h3>
              <div>
                <label
                  htmlFor="krait-bundle-dir"
                  className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300"
                >
                  {t("security.db_bundle_dir_label")}
                </label>
                <div className="flex gap-2">
                  <input
                    id="krait-bundle-dir"
                    type="text"
                    value={bundleDir}
                    onChange={(event) => setBundleDir(event.target.value)}
                    placeholder={t("security.db_bundle_dir_placeholder")}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                  />
                  <button
                    type="button"
                    onClick={() => void handlePickBundleDir()}
                    className="shrink-0 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                  >
                    {t("security.choose_folder")}
                  </button>
                </div>
              </div>
              <div>
                <label
                  htmlFor="krait-bundle-pubkey"
                  className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300"
                >
                  {t("security.db_pubkey_label")}
                </label>
                <input
                  id="krait-bundle-pubkey"
                  type="text"
                  value={bundlePubkey}
                  onChange={(event) => setBundlePubkey(event.target.value)}
                  placeholder={t("security.db_pubkey_placeholder")}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={importingBundle}
                className="rounded-lg bg-brand-700 px-4 py-2 text-sm font-medium text-white hover:bg-brand-800 disabled:opacity-50"
              >
                {importingBundle
                  ? t("security.db_importing")
                  : t("security.db_apply_button")}
              </button>
            </form>
          </section>

          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                {t("security.guard_title")}
              </h2>
              <span
                className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                  securitySettings.download_usb_guard_enabled
                    ? "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-200"
                    : "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                }`}
              >
                {securitySettings.download_usb_guard_enabled
                  ? t("security.guard_status_on")
                  : t("security.guard_status_off")}
              </span>
            </div>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
              {t("security.guard_desc")}
            </p>
            <label className="mt-3 flex cursor-pointer items-center gap-2.5 text-sm font-medium text-slate-800 dark:text-slate-100">
              <input
                type="checkbox"
                disabled={savingSecurity}
                checked={securitySettings.download_usb_guard_enabled}
                onChange={(event) =>
                  void handleToggleGuard(event.target.checked)
                }
                className="h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-500"
              />
              {t("security.guard_toggle_label")}
            </label>
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              {t("security.guard_zero_bg_note")}
            </p>
          </section>

          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              {t("security.cloud_title")}
            </h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
              {t("security.cloud_desc")}
            </p>

            <div className="mt-4 space-y-3">
              <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium text-slate-800 dark:text-slate-100">
                <input
                  type="checkbox"
                  disabled={savingSecurity}
                  checked={securitySettings.cloud_lookup_enabled}
                  onChange={(event) =>
                    void handleUpdateCloudSettings({
                      ...securitySettings,
                      cloud_lookup_enabled: event.target.checked,
                    })
                  }
                  className="h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-500"
                />
                {t("security.cloud_toggle_label")}
              </label>

              <label className="flex cursor-pointer items-center gap-2.5 text-sm text-slate-700 dark:text-slate-200">
                <input
                  type="checkbox"
                  disabled={savingSecurity}
                  checked={securitySettings.malwarebazaar_enabled}
                  onChange={(event) =>
                    void handleUpdateCloudSettings({
                      ...securitySettings,
                      malwarebazaar_enabled: event.target.checked,
                    })
                  }
                  className="h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-500"
                />
                {t("security.cloud_malwarebazaar_label")}
              </label>
            </div>

            <form
              onSubmit={(event) => void handleSaveVtKey(event)}
              className="mt-4 space-y-2 border-t border-slate-100 pt-4 dark:border-slate-800"
            >
              <label
                htmlFor="krait-vt-api-key"
                className="block text-xs font-medium text-slate-600 dark:text-slate-300"
              >
                {t("security.cloud_vt_key_label")}
              </label>
              <div className="flex flex-wrap gap-2">
                <input
                  id="krait-vt-api-key"
                  type="password"
                  autoComplete="off"
                  value={vtKeyInput}
                  onChange={(event) => setVtKeyInput(event.target.value)}
                  placeholder={t("security.cloud_vt_key_placeholder")}
                  className="min-w-[220px] flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
                <button
                  type="submit"
                  disabled={savingSecurity || vtKeyInput.trim().length === 0}
                  className="rounded-lg bg-brand-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-brand-800 disabled:opacity-50"
                >
                  {t("security.cloud_vt_key_save")}
                </button>
                {securitySettings.virustotal_api_key_configured ? (
                  <button
                    type="button"
                    disabled={savingSecurity}
                    onClick={() => void handleClearVtKey()}
                    className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                  >
                    {t("security.cloud_vt_key_clear")}
                  </button>
                ) : null}
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {securitySettings.virustotal_api_key_configured
                  ? t("security.cloud_vt_key_configured")
                  : t("security.cloud_vt_key_not_configured")}
              </p>
            </form>
          </section>
        </div>
      ) : null}

      {activeTab === "tamper" ? (
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                {t("tamper.title")}
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {t("tamper.subtitle")}
              </p>
            </div>
            <button
              type="button"
              disabled={tamperAuditing}
              onClick={() => void runTamperAudit()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-brand-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-brand-800 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${tamperAuditing ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {tamperAuditing ? t("tamper.auditing") : t("tamper.run_audit")}
            </button>
          </div>

          {pendingTamperElevation ? (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{t("error.elevation_required")}</span>
              </div>
              <button
                type="button"
                disabled={repairBusyId !== null}
                onClick={() =>
                  void handleRepairTamper(pendingTamperElevation, true)
                }
                className="rounded-lg bg-amber-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-900 disabled:opacity-50"
              >
                {t("tamper.repair_elevated")}
              </button>
            </div>
          ) : null}

          {tamperLoaded && tamperFindings.length === 0 ? (
            <div className="flex items-center gap-2 rounded-2xl border border-emerald-200 bg-emerald-50 p-5 text-sm text-emerald-900 dark:border-emerald-800/70 dark:bg-emerald-950/35 dark:text-emerald-200">
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{t("tamper.empty")}</span>
            </div>
          ) : (
            <div className="space-y-3">
              {tamperFindings.map((finding) => {
                const isCritical = finding.severity === "Critical";
                const manualHint =
                  finding.kind === "SipDisabled"
                    ? t("tamper.manual_sip_hint")
                    : finding.kind === "GatekeeperDisabled"
                      ? t("tamper.manual_gatekeeper_hint")
                      : null;
                return (
                  <article
                    key={finding.id}
                    className={`rounded-2xl border bg-white p-5 shadow-sm dark:bg-slate-900 ${
                      isCritical
                        ? "border-rose-200 dark:border-rose-800/70"
                        : "border-amber-200 dark:border-amber-800/70"
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                              isCritical
                                ? "bg-rose-100 text-rose-900 dark:bg-rose-900/40 dark:text-rose-200"
                                : "bg-amber-100 text-amber-900 dark:bg-amber-900/40 dark:text-amber-200"
                            }`}
                          >
                            {isCritical
                              ? t("tamper.severity_critical")
                              : t("tamper.severity_warning")}
                          </span>
                          <code className="break-all font-mono text-xs text-slate-600 dark:text-slate-300">
                            {finding.target}
                          </code>
                        </div>
                        <p className="text-sm text-slate-900 dark:text-white">
                          {formatLocalizedText(finding.summary)}
                        </p>
                        {!finding.repairable && manualHint ? (
                          <p className="text-xs text-slate-600 dark:text-slate-400">
                            {manualHint}
                          </p>
                        ) : null}
                      </div>

                      <div>
                        {finding.repairable ? (
                          <button
                            type="button"
                            disabled={repairBusyId === finding.id}
                            onClick={() =>
                              void handleRepairTamper(finding, false)
                            }
                            className="inline-flex items-center gap-1.5 rounded-lg bg-brand-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-brand-800 disabled:opacity-50"
                          >
                            <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                            {t("tamper.repair_action")}
                          </button>
                        ) : (
                          <span className="inline-flex items-center rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                            {t("tamper.repair_manual_only")}
                          </span>
                        )}
                      </div>
                    </div>

                    {finding.technical_detail ? (
                      <details className="mt-3 border-t border-slate-100 pt-2 text-xs dark:border-slate-800">
                        <summary className="cursor-pointer select-none font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300">
                          {t("security.technical_details")}
                        </summary>
                        <code className="mt-2 block break-all rounded-lg bg-slate-50 p-2.5 font-mono text-[11px] text-slate-600 dark:bg-slate-800/60 dark:text-slate-300">
                          {finding.technical_detail}
                        </code>
                      </details>
                    ) : null}
                  </article>
                );
              })}
            </div>
          )}
        </section>
      ) : null}

      <ConfirmModal
        open={pendingDelete !== null}
        title={t("security.quarantine_confirm_delete_title")}
        body={t("security.quarantine_confirm_delete_body", {
          name:
            pendingDelete?.original_path.split(/[/\\]/).pop() ??
            pendingDelete?.id ??
            "",
        })}
        confirmLabel={t("security.quarantine_delete")}
        cancelLabel={t("common.cancel")}
        tone="danger"
        onConfirm={() => void handleConfirmDeleteQuarantine()}
        onCancel={() => setPendingDelete(null)}
      />

      <AtomicRemediationModal
        open={atomicTarget !== null}
        rootPid={atomicTarget?.pid ?? null}
        targetName={atomicTarget?.name}
        onClose={() => setAtomicTarget(null)}
        onCompleted={(report) => {
          void refreshQuarantine();
          const terminatedPids = new Set(report.terminated_pids);
          if (atomicTarget) {
            terminatedPids.add(atomicTarget.pid);
          }
          if (terminatedPids.size > 0) {
            setFindings((prev) =>
              prev.filter(
                (item) =>
                  item.target_pid === null ||
                  !terminatedPids.has(item.target_pid),
              ),
            );
          }
        }}
      />
    </div>
  );
}
