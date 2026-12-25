import {
  Camera,
  ChevronDown,
  ChevronUp,
  ClipboardCheck,
  ExternalLink,
  FolderLock,
  FolderPlus,
  Globe,
  Mic,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Snowflake,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { kraitApi } from "../api/tauri";
import { formatLocalizedText } from "../i18n";
import type {
  ClipperAlert,
  ConnectionState,
  CryptoAssetKind,
  MediaUsageEntry,
  NetworkAuditFinding,
  NetworkAuditKind,
  NetworkConnection,
  NetworkRiskKind,
  PrivacySettings,
  SensitiveFolderAlert,
} from "../types/krait";
import { formatErrorDetail } from "../utils/format";

type NetPrivacyTab = "connections" | "audit" | "privacy";
type ConnectionFilter = "all" | "risky" | "listening";

interface NetPrivacyPageProps {
  clipperAlerts?: ClipperAlert[];
  folderAlerts?: SensitiveFolderAlert[];
}

const DEFAULT_PRIVACY_SETTINGS: PrivacySettings = {
  clipper_guard_enabled: false,
  sensitive_folder_watch_enabled: false,
  watched_folders: [],
};

const STATE_LABEL_KEY: Record<ConnectionState, string> = {
  Established: "netwatch.state_established",
  Listen: "netwatch.state_listen",
  SynSent: "netwatch.state_syn_sent",
  TimeWait: "netwatch.state_time_wait",
  CloseWait: "netwatch.state_close_wait",
  Other: "netwatch.state_other",
};

const RISK_LABEL_KEY: Record<NetworkRiskKind, string> = {
  MiningPoolPort: "netwatch.risk_mining_pool_port",
  MiningPoolHost: "netwatch.risk_mining_pool_host",
  SuspiciousPort: "netwatch.risk_suspicious_port",
  ExposedListener: "netwatch.risk_exposed_listener",
};

const AUDIT_KIND_LABEL_KEY: Record<NetworkAuditKind, string> = {
  SystemProxy: "net_audit.kind_system_proxy",
  CustomDns: "net_audit.kind_custom_dns",
  UserRootCa: "net_audit.kind_user_root_ca",
  ExposedListeningPort: "net_audit.kind_exposed_port",
};

const CRYPTO_ASSET_LABEL_KEY: Record<CryptoAssetKind, string> = {
  Bitcoin: "clipper.asset_bitcoin",
  Ethereum: "clipper.asset_ethereum",
  Solana: "clipper.asset_solana",
  TronUsdt: "clipper.asset_tron_usdt",
  Monero: "clipper.asset_monero",
};

function formatEndpoint(addr: string | null, port: number | null): string {
  if (!addr) {
    return "—";
  }
  if (port === null) {
    return addr;
  }
  return addr.includes(":") && !addr.startsWith("[")
    ? `[${addr}]:${port}`
    : `${addr}:${port}`;
}

export function NetPrivacyPage({
  clipperAlerts: externalClipperAlerts,
  folderAlerts: externalFolderAlerts,
}: NetPrivacyPageProps) {
  const { t } = useTranslation();
  const [activeTab, setActiveTab] = useState<NetPrivacyTab>("connections");

  // Connections (NetWatch) state
  const [connections, setConnections] = useState<NetworkConnection[]>([]);
  const [connLoading, setConnLoading] = useState(true);
  const [connLoadError, setConnLoadError] = useState<string | null>(null);
  const [connActionError, setConnActionError] = useState<string | null>(null);
  const [connNotice, setConnNotice] = useState<string | null>(null);
  const [connFilter, setConnFilter] = useState<ConnectionFilter>("all");
  const [connSearch, setConnSearch] = useState("");
  const [pollingPaused, setPollingPaused] = useState(false);

  // Network Audit state
  const [auditFindings, setAuditFindings] = useState<NetworkAuditFinding[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditLoaded, setAuditLoaded] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [expandedAuditIds, setExpandedAuditIds] = useState<Set<string>>(
    () => new Set(),
  );

  // Privacy & Clipper Guard state
  const [mediaUsage, setMediaUsage] = useState<MediaUsageEntry[]>([]);
  const [mediaLoading, setMediaLoading] = useState(false);
  const [mediaError, setMediaError] = useState<string | null>(null);
  const [privacySettings, setPrivacySettings] = useState<PrivacySettings>(
    DEFAULT_PRIVACY_SETTINGS,
  );
  const [privacyBusy, setPrivacyBusy] = useState(false);
  const [privacyNotice, setPrivacyNotice] = useState<string | null>(null);
  const [privacyError, setPrivacyError] = useState<string | null>(null);
  const [manualFolder, setManualFolder] = useState("");
  const [localClipperAlerts, setLocalClipperAlerts] = useState<ClipperAlert[]>(
    [],
  );
  const [localFolderAlerts, setLocalFolderAlerts] = useState<
    SensitiveFolderAlert[]
  >([]);

  const effectiveClipperAlerts = externalClipperAlerts ?? localClipperAlerts;
  const effectiveFolderAlerts = externalFolderAlerts ?? localFolderAlerts;
  const shouldFetchLocalAlerts =
    externalClipperAlerts === undefined && externalFolderAlerts === undefined;

  const mountedRef = useRef(true);
  const auditAutoLoadedRef = useRef(false);
  const connReqSeqRef = useRef(0);
  const auditReqSeqRef = useRef(0);
  const mediaReqSeqRef = useRef(0);
  const privacySettingsRef = useRef<PrivacySettings>(DEFAULT_PRIVACY_SETTINGS);
  const privacySaveSeqRef = useRef(0);

  const setPrivacySettingsTracked = useCallback((next: PrivacySettings) => {
    privacySettingsRef.current = next;
    setPrivacySettings(next);
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadConnections = useCallback(
    async (silent = false) => {
      const seq = ++connReqSeqRef.current;
      if (!silent) {
        setConnLoading(true);
        setConnLoadError(null);
      }
      try {
        const items = await kraitApi.listNetworkConnections();
        if (!mountedRef.current || seq !== connReqSeqRef.current) {
          return;
        }
        setConnections(items);
        setConnLoadError(null);
      } catch (err) {
        if (!mountedRef.current || seq !== connReqSeqRef.current) {
          return;
        }
        setConnLoadError(
          t("netwatch.load_failed", {
            detail: formatErrorDetail(err, t("error.unknown")),
          }),
        );
      } finally {
        if (mountedRef.current && seq === connReqSeqRef.current) {
          setConnLoading(false);
        }
      }
    },
    [t],
  );

  const loadNetworkAudit = useCallback(async () => {
    const seq = ++auditReqSeqRef.current;
    setAuditLoading(true);
    setAuditError(null);
    try {
      const findings = await kraitApi.auditNetworkConfig();
      if (!mountedRef.current || seq !== auditReqSeqRef.current) {
        return;
      }
      setAuditFindings(findings);
      setAuditLoaded(true);
    } catch (err) {
      if (!mountedRef.current || seq !== auditReqSeqRef.current) {
        return;
      }
      setAuditError(
        t("net_audit.load_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      if (mountedRef.current && seq === auditReqSeqRef.current) {
        setAuditLoading(false);
      }
    }
  }, [t]);

  const loadMediaUsage = useCallback(async () => {
    const seq = ++mediaReqSeqRef.current;
    setMediaLoading(true);
    setMediaError(null);
    try {
      const entries = await kraitApi.listMediaUsage();
      if (!mountedRef.current || seq !== mediaReqSeqRef.current) {
        return;
      }
      setMediaUsage(entries);
    } catch (err) {
      if (!mountedRef.current || seq !== mediaReqSeqRef.current) {
        return;
      }
      setMediaError(
        t("privacy.media_load_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      if (mountedRef.current && seq === mediaReqSeqRef.current) {
        setMediaLoading(false);
      }
    }
  }, [t]);

  const loadPrivacyData = useCallback(async () => {
    const saveSeqAtStart = privacySaveSeqRef.current;
    await Promise.all([
      loadMediaUsage(),
      kraitApi
        .getPrivacySettings()
        .then((loaded) => {
          if (
            mountedRef.current &&
            privacySaveSeqRef.current === saveSeqAtStart
          ) {
            setPrivacySettingsTracked(loaded);
          }
        })
        .catch(() => {}),
      shouldFetchLocalAlerts
        ? kraitApi
            .listPrivacyAlerts()
            .then((snapshot) => {
              if (mountedRef.current) {
                setLocalClipperAlerts(snapshot.clipper_alerts);
                setLocalFolderAlerts(snapshot.folder_alerts);
              }
            })
            .catch(() => {})
        : Promise.resolve(),
    ]);
  }, [shouldFetchLocalAlerts, loadMediaUsage, setPrivacySettingsTracked]);

  // Initial connections load + 5s live polling while on connections tab
  useEffect(() => {
    void loadConnections(false);
  }, [loadConnections]);

  useEffect(() => {
    if (activeTab !== "connections" || pollingPaused) {
      return;
    }
    const timer = window.setInterval(() => {
      void loadConnections(true);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [activeTab, pollingPaused, loadConnections]);

  // Load audit once automatically on first tab visit; load privacy data on privacy tab visit
  useEffect(() => {
    if (activeTab === "audit" && !auditAutoLoadedRef.current) {
      auditAutoLoadedRef.current = true;
      void loadNetworkAudit();
    } else if (activeTab === "privacy") {
      void loadPrivacyData();
    }
  }, [activeTab, loadNetworkAudit, loadPrivacyData]);

  const filteredConnections = useMemo(() => {
    const query = connSearch.trim().toLowerCase();
    return connections.filter((conn) => {
      if (connFilter === "risky" && conn.risk === null) {
        return false;
      }
      if (connFilter === "listening" && conn.state !== "Listen") {
        return false;
      }
      if (!query) {
        return true;
      }
      const haystack = [
        conn.process_name,
        String(conn.pid),
        conn.local_addr,
        String(conn.local_port),
        conn.remote_addr ?? "",
        conn.remote_port !== null ? String(conn.remote_port) : "",
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(query);
    });
  }, [connections, connFilter, connSearch]);

  const handleRevealConnection = async (exePath: string) => {
    setConnActionError(null);
    try {
      await kraitApi.revealPath(exePath);
    } catch (err) {
      setConnActionError(
        t("netwatch.action_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const handleFreezeConnection = async (conn: NetworkConnection) => {
    setConnActionError(null);
    setConnNotice(null);
    try {
      await kraitApi.controlProcess(conn.pid, conn.process_name, "Freeze", false);
      setConnNotice(
        t("netwatch.action_frozen_notice", {
          process: conn.process_name || `PID ${conn.pid}`,
          pid: String(conn.pid),
        }),
      );
    } catch (err) {
      setConnActionError(
        t("netwatch.action_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    }
  };

  const toggleAuditDetails = (id: string) => {
    setExpandedAuditIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const persistPrivacySettings = async (next: PrivacySettings) => {
    const seq = ++privacySaveSeqRef.current;
    const previous = privacySettingsRef.current;
    setPrivacySettingsTracked(next);
    setPrivacyBusy(true);
    setPrivacyError(null);
    setPrivacyNotice(null);
    try {
      const saved = await kraitApi.savePrivacySettings(next);
      if (!mountedRef.current || seq !== privacySaveSeqRef.current) {
        return;
      }
      setPrivacySettingsTracked(saved);
      setPrivacyNotice(t("privacy.settings_saved"));
    } catch (err) {
      if (!mountedRef.current || seq !== privacySaveSeqRef.current) {
        return;
      }
      setPrivacySettingsTracked(previous);
      setPrivacyError(
        t("privacy.settings_save_failed", {
          detail: formatErrorDetail(err, t("error.unknown")),
        }),
      );
    } finally {
      if (mountedRef.current && seq === privacySaveSeqRef.current) {
        setPrivacyBusy(false);
      }
    }
  };

  const handleAddWatchedFolder = async (folder: string) => {
    const trimmed = folder.trim();
    const current = privacySettingsRef.current;
    if (!trimmed || current.watched_folders.includes(trimmed)) {
      return;
    }
    setManualFolder("");
    await persistPrivacySettings({
      ...current,
      watched_folders: [...current.watched_folders, trimmed],
    });
  };

  const handlePickWatchedFolder = async () => {
    try {
      const picked = await kraitApi.pickDirectory();
      if (picked && mountedRef.current) {
        await handleAddWatchedFolder(picked);
      }
    } catch (err) {
      if (mountedRef.current) {
        setPrivacyError(
          t("privacy.settings_save_failed", {
            detail: formatErrorDetail(err, t("error.unknown")),
          }),
        );
      }
    }
  };

  const handleRemoveWatchedFolder = async (folder: string) => {
    const current = privacySettingsRef.current;
    await persistPrivacySettings({
      ...current,
      watched_folders: current.watched_folders.filter(
        (item) => item !== folder,
      ),
    });
  };

  const tabs: ReadonlyArray<{
    id: NetPrivacyTab;
    labelKey: string;
    Icon: typeof Globe;
  }> = [
    { id: "connections", labelKey: "netwatch.tab_title", Icon: Globe },
    { id: "audit", labelKey: "net_audit.tab_title", Icon: ShieldAlert },
    { id: "privacy", labelKey: "privacy.tab_title", Icon: ShieldCheck },
  ];

  return (
    <div className="space-y-6">
      <div
        role="tablist"
        aria-label={t("privacy.tabs_aria")}
        className="inline-flex flex-wrap gap-1 rounded-xl border border-slate-200 bg-white p-1 shadow-sm dark:border-slate-800 dark:bg-slate-900"
      >
        {tabs.map(({ id, labelKey, Icon }) => {
          const isSelected = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={isSelected}
              onClick={() => setActiveTab(id)}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition-colors ${
                isSelected
                  ? "bg-brand-50 text-brand-800 dark:bg-brand-900/40 dark:text-brand-100"
                  : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
              }`}
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
              {t(labelKey)}
            </button>
          );
        })}
      </div>

      {/* Sub-tab 1: Connections (NetWatch) */}
      {activeTab === "connections" ? (
        <section role="tabpanel" className="space-y-5">
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  {t("netwatch.title")}
                </h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                  {t("netwatch.subtitle")}
                </p>
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  {t("netwatch.offline_note")}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPollingPaused((prev) => !prev)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  {pollingPaused ? (
                    <>
                      <Play className="h-3.5 w-3.5" aria-hidden="true" />
                      {t("netwatch.resume_polling")}
                    </>
                  ) : (
                    <>
                      <Pause className="h-3.5 w-3.5" aria-hidden="true" />
                      {t("netwatch.pause_polling")}
                    </>
                  )}
                </button>
                <button
                  type="button"
                  disabled={connLoading}
                  onClick={() => void loadConnections(false)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${connLoading ? "animate-spin" : ""}`}
                    aria-hidden="true"
                  />
                  {t("netwatch.refresh")}
                </button>
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
              <input
                type="search"
                value={connSearch}
                aria-label={t("netwatch.search_label")}
                placeholder={t("netwatch.search_placeholder")}
                onChange={(event) => setConnSearch(event.target.value)}
                className="min-w-[220px] flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    ["all", "netwatch.filter_all"],
                    ["risky", "netwatch.filter_risky"],
                    ["listening", "netwatch.filter_listening"],
                  ] as const
                ).map(([value, labelKey]) => (
                  <button
                    key={value}
                    type="button"
                    onClick={() => setConnFilter(value)}
                    className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                      connFilter === value
                        ? "bg-brand-700 text-white"
                        : "bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
                    }`}
                  >
                    {t(labelKey)}
                  </button>
                ))}
              </div>
            </div>

            {pollingPaused ? (
              <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                {t("netwatch.polling_paused")}
              </p>
            ) : null}
          </div>

          {connLoadError ? (
            <div
              role="alert"
              className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {connLoadError}
            </div>
          ) : null}

          {connActionError ? (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              <span>{connActionError}</span>
              <button
                type="button"
                onClick={() => setConnActionError(null)}
                className="text-xs font-medium underline hover:no-underline"
              >
                {t("common.dismiss")}
              </button>
            </div>
          ) : null}

          {connNotice ? (
            <div
              role="status"
              className="rounded-xl border border-brand-200 bg-brand-50 px-4 py-3 text-xs text-brand-900 dark:border-brand-800/70 dark:bg-brand-900/25 dark:text-brand-100"
            >
              {connNotice}
            </div>
          ) : null}

          {connLoading && connections.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
              {t("netwatch.loading")}
            </div>
          ) : !connLoadError && filteredConnections.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
              {t("netwatch.empty")}
            </div>
          ) : filteredConnections.length > 0 ? (
            <div className="overflow-x-auto rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-slate-800">
                <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:bg-slate-800/60 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">{t("netwatch.col_process")}</th>
                    <th className="px-3 py-3">{t("netwatch.col_protocol")}</th>
                    <th className="px-3 py-3">{t("netwatch.col_local")}</th>
                    <th className="px-3 py-3">{t("netwatch.col_remote")}</th>
                    <th className="px-3 py-3">{t("netwatch.col_state")}</th>
                    <th className="px-3 py-3">{t("netwatch.col_risk")}</th>
                    <th className="px-4 py-3 text-right">
                      {t("netwatch.col_actions")}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {filteredConnections.map((conn, idx) => {
                    const rowKey = `${conn.pid}-${conn.protocol}-${conn.local_addr}-${conn.local_port}-${conn.remote_addr ?? ""}-${conn.remote_port ?? ""}-${idx}`;
                    const isHighRisk =
                      conn.risk === "MiningPoolHost" ||
                      conn.risk === "MiningPoolPort";
                    return (
                      <tr
                        key={rowKey}
                        className="align-top hover:bg-slate-50/70 dark:hover:bg-slate-800/40"
                      >
                        <td className="px-4 py-3">
                          <div className="font-semibold text-slate-900 dark:text-white">
                            {conn.process_name || `PID ${conn.pid}`}
                          </div>
                          <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            PID {conn.pid}
                          </div>
                        </td>
                        <td className="px-3 py-3 font-mono text-slate-700 dark:text-slate-300">
                          {conn.protocol.toUpperCase()}
                        </td>
                        <td className="px-3 py-3 font-mono text-slate-700 dark:text-slate-300">
                          {formatEndpoint(conn.local_addr, conn.local_port)}
                        </td>
                        <td className="px-3 py-3 font-mono text-slate-700 dark:text-slate-300">
                          {formatEndpoint(conn.remote_addr, conn.remote_port)}
                        </td>
                        <td className="px-3 py-3 text-slate-600 dark:text-slate-300">
                          {t(STATE_LABEL_KEY[conn.state])}
                        </td>
                        <td className="px-3 py-3">
                          {conn.risk ? (
                            <div className="space-y-1">
                              <span
                                className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium ${
                                  isHighRisk
                                    ? "bg-rose-100 text-rose-900 dark:bg-rose-950/70 dark:text-rose-200"
                                    : "bg-amber-100 text-amber-900 dark:bg-amber-950/70 dark:text-amber-200"
                                }`}
                              >
                                {t(RISK_LABEL_KEY[conn.risk])}
                              </span>
                              {conn.risk_summary ? (
                                <p className="max-w-xs text-[11px] leading-snug text-slate-600 dark:text-slate-300">
                                  {formatLocalizedText(conn.risk_summary)}
                                </p>
                              ) : null}
                            </div>
                          ) : (
                            <span className="inline-flex rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-medium text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">
                              {t("netwatch.risk_safe")}
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center justify-end gap-1.5">
                            {conn.exe_path ? (
                              <button
                                type="button"
                                onClick={() =>
                                  void handleRevealConnection(conn.exe_path!)
                                }
                                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                              >
                                <ExternalLink
                                  className="h-3 w-3"
                                  aria-hidden="true"
                                />
                                {t("netwatch.action_reveal")}
                              </button>
                            ) : null}
                            <button
                              type="button"
                              onClick={() => void handleFreezeConnection(conn)}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                            >
                              <Snowflake
                                className="h-3 w-3"
                                aria-hidden="true"
                              />
                              {t("netwatch.action_freeze")}
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>
      ) : null}

      {/* Sub-tab 2: Network Audit */}
      {activeTab === "audit" ? (
        <section role="tabpanel" className="space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                {t("net_audit.title")}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                {t("net_audit.subtitle")}
              </p>
            </div>
            <button
              type="button"
              disabled={auditLoading}
              onClick={() => void loadNetworkAudit()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-brand-700 px-4 py-2 text-xs font-medium text-white shadow-sm hover:bg-brand-800 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${auditLoading ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {auditLoading
                ? t("net_audit.auditing")
                : t("net_audit.run_audit")}
            </button>
          </div>

          {auditError ? (
            <div
              role="alert"
              className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {auditError}
            </div>
          ) : null}

          {auditLoading && !auditLoaded ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
              {t("net_audit.auditing")}
            </div>
          ) : auditLoaded && !auditError && auditFindings.length === 0 ? (
            <div
              role="status"
              className="flex items-center gap-3 rounded-2xl border border-emerald-200 bg-emerald-50/80 p-5 text-sm text-emerald-950 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-100"
            >
              <ShieldCheck
                className="h-5 w-5 shrink-0 text-emerald-600 dark:text-emerald-400"
                aria-hidden="true"
              />
              <span>{t("net_audit.empty")}</span>
            </div>
          ) : auditFindings.length > 0 ? (
            <div className="space-y-3">
              {auditFindings.map((finding) => {
                const expanded = expandedAuditIds.has(finding.id);
                const isCritical = finding.severity === "Critical";
                return (
                  <div
                    key={finding.id}
                    className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-slate-900 dark:text-white">
                          {t(AUDIT_KIND_LABEL_KEY[finding.kind])}
                        </span>
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                            isCritical
                              ? "bg-rose-100 text-rose-900 dark:bg-rose-950/70 dark:text-rose-200"
                              : "bg-amber-100 text-amber-900 dark:bg-amber-950/70 dark:text-amber-200"
                          }`}
                        >
                          {isCritical
                            ? t("tamper.severity_critical")
                            : t("tamper.severity_warning")}
                        </span>
                      </div>
                      <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        {finding.target}
                      </span>
                    </div>

                    <p className="mt-2 text-sm leading-relaxed text-slate-700 dark:text-slate-200">
                      {formatLocalizedText(finding.summary)}
                    </p>

                    <div className="mt-3">
                      <button
                        type="button"
                        onClick={() => toggleAuditDetails(finding.id)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-brand-700 hover:underline dark:text-brand-300"
                      >
                        {expanded ? (
                          <>
                            <ChevronUp
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                            {t("net_audit.hide_details")}
                          </>
                        ) : (
                          <>
                            <ChevronDown
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                            {t("net_audit.show_details")}
                          </>
                        )}
                      </button>
                      {expanded ? (
                        <pre className="mt-2 overflow-x-auto rounded-lg bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-600 dark:bg-slate-800/70 dark:text-slate-300">
                          {finding.technical_detail}
                        </pre>
                      ) : null}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : null}
        </section>
      ) : null}

      {/* Sub-tab 3: Privacy & Clipper Guard */}
      {activeTab === "privacy" ? (
        <section role="tabpanel" className="space-y-5">
          <div className="rounded-2xl border border-brand-200 bg-brand-50/70 px-5 py-4 text-xs leading-relaxed text-brand-950 dark:border-brand-900/60 dark:bg-brand-950/30 dark:text-brand-100">
            {t("privacy.zero_bg_banner")}
          </div>

          {privacyError ? (
            <div
              role="alert"
              className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
            >
              {privacyError}
            </div>
          ) : null}

          {privacyNotice ? (
            <div
              role="status"
              className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-100"
            >
              {privacyNotice}
            </div>
          ) : null}

          {/* Camera & Microphone Access */}
          <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  {t("privacy.media_title")}
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  {t("privacy.subtitle")}
                </p>
              </div>
              <button
                type="button"
                disabled={mediaLoading}
                onClick={() => void loadMediaUsage()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${mediaLoading ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                {t("privacy.media_refresh")}
              </button>
            </div>

            {mediaError ? (
              <div
                role="alert"
                className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100"
              >
                {mediaError}
              </div>
            ) : mediaLoading && mediaUsage.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {t("privacy.media_loading")}
              </p>
            ) : mediaUsage.length === 0 ? (
              <p className="rounded-xl bg-slate-50 px-4 py-3 text-xs text-slate-600 dark:bg-slate-800/60 dark:text-slate-300">
                {t("privacy.media_empty")}
              </p>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2">
                {mediaUsage.map((entry, idx) => {
                  const isCamera = entry.device === "Camera";
                  return (
                    <div
                      key={`${entry.device}-${entry.app_name}-${entry.pid ?? idx}`}
                      className="flex items-start gap-3 rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-700 dark:bg-slate-800/50"
                    >
                      <div className="rounded-lg bg-white p-2 text-brand-700 shadow-sm dark:bg-slate-900 dark:text-brand-300">
                        {isCamera ? (
                          <Camera className="h-4 w-4" aria-hidden="true" />
                        ) : (
                          <Mic className="h-4 w-4" aria-hidden="true" />
                        )}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                            {entry.app_name}
                          </span>
                          <span className="rounded-full bg-slate-200 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-700 dark:text-slate-200">
                            {isCamera
                              ? t("privacy.device_camera")
                              : t("privacy.device_microphone")}
                          </span>
                          <span
                            className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                              entry.active
                                ? "bg-amber-100 text-amber-900 dark:bg-amber-950/70 dark:text-amber-200"
                                : "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300"
                            }`}
                          >
                            {entry.active
                              ? t("privacy.media_active_badge")
                              : t("privacy.media_recent_badge")}
                          </span>
                        </div>
                        {entry.detail ? (
                          <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                            {entry.detail}
                          </p>
                        ) : null}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Crypto-Clipper Clipboard Guard (Opt-In) */}
          <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="flex items-start gap-2.5">
                <ClipboardCheck
                  className="mt-0.5 h-5 w-5 shrink-0 text-brand-600 dark:text-brand-400"
                  aria-hidden="true"
                />
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                      {t("clipper.title")}
                    </h3>
                    <span className="rounded-full bg-emerald-100 px-2.5 py-0.5 text-[11px] font-medium text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">
                      {t("clipper.zero_logging_badge")}
                    </span>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                    {t("clipper.desc")}
                  </p>
                </div>
              </div>
            </div>

            <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium text-slate-800 dark:text-slate-100">
              <input
                type="checkbox"
                checked={privacySettings.clipper_guard_enabled}
                disabled={privacyBusy}
                onChange={(event) =>
                  void persistPrivacySettings({
                    ...privacySettings,
                    clipper_guard_enabled: event.target.checked,
                  })
                }
                className="h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-600 dark:border-slate-600 dark:bg-slate-800"
              />
              <span>{t("clipper.toggle_label")}</span>
            </label>

            <div className="space-y-2 border-t border-slate-100 pt-3 dark:border-slate-800">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                {t("clipper.alerts_title")}
              </h4>
              {effectiveClipperAlerts.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {t("clipper.alerts_empty")}
                </p>
              ) : (
                <ul className="space-y-2">
                  {effectiveClipperAlerts.map((alert) => (
                    <li
                      key={alert.id}
                      className="rounded-xl border border-rose-200 bg-rose-50/70 p-3.5 text-xs dark:border-rose-900/60 dark:bg-rose-950/30"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="rounded-full bg-rose-100 px-2 py-0.5 font-semibold text-rose-900 dark:bg-rose-900/60 dark:text-rose-100">
                          {t(CRYPTO_ASSET_LABEL_KEY[alert.asset])}
                        </span>
                        <span className="font-mono text-[11px] text-rose-800 dark:text-rose-200">
                          {t("clipper.alert_latency", {
                            ms: String(alert.swap_latency_ms),
                          })}
                        </span>
                      </div>
                      <p className="mt-1.5 leading-relaxed text-rose-950 dark:text-rose-100">
                        {formatLocalizedText(alert.summary)}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* Sensitive Folder Watch (Opt-In) */}
          <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-start gap-2.5">
              <FolderLock
                className="mt-0.5 h-5 w-5 shrink-0 text-brand-600 dark:text-brand-400"
                aria-hidden="true"
              />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  {t("privacy.folder_watch_title")}
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  {t("privacy.folder_watch_desc")}
                </p>
              </div>
            </div>

            <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium text-slate-800 dark:text-slate-100">
              <input
                type="checkbox"
                checked={privacySettings.sensitive_folder_watch_enabled}
                disabled={privacyBusy}
                onChange={(event) =>
                  void persistPrivacySettings({
                    ...privacySettings,
                    sensitive_folder_watch_enabled: event.target.checked,
                  })
                }
                className="h-4 w-4 rounded border-slate-300 text-brand-700 focus:ring-brand-600 dark:border-slate-600 dark:bg-slate-800"
              />
              <span>{t("privacy.folder_watch_toggle")}</span>
            </label>

            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                value={manualFolder}
                disabled={privacyBusy}
                placeholder={t("privacy.folder_placeholder")}
                onChange={(event) => setManualFolder(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    event.preventDefault();
                    void handleAddWatchedFolder(manualFolder);
                  }
                }}
                className="min-w-[220px] flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-500/20 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
              <button
                type="button"
                disabled={privacyBusy || manualFolder.trim().length === 0}
                onClick={() => void handleAddWatchedFolder(manualFolder)}
                className="rounded-lg border border-slate-300 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-200 disabled:opacity-45 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                {t("storage.roots_manual_add")}
              </button>
              <button
                type="button"
                disabled={privacyBusy}
                onClick={() => void handlePickWatchedFolder()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <FolderPlus className="h-3.5 w-3.5" aria-hidden="true" />
                {t("privacy.folder_add_button")}
              </button>
            </div>

            {privacySettings.watched_folders.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {t("privacy.folder_empty")}
              </p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {privacySettings.watched_folders.map((folder) => (
                  <span
                    key={folder}
                    className="inline-flex max-w-full items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-3 py-1 font-mono text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                  >
                    <span className="truncate">{folder}</span>
                    <button
                      type="button"
                      disabled={privacyBusy}
                      aria-label={t("privacy.folder_remove_aria", {
                        path: folder,
                      })}
                      onClick={() => void handleRemoveWatchedFolder(folder)}
                      className="rounded-full p-0.5 text-slate-400 hover:bg-slate-200 hover:text-slate-700 dark:hover:bg-slate-700 dark:hover:text-slate-100"
                    >
                      <X className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </span>
                ))}
              </div>
            )}

            <div className="space-y-2 border-t border-slate-100 pt-3 dark:border-slate-800">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                {t("privacy.folder_alerts_title")}
              </h4>
              {effectiveFolderAlerts.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {t("privacy.folder_alerts_empty")}
                </p>
              ) : (
                <ul className="space-y-2">
                  {effectiveFolderAlerts.map((alert) => (
                    <li
                      key={alert.id}
                      className="rounded-xl border border-amber-200 bg-amber-50/70 p-3.5 text-xs text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-100"
                    >
                      <p className="leading-relaxed">
                        {formatLocalizedText(alert.summary)}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </section>
      ) : null}
    </div>
  );
}
