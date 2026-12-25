//! NetWatch live per-process connection risk correlator and network tampering audit aggregator.
//!
//! 100% local offline matching — Krait never transmits connection tables, IPs, or hostnames
//! over the network.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use krait_common::error::KraitResult;
use krait_common::guard::TamperSeverity;
use krait_common::i18n::LocalizedText;
use krait_common::models::ProcessInfo;
use krait_common::privacy::{
    ConnectionProtocol, ConnectionState, NetworkAuditFinding, NetworkAuditKind, NetworkConnection,
    NetworkRiskKind,
};
use krait_platform::traits::NetworkBackend;

/// Well-known Stratum and cryptocurrency mining-pool TCP ports.
pub const MINING_POOL_PORTS: &[u16] = &[
    3333, 4444, 5555, 7777, 8888, 9999, 13333, 14433, 14444, 45560, 45700,
];

const KNOWN_MINING_POOL_DOMAINS: &[&str] = &[
    "nanopool.org",
    "supportxmr.com",
    "minexmr.com",
    "f2pool.com",
    "2miners.com",
    "hashvault.pro",
    "moneroocean.stream",
    "nicehash.com",
    "ethermine.org",
    "poolin.com",
    "herominers.com",
    "antpool.com",
    "viabtc.com",
    "woolypooly.com",
    "unmineable.com",
    "slushpool.com",
    "flexpool.io",
    "hiveon.net",
];

fn normalize_bind_addr(addr: &str) -> &str {
    let trimmed = addr.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .split_once('%')
        .map_or(unbracketed, |(ip_part, _)| ip_part)
}

/// Returns `true` when `addr` represents a loopback bind/target (`127.*`, `::1`, `[::1]`,
/// `::ffff:127.*`, or `localhost`).
#[must_use]
pub fn is_loopback_bind(addr: &str) -> bool {
    let normalized = normalize_bind_addr(addr);
    if normalized.is_empty() {
        return false;
    }
    if normalized.eq_ignore_ascii_case("localhost") || normalized.eq_ignore_ascii_case("localhost.")
    {
        return true;
    }
    match normalized.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

/// Returns `true` when `addr` binds all network interfaces (`0.0.0.0`, `::`, `[::]`, `*`,
/// or `::ffff:0.0.0.0`).
#[must_use]
pub fn is_wildcard_bind(addr: &str) -> bool {
    let normalized = normalize_bind_addr(addr);
    if normalized.is_empty() {
        return false;
    }
    if normalized == "*" {
        return true;
    }
    match normalized.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_unspecified(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified())
        }
        Err(_) => false,
    }
}

/// Returns `true` when `host` matches a known cryptocurrency mining-pool domain or a
/// `stratum.*` DNS label boundary.
///
/// Uses strict DNS label-boundary matching to avoid substring false positives
/// (e.g. `notnanopool.org`, `substratum.io`, and `stratum1.ntp.org` return `false`).
#[must_use]
pub fn is_known_mining_pool_host(host: &str) -> bool {
    let normalized = normalize_bind_addr(host).trim_end_matches('.');
    if normalized.is_empty()
        || normalized.len() > 255
        || normalized
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\')
    {
        return false;
    }
    if normalized.parse::<IpAddr>().is_ok() {
        return false;
    }

    let lower = normalized.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|lbl| lbl.is_empty()) {
        return false;
    }

    if KNOWN_MINING_POOL_DOMAINS
        .iter()
        .any(|domain| matches_domain_boundary(&lower, domain))
    {
        return true;
    }

    labels
        .get(..labels.len().saturating_sub(1))
        .is_some_and(|non_tld| non_tld.contains(&"stratum"))
}

fn matches_domain_boundary(host_lower: &str, domain: &str) -> bool {
    host_lower == domain
        || host_lower
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Inspects live per-process connections from `backend`, enriches process names and executable
/// paths from `processes`, and attaches local-only risk classifications.
///
/// - Outbound `Established` / `SynSent` sockets matching [`is_known_mining_pool_host`] receive
///   [`NetworkRiskKind::MiningPoolHost`].
/// - Outbound non-loopback `Established` / `SynSent` sockets targeting [`MINING_POOL_PORTS`]
///   receive [`NetworkRiskKind::MiningPoolPort`].
/// - `Listen` sockets bound to [`is_wildcard_bind`] receive [`NetworkRiskKind::ExposedListener`].
/// - Loopback listeners (`127.0.0.1`, `::1`, `localhost`) are **never** flagged.
pub fn inspect_network_connections(
    backend: &dyn NetworkBackend,
    processes: &[ProcessInfo],
) -> KraitResult<Vec<NetworkConnection>> {
    let mut connections = backend.list_connections()?;
    let proc_by_pid: HashMap<u32, &ProcessInfo> = processes.iter().map(|p| (p.pid, p)).collect();

    for conn in &mut connections {
        if let Some(proc_info) = proc_by_pid.get(&conn.pid) {
            if conn.process_name.trim().is_empty() && !proc_info.name.is_empty() {
                conn.process_name.clone_from(&proc_info.name);
            }
            if conn.exe_path.is_none() && proc_info.exe_path.is_some() {
                conn.exe_path.clone_from(&proc_info.exe_path);
            }
        }

        let display_proc = display_process_name(conn);
        conn.risk = None;
        conn.risk_summary = None;

        match conn.state {
            ConnectionState::Established | ConnectionState::SynSent => {
                if let Some(ref remote_host) = conn.remote_addr
                    && is_known_mining_pool_host(remote_host)
                {
                    conn.risk = Some(NetworkRiskKind::MiningPoolHost);
                    conn.risk_summary = Some(
                        LocalizedText::new("netwatch.summary_mining_pool_host")
                            .with_param("process", &display_proc)
                            .with_param("host", remote_host),
                    );
                } else if let Some(remote_port) = conn.remote_port
                    && MINING_POOL_PORTS.contains(&remote_port)
                    && !conn.remote_addr.as_deref().is_some_and(is_loopback_bind)
                {
                    let remote_display = conn.remote_addr.as_deref().unwrap_or("unknown");
                    conn.risk = Some(NetworkRiskKind::MiningPoolPort);
                    conn.risk_summary = Some(
                        LocalizedText::new("netwatch.summary_mining_pool_port")
                            .with_param("process", &display_proc)
                            .with_param("remote", remote_display)
                            .with_param("port", remote_port.to_string()),
                    );
                }
            }
            ConnectionState::Listen => {
                if !is_loopback_bind(&conn.local_addr) && is_wildcard_bind(&conn.local_addr) {
                    conn.risk = Some(NetworkRiskKind::ExposedListener);
                    conn.risk_summary = Some(
                        LocalizedText::new("netwatch.summary_exposed_listener")
                            .with_param("process", &display_proc)
                            .with_param("addr", &conn.local_addr)
                            .with_param("port", conn.local_port.to_string()),
                    );
                }
            }
            ConnectionState::TimeWait | ConnectionState::CloseWait | ConnectionState::Other => {}
        }
    }

    connections.sort_by(|a, b| {
        risk_priority(a.risk)
            .cmp(&risk_priority(b.risk))
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| a.remote_port.cmp(&b.remote_port))
    });

    Ok(connections)
}

/// Runs the Wave 3B network tampering audit by combining OS configuration findings from
/// `backend.audit_network_config()` with deduplicated [`NetworkAuditKind::ExposedListeningPort`]
/// findings derived from wildcard `Listen` sockets in `connections`.
///
/// Loopback listeners (`127.0.0.1`, `::1`) never produce exposed-port findings.
pub fn run_network_audit(
    backend: &dyn NetworkBackend,
    connections: &[NetworkConnection],
) -> KraitResult<Vec<NetworkAuditFinding>> {
    let mut findings = backend.audit_network_config()?;
    let mut seen_ids: HashSet<String> = findings.iter().map(|f| f.id.clone()).collect();

    for conn in connections {
        if conn.state != ConnectionState::Listen {
            continue;
        }
        if is_loopback_bind(&conn.local_addr) || !is_wildcard_bind(&conn.local_addr) {
            continue;
        }

        let (proto_lower, proto_upper) = match conn.protocol {
            ConnectionProtocol::Tcp => ("tcp", "TCP"),
            ConnectionProtocol::Udp => ("udp", "UDP"),
        };
        let addr_token = canonical_wildcard_id_token(&conn.local_addr);
        let id = format!(
            "net_audit:exposed_port:{proto_lower}:{addr_token}:{}",
            conn.local_port
        );
        if !seen_ids.insert(id.clone()) {
            continue;
        }

        let display_proc = display_process_name(conn);
        let target = format_endpoint(&conn.local_addr, conn.local_port);
        let exe_suffix = conn
            .exe_path
            .as_ref()
            .map(|p| format!(" exe={}", p.display()))
            .unwrap_or_default();

        findings.push(NetworkAuditFinding {
            id,
            kind: NetworkAuditKind::ExposedListeningPort,
            severity: TamperSeverity::Warning,
            target: target.clone(),
            summary: LocalizedText::new("net_audit.summary_exposed_port")
                .with_param("process", &display_proc)
                .with_param("addr", &conn.local_addr)
                .with_param("port", conn.local_port.to_string()),
            technical_detail: format!(
                "{proto_upper} {target} pid={} process={display_proc}{exe_suffix}",
                conn.pid
            ),
        });
    }

    findings.sort_by(|a, b| {
        severity_priority(a.severity)
            .cmp(&severity_priority(b.severity))
            .then_with(|| audit_kind_priority(a.kind).cmp(&audit_kind_priority(b.kind)))
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(findings)
}

fn display_process_name(conn: &NetworkConnection) -> String {
    let trimmed = conn.process_name.trim();
    if trimmed.is_empty() {
        format!("PID {}", conn.pid)
    } else {
        trimmed.to_owned()
    }
}

fn canonical_wildcard_id_token(addr: &str) -> &'static str {
    let normalized = normalize_bind_addr(addr);
    if normalized == "*" {
        return "any";
    }
    match normalized.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => "0_0_0_0",
        Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some() => "0_0_0_0",
        Ok(IpAddr::V6(_)) => "ipv6_any",
        Err(_) => "wildcard",
    }
}

fn format_endpoint(addr: &str, port: u16) -> String {
    let normalized = normalize_bind_addr(addr);
    if normalized.contains(':') {
        format!("[{normalized}]:{port}")
    } else {
        format!("{normalized}:{port}")
    }
}

const fn risk_priority(risk: Option<NetworkRiskKind>) -> u8 {
    match risk {
        Some(NetworkRiskKind::MiningPoolHost) => 0,
        Some(NetworkRiskKind::MiningPoolPort) => 1,
        Some(NetworkRiskKind::SuspiciousPort) => 2,
        Some(NetworkRiskKind::ExposedListener) => 3,
        None => 4,
    }
}

const fn severity_priority(severity: TamperSeverity) -> u8 {
    match severity {
        TamperSeverity::Critical => 0,
        TamperSeverity::Warning => 1,
    }
}

const fn audit_kind_priority(kind: NetworkAuditKind) -> u8 {
    match kind {
        NetworkAuditKind::UserRootCa => 0,
        NetworkAuditKind::SystemProxy => 1,
        NetworkAuditKind::CustomDns => 2,
        NetworkAuditKind::ExposedListeningPort => 3,
    }
}
