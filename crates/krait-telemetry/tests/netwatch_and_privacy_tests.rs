use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use krait_common::guard::TamperSeverity;
use krait_common::i18n::LocalizedText;
use krait_common::models::ProcessInfo;
use krait_common::privacy::{
    ConnectionProtocol, ConnectionState, CryptoAssetKind, NetworkAuditFinding, NetworkAuditKind,
    NetworkConnection, NetworkRiskKind, SensitiveFolderAlert,
};
use krait_platform::mock::MockPlatform;
use krait_telemetry::netwatch::{
    MINING_POOL_PORTS, inspect_network_connections, is_known_mining_pool_host, is_loopback_bind,
    is_wildcard_bind, run_network_audit,
};
use krait_telemetry::privacy_guard::{
    CLIPPER_MAX_SWAP_LATENCY_MS, ClipperDetector, SensitiveFolderWatcher, classify_crypto_address,
    redact_address,
};

fn make_proc(pid: u32, name: &str, exe_path: Option<PathBuf>) -> ProcessInfo {
    ProcessInfo {
        pid,
        parent_pid: Some(100),
        name: name.to_string(),
        exe_path,
        cpu_percent: 5.0,
        memory_bytes: 64 * 1024 * 1024,
        disk_write_bytes_per_sec: 0,
        disk_written_total_bytes: 0,
        is_frozen: false,
        is_throttled: false,
        is_protected: false,
        hogs: Vec::new(),
    }
}

#[test]
fn test_netwatch_flags_mining_pool_and_wildcard_listeners_but_ignores_loopback() {
    assert!(MINING_POOL_PORTS.contains(&14444));
    assert!(MINING_POOL_PORTS.contains(&3333));

    assert!(is_loopback_bind("127.0.0.1"));
    assert!(is_loopback_bind("127.0.0.53"));
    assert!(is_loopback_bind("::1"));
    assert!(is_loopback_bind("[::1]"));
    assert!(is_loopback_bind("localhost"));
    assert!(!is_loopback_bind("0.0.0.0"));
    assert!(!is_loopback_bind("::"));

    assert!(is_wildcard_bind("0.0.0.0"));
    assert!(is_wildcard_bind("::"));
    assert!(is_wildcard_bind("[::]"));
    assert!(is_wildcard_bind("*"));
    assert!(is_wildcard_bind("::ffff:0.0.0.0"));
    assert!(!is_wildcard_bind("127.0.0.1"));
    assert!(!is_wildcard_bind("::1"));
    assert!(!is_wildcard_bind("192.168.1.25"));

    assert!(is_known_mining_pool_host("xmr-eu1.nanopool.org"));
    assert!(is_known_mining_pool_host("pool.supportxmr.com"));
    assert!(is_known_mining_pool_host("stratum.example.com"));
    assert!(is_known_mining_pool_host("eu.stratum.example.org"));
    assert!(!is_known_mining_pool_host("notnanopool.org"));
    assert!(!is_known_mining_pool_host("substratum.io"));
    assert!(!is_known_mining_pool_host("stratum1.ntp.org"));
    assert!(!is_known_mining_pool_host("github.com"));
    assert!(!is_known_mining_pool_host(".nanopool.org"));
    assert!(!is_known_mining_pool_host("a..nanopool.org"));
    assert!(!is_known_mining_pool_host("..supportxmr.com"));

    let mock = MockPlatform::new();
    mock.configure(|state| {
        state.network_connections = vec![
            // Outbound mining pool port (enriched from processes slice)
            NetworkConnection {
                pid: 4100,
                process_name: String::new(),
                exe_path: None,
                protocol: ConnectionProtocol::Tcp,
                local_addr: "192.168.1.10".to_string(),
                local_port: 51234,
                remote_addr: Some("198.51.100.42".to_string()),
                remote_port: Some(14444),
                state: ConnectionState::Established,
                risk: None,
                risk_summary: None,
            },
            // Outbound known mining pool host on non-stratum port
            NetworkConnection {
                pid: 4101,
                process_name: "stealth_worker".to_string(),
                exe_path: None,
                protocol: ConnectionProtocol::Tcp,
                local_addr: "192.168.1.10".to_string(),
                local_port: 51235,
                remote_addr: Some("xmr-eu1.nanopool.org".to_string()),
                remote_port: Some(443),
                state: ConnectionState::SynSent,
                risk: None,
                risk_summary: None,
            },
            // Wildcard exposed listener 0.0.0.0:8080 (plus duplicate to test dedup)
            NetworkConnection {
                pid: 4200,
                process_name: "open_srv.exe".to_string(),
                exe_path: Some(PathBuf::from(r"C:\Apps\open_srv.exe")),
                protocol: ConnectionProtocol::Tcp,
                local_addr: "0.0.0.0".to_string(),
                local_port: 8080,
                remote_addr: None,
                remote_port: None,
                state: ConnectionState::Listen,
                risk: None,
                risk_summary: None,
            },
            NetworkConnection {
                pid: 4200,
                process_name: "open_srv.exe".to_string(),
                exe_path: Some(PathBuf::from(r"C:\Apps\open_srv.exe")),
                protocol: ConnectionProtocol::Tcp,
                local_addr: "0.0.0.0".to_string(),
                local_port: 8080,
                remote_addr: None,
                remote_port: None,
                state: ConnectionState::Listen,
                risk: None,
                risk_summary: None,
            },
            // Loopback IPv4 listener 127.0.0.1:5173 -> MUST NOT be flagged
            NetworkConnection {
                pid: 4300,
                process_name: "vite".to_string(),
                exe_path: None,
                protocol: ConnectionProtocol::Tcp,
                local_addr: "127.0.0.1".to_string(),
                local_port: 5173,
                remote_addr: None,
                remote_port: None,
                state: ConnectionState::Listen,
                risk: None,
                risk_summary: None,
            },
            // Loopback IPv6 listener ::1:3000 -> MUST NOT be flagged
            NetworkConnection {
                pid: 4301,
                process_name: "node".to_string(),
                exe_path: None,
                protocol: ConnectionProtocol::Tcp,
                local_addr: "::1".to_string(),
                local_port: 3000,
                remote_addr: None,
                remote_port: None,
                state: ConnectionState::Listen,
                risk: None,
                risk_summary: None,
            },
            // Normal HTTPS outbound -> MUST NOT be flagged
            NetworkConnection {
                pid: 4400,
                process_name: "firefox".to_string(),
                exe_path: None,
                protocol: ConnectionProtocol::Tcp,
                local_addr: "192.168.1.10".to_string(),
                local_port: 52000,
                remote_addr: Some("93.184.216.34".to_string()),
                remote_port: Some(443),
                state: ConnectionState::Established,
                risk: None,
                risk_summary: None,
            },
        ];
        state.network_audit_findings = vec![NetworkAuditFinding {
            id: "net_audit:proxy:http_127_0_0_1_8888".to_string(),
            kind: NetworkAuditKind::SystemProxy,
            severity: TamperSeverity::Warning,
            target: "http://127.0.0.1:8888".to_string(),
            summary: LocalizedText::new("net_audit.summary_system_proxy")
                .with_param("proxy", "http://127.0.0.1:8888"),
            technical_detail: "mock proxy".to_string(),
        }];
    });

    let processes = vec![make_proc(
        4100,
        "xmrig_sim.exe",
        Some(PathBuf::from(r"C:\Temp\xmrig_sim.exe")),
    )];

    let connections = inspect_network_connections(&mock, &processes)
        .unwrap_or_else(|e| panic!("inspect_network_connections failed: {e}"));

    let miner_port = connections
        .iter()
        .find(|c| c.pid == 4100)
        .unwrap_or_else(|| panic!("missing pid 4100"));
    assert_eq!(miner_port.process_name, "xmrig_sim.exe");
    assert_eq!(
        miner_port.exe_path.as_deref(),
        Some(PathBuf::from(r"C:\Temp\xmrig_sim.exe").as_path())
    );
    assert_eq!(miner_port.risk, Some(NetworkRiskKind::MiningPoolPort));
    let port_summary = miner_port
        .risk_summary
        .as_ref()
        .unwrap_or_else(|| panic!("missing risk_summary for MiningPoolPort"));
    assert_eq!(port_summary.key, "netwatch.summary_mining_pool_port");
    assert_eq!(
        port_summary.params.get("process").map(String::as_str),
        Some("xmrig_sim.exe")
    );
    assert_eq!(
        port_summary.params.get("remote").map(String::as_str),
        Some("198.51.100.42")
    );
    assert_eq!(
        port_summary.params.get("port").map(String::as_str),
        Some("14444")
    );

    let miner_host = connections
        .iter()
        .find(|c| c.pid == 4101)
        .unwrap_or_else(|| panic!("missing pid 4101"));
    assert_eq!(miner_host.risk, Some(NetworkRiskKind::MiningPoolHost));
    let host_summary = miner_host
        .risk_summary
        .as_ref()
        .unwrap_or_else(|| panic!("missing risk_summary for MiningPoolHost"));
    assert_eq!(host_summary.key, "netwatch.summary_mining_pool_host");
    assert_eq!(
        host_summary.params.get("host").map(String::as_str),
        Some("xmr-eu1.nanopool.org")
    );

    let open_srv = connections
        .iter()
        .find(|c| c.pid == 4200)
        .unwrap_or_else(|| panic!("missing pid 4200"));
    assert_eq!(open_srv.risk, Some(NetworkRiskKind::ExposedListener));
    let open_summary = open_srv
        .risk_summary
        .as_ref()
        .unwrap_or_else(|| panic!("missing risk_summary for ExposedListener"));
    assert_eq!(open_summary.key, "netwatch.summary_exposed_listener");
    assert_eq!(
        open_summary.params.get("addr").map(String::as_str),
        Some("0.0.0.0")
    );
    assert_eq!(
        open_summary.params.get("port").map(String::as_str),
        Some("8080")
    );

    let loopback_v4 = connections
        .iter()
        .find(|c| c.pid == 4300)
        .unwrap_or_else(|| panic!("missing pid 4300"));
    assert_eq!(
        loopback_v4.risk, None,
        "127.0.0.1 listener must NEVER be flagged"
    );
    assert_eq!(loopback_v4.risk_summary, None);

    let loopback_v6 = connections
        .iter()
        .find(|c| c.pid == 4301)
        .unwrap_or_else(|| panic!("missing pid 4301"));
    assert_eq!(loopback_v6.risk, None, "::1 listener must NEVER be flagged");
    assert_eq!(loopback_v6.risk_summary, None);

    let normal = connections
        .iter()
        .find(|c| c.pid == 4400)
        .unwrap_or_else(|| panic!("missing pid 4400"));
    assert_eq!(normal.risk, None);

    // Network audit combines backend findings + deduplicated ExposedListeningPort findings.
    let audit = run_network_audit(&mock, &connections)
        .unwrap_or_else(|e| panic!("run_network_audit failed: {e}"));
    assert!(
        audit
            .iter()
            .any(|f| f.kind == NetworkAuditKind::SystemProxy),
        "must preserve backend audit findings"
    );
    let exposed_findings: Vec<&NetworkAuditFinding> = audit
        .iter()
        .filter(|f| f.kind == NetworkAuditKind::ExposedListeningPort)
        .collect();
    assert_eq!(
        exposed_findings.len(),
        1,
        "duplicate 0.0.0.0:8080 listeners must be deduplicated and loopback listeners ignored"
    );
    assert_eq!(exposed_findings[0].target, "0.0.0.0:8080");
    assert_eq!(
        exposed_findings[0].summary.key,
        "net_audit.summary_exposed_port"
    );
    assert_eq!(
        exposed_findings[0]
            .summary
            .params
            .get("process")
            .map(String::as_str),
        Some("open_srv.exe")
    );
    assert_eq!(
        exposed_findings[0]
            .summary
            .params
            .get("addr")
            .map(String::as_str),
        Some("0.0.0.0")
    );
    assert_eq!(
        exposed_findings[0]
            .summary
            .params
            .get("port")
            .map(String::as_str),
        Some("8080")
    );
}

#[test]
fn test_clipper_detector_catches_fast_swap_redacts_addresses_and_avoids_false_positives() {
    assert_eq!(CLIPPER_MAX_SWAP_LATENCY_MS, 2_000);

    // Synthetic valid-format crypto addresses (not real user secrets).
    let btc_orig = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    let btc_swap = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";
    let eth_orig = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
    let eth_swap = "0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B";
    let trx_addr = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL";
    let xmr_addr = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";
    let sol_addr = "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV";

    assert_eq!(
        classify_crypto_address(btc_orig),
        Some(CryptoAssetKind::Bitcoin)
    );
    assert_eq!(
        classify_crypto_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
        Some(CryptoAssetKind::Bitcoin)
    );
    assert_eq!(
        classify_crypto_address(eth_orig),
        Some(CryptoAssetKind::Ethereum)
    );
    assert_eq!(
        classify_crypto_address(trx_addr),
        Some(CryptoAssetKind::TronUsdt)
    );
    assert_eq!(
        classify_crypto_address(xmr_addr),
        Some(CryptoAssetKind::Monero)
    );
    assert_eq!(
        classify_crypto_address(sol_addr),
        Some(CryptoAssetKind::Solana)
    );

    // Ordinary prose, paths, hashes, and identifiers must NEVER false-positive.
    for benign in [
        "",
        "hello world this is normal text",
        "https://example.com/bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        r"C:\Users\alice\Documents\notes.txt",
        "/home/alice/.ssh/id_ed25519",
        "ThisIsALongRustTypeIdentifierWithNoDigitsAtAll",
        "some_snake_case_identifier_with_1234567890",
        "d41d8cd98f00b204e9800998ecf8427e", // lowercase MD5 hex (no uppercase)
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // uppercase only (no digits/lowercase)
        "1234567890123456789012345678901234", // digits only
        "bc1qINVALIDUPPERCASE0123456789abcdef012345",
    ] {
        assert_eq!(
            classify_crypto_address(benign),
            None,
            "benign text must not classify as crypto address: {benign:?}"
        );
    }

    assert_eq!(redact_address(btc_orig), "bc1q\u{2026}f3t4");
    assert_eq!(redact_address("short"), "****");
    assert_eq!(redact_address("123456789"), "****");
    assert_eq!(redact_address("1234567890"), "1234\u{2026}7890");
    assert_eq!(redact_address("абвгдежзийклмн"), "абвг\u{2026}клмн");

    // Rapid BTC swap (+300ms) -> fires ClipperAlert with strict redaction.
    let mut detector = ClipperDetector::new();
    assert!(detector.observe(Some(btc_orig), 10_000).is_none());
    // Identical re-copy at +100ms -> no alert.
    assert!(detector.observe(Some(btc_orig), 10_100).is_none());

    let btc_alert = detector
        .observe(Some(btc_swap), 10_300)
        .unwrap_or_else(|| panic!("expected ClipperAlert on rapid BTC swap"));
    assert_eq!(btc_alert.asset, CryptoAssetKind::Bitcoin);
    assert_eq!(btc_alert.original_redacted, "bc1q\u{2026}f3t4");
    assert_eq!(btc_alert.replaced_redacted, "bc1q\u{2026}fmv3");
    assert_eq!(btc_alert.swap_latency_ms, 300);
    assert_eq!(btc_alert.detected_unix_secs, 10);
    assert_eq!(btc_alert.summary.key, "clipper.alert_summary");
    assert_eq!(
        btc_alert.summary.params.get("original").map(String::as_str),
        Some("bc1q\u{2026}f3t4")
    );
    assert_eq!(
        btc_alert.summary.params.get("replaced").map(String::as_str),
        Some("bc1q\u{2026}fmv3")
    );
    assert_eq!(
        btc_alert.summary.params.get("ms").map(String::as_str),
        Some("300")
    );

    let serialized_btc =
        serde_json::to_string(&btc_alert).unwrap_or_else(|e| panic!("serialize failed: {e}"));
    assert!(
        !serialized_btc.contains(btc_orig),
        "ClipperAlert JSON MUST NEVER contain original wallet address"
    );
    assert!(
        !serialized_btc.contains(btc_swap),
        "ClipperAlert JSON MUST NEVER contain replaced wallet address"
    );

    // Non-crypto text resets detector state cleanly.
    assert!(
        detector
            .observe(Some("ordinary clipboard text"), 10_400)
            .is_none()
    );

    // Rapid ETH swap (+300ms) -> fires ClipperAlert with strict redaction.
    assert!(detector.observe(Some(eth_orig), 20_000).is_none());
    let eth_alert = detector
        .observe(Some(eth_swap), 20_300)
        .unwrap_or_else(|| panic!("expected ClipperAlert on rapid ETH swap"));
    assert_eq!(eth_alert.asset, CryptoAssetKind::Ethereum);
    assert_eq!(eth_alert.swap_latency_ms, 300);
    let serialized_eth =
        serde_json::to_string(&eth_alert).unwrap_or_else(|e| panic!("serialize failed: {e}"));
    assert!(!serialized_eth.contains(eth_orig));
    assert!(!serialized_eth.contains(eth_swap));

    // Slow copy (+5000ms > 2000ms) -> must NOT alert.
    assert!(detector.observe(Some(eth_orig), 30_000).is_none());
    assert!(
        detector.observe(Some(eth_swap), 35_000).is_none(),
        "slow manual wallet copy (+5000ms) must not trigger clipper alert"
    );

    // Different asset kind within 200ms -> must NOT alert.
    assert!(detector.observe(Some(btc_orig), 40_000).is_none());
    assert!(
        detector.observe(Some(eth_orig), 40_200).is_none(),
        "switching between different asset kinds must not trigger clipper alert"
    );

    // Non-monotonic timestamp (clock moved backwards) -> must NOT alert.
    assert!(detector.observe(Some(btc_orig), 50_000).is_none());
    assert!(
        detector.observe(Some(btc_swap), 49_500).is_none(),
        "backward timestamp must not trigger clipper alert"
    );

    // Ethereum EIP-55 mixed-case vs all-lowercase is the same address -> NO false positive.
    let eth_orig_lower = eth_orig.to_ascii_lowercase();
    assert!(detector.observe(Some(eth_orig), 55_000).is_none());
    assert!(
        detector.observe(Some(&eth_orig_lower), 55_200).is_none(),
        "Ethereum EIP-55 mixed-case vs lowercase normalization must NOT false-positive"
    );

    // Same-digest clock rollback clamps seen_ms so a subsequent genuine swap still fires.
    assert!(detector.observe(Some(btc_orig), 70_000).is_none());
    assert!(detector.observe(Some(btc_orig), 65_000).is_none());
    let rollback_alert = detector
        .observe(Some(btc_swap), 65_300)
        .unwrap_or_else(|| panic!("expected ClipperAlert after same-digest clock rollback"));
    assert_eq!(rollback_alert.asset, CryptoAssetKind::Bitcoin);
    assert_eq!(rollback_alert.swap_latency_ms, 300);

    // Owned transient helper zeroizes caller buffer and catches rapid swap.
    assert!(
        detector
            .observe_owned(Some(eth_orig.to_owned()), 80_000)
            .is_none()
    );
    let owned_alert = detector
        .observe_owned(Some(eth_swap.to_owned()), 80_250)
        .unwrap_or_else(|| panic!("expected ClipperAlert from observe_owned"));
    assert_eq!(owned_alert.asset, CryptoAssetKind::Ethereum);
    assert_eq!(owned_alert.swap_latency_ms, 250);
}

#[test]
fn test_sensitive_folder_watcher_detects_write_and_stops_cleanly() {
    let temp = tempfile::Builder::new()
        .prefix("krait-privacy-watch-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|e| panic!("tempdir failed: {e}"));

    let watched_dir = temp.path().join("sensitive_keys");
    fs::create_dir_all(&watched_dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));

    let missing_dir = temp.path().join("does_not_exist");
    let regular_file = temp.path().join("not_a_dir.txt");
    fs::write(&regular_file, b"synthetic").unwrap_or_else(|e| panic!("write file failed: {e}"));

    let alerts: Arc<Mutex<Vec<SensitiveFolderAlert>>> = Arc::new(Mutex::new(Vec::new()));
    let alerts_cb = Arc::clone(&alerts);

    let watcher = SensitiveFolderWatcher::start(
        vec![
            watched_dir.clone(),
            watched_dir.clone(),
            missing_dir,
            regular_file,
        ],
        move |alert| {
            if let Ok(mut guard) = alerts_cb.lock() {
                guard.push(alert);
            }
        },
    )
    .unwrap_or_else(|e| panic!("SensitiveFolderWatcher::start failed: {e}"));

    assert_eq!(
        watcher.watched_roots(),
        std::slice::from_ref(&watched_dir),
        "must watch only deduplicated existing non-symlink directories"
    );

    // Allow OS watcher backend a brief moment to register before writing.
    std::thread::sleep(Duration::from_millis(100));

    let synthetic_file = watched_dir.join("id_test_synthetic.key");
    fs::write(&synthetic_file, b"synthetic non-secret fixture bytes")
        .unwrap_or_else(|e| panic!("write synthetic fixture failed: {e}"));

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut found: Option<SensitiveFolderAlert> = None;
    while Instant::now() < deadline {
        if let Ok(guard) = alerts.lock()
            && let Some(alert) = guard.iter().find(|a| {
                a.touched_path.file_name().and_then(|n| n.to_str()) == Some("id_test_synthetic.key")
            })
        {
            found = Some(alert.clone());
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let alert = found.unwrap_or_else(|| {
        let seen = alerts.lock().map(|g| g.clone()).unwrap_or_default();
        panic!("expected SensitiveFolderAlert for synthetic file write; got: {seen:?}");
    });
    assert!(!alert.id.is_empty());
    assert_eq!(alert.watched_root, watched_dir);
    assert!(matches!(
        alert.event_kind.as_str(),
        "create" | "modify" | "remove"
    ));
    assert_eq!(alert.summary.key, "privacy.folder_alert_summary");
    assert!(alert.summary.params.contains_key("event"));
    assert!(alert.summary.params.contains_key("root"));
    assert!(alert.summary.params.contains_key("path"));

    // Clean stop joins worker thread and emits no further alerts.
    watcher.stop();

    let count_after_stop = alerts.lock().map(|g| g.len()).unwrap_or(0);
    fs::write(watched_dir.join("after_stop.txt"), b"after stop")
        .unwrap_or_else(|e| panic!("write after stop failed: {e}"));
    std::thread::sleep(Duration::from_millis(200));
    let count_later = alerts.lock().map(|g| g.len()).unwrap_or(0);
    assert_eq!(
        count_after_stop, count_later,
        "stopped watcher must emit zero alerts"
    );
}

#[test]
fn test_sensitive_folder_watcher_empty_filtered_roots_spawns_nothing_and_two_root_attribution() {
    let temp = tempfile::Builder::new()
        .prefix("krait-privacy-multi-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|e| panic!("tempdir failed: {e}"));

    let missing_dir = temp.path().join("nonexistent_dir");
    let plain_file = temp.path().join("plain.txt");
    fs::write(&plain_file, b"plain").unwrap_or_else(|e| panic!("write file failed: {e}"));

    // (a) Empty / fully-filtered roots must NOT spawn an OS watcher or worker thread.
    let empty_watcher = SensitiveFolderWatcher::start(Vec::new(), |_| {})
        .unwrap_or_else(|e| panic!("empty start failed: {e}"));
    assert!(empty_watcher.watched_roots().is_empty());
    assert!(
        !empty_watcher.is_active(),
        "empty roots must not spawn watcher or worker thread"
    );
    empty_watcher.stop();

    let filtered_watcher = SensitiveFolderWatcher::start(vec![missing_dir, plain_file], |_| {})
        .unwrap_or_else(|e| panic!("filtered start failed: {e}"));
    assert!(filtered_watcher.watched_roots().is_empty());
    assert!(
        !filtered_watcher.is_active(),
        "fully-filtered roots must not spawn watcher or worker thread"
    );
    filtered_watcher.stop();

    // (b) 2-root attribution + canonical deduplication (`root_a/./` vs `root_a`).
    let root_a = temp.path().join("root_a");
    let root_b = temp.path().join("root_b");
    fs::create_dir_all(&root_a).unwrap_or_else(|e| panic!("mkdir root_a failed: {e}"));
    fs::create_dir_all(&root_b).unwrap_or_else(|e| panic!("mkdir root_b failed: {e}"));
    let root_a_alias = root_a.join(".");

    let alerts: Arc<Mutex<Vec<SensitiveFolderAlert>>> = Arc::new(Mutex::new(Vec::new()));
    let alerts_cb = Arc::clone(&alerts);
    let watcher = SensitiveFolderWatcher::start(
        vec![root_a.clone(), root_a_alias, root_b.clone()],
        move |alert| {
            if let Ok(mut guard) = alerts_cb.lock() {
                guard.push(alert);
            }
        },
    )
    .unwrap_or_else(|e| panic!("2-root watcher start failed: {e}"));

    assert!(watcher.is_active());
    assert_eq!(
        watcher.watched_roots(),
        &[root_a.clone(), root_b.clone()],
        "canonical alias `root_a/.` must deduplicate against `root_a`"
    );

    std::thread::sleep(Duration::from_millis(100));

    let file_in_b = root_b.join("wallet_b.dat");
    fs::write(&file_in_b, b"synthetic wallet b bytes")
        .unwrap_or_else(|e| panic!("write root_b fixture failed: {e}"));

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut found_b: Option<SensitiveFolderAlert> = None;
    while Instant::now() < deadline {
        if let Ok(guard) = alerts.lock()
            && let Some(alert) = guard.iter().find(|a| {
                a.touched_path.file_name().and_then(|n| n.to_str()) == Some("wallet_b.dat")
            })
        {
            found_b = Some(alert.clone());
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let alert_b = found_b.unwrap_or_else(|| {
        let seen = alerts.lock().map(|g| g.clone()).unwrap_or_default();
        panic!("expected alert for root_b/wallet_b.dat; got: {seen:?}");
    });
    assert_eq!(
        alert_b.watched_root, root_b,
        "event in second watched root must attribute to root_b, not root_a"
    );

    watcher.stop();
}
