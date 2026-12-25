use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use krait_common::elevation::{
    ElevatedRequest, ElevatedResponse, extract_startup_folder_new_path, map_elevated_error,
};
use krait_common::error::KraitError;
use krait_common::guard::{
    AtomicRemediationPlan, AtomicRemediationReport, AtomicRemediationStep, AtomicRemediationTarget,
    DaemonMode, DaemonStatus, GpuMetrics, GuardSettings, IdleTrapFinding, ServiceAction,
    SmartProfile, TamperFinding, TamperKind, TamperRepairResult, TamperSeverity,
    TimelineProcessEntry, TimelineSample, TimelineSpike,
};
use krait_common::i18n::{LocaleCode, LocalizedText};
use krait_common::models::{
    AppSettings, CleanupActionMode, CleanupSummary, ProcessControlAction, StartupEntry,
    StartupImpact, StartupOrigin, StartupScope, ThemeMode,
};
use krait_common::privacy::{
    AppFootprintReport, ClipperAlert, ConnectionProtocol, ConnectionState, CryptoAssetKind,
    InstalledAppInfo, LeftoverItem, LeftoverKind, LeftoverScanReport, MediaDeviceKind,
    MediaUsageEntry, NetworkAuditFinding, NetworkAuditKind, NetworkConnection, NetworkRiskKind,
    PrivacySettings, SensitiveFolderAlert,
};
use krait_common::safety::{validate_cleanable_path, validate_controllable_process};
use krait_common::security::{
    AllowlistKind, DetectionLayer, EvidenceItem, QuarantineEntry, RamRuleMatch, RuleDbStatus,
    SecuritySettings, SignatureStatus, ThreatVerdict, VerdictKind,
};
use krait_common::store::LocalStore;
use serde_json::Value;
use tempfile::TempDir;

#[test]
fn test_protected_paths_rejected() {
    let extra = vec![PathBuf::from("/home/alice/.local/share/krait")];
    let blocked_paths = [
        r"C:\Windows\System32",
        r"C:\Program Files",
        r"C:\Program Files (x86)\Vendor",
        r"C:\ProgramData\Microsoft\Windows",
        r"\\?\C:\Windows\System32\cmd.exe",
        r"\\?\globalroot\Device\HarddiskVolume1\Windows\System32",
        r"\\?\unc\127.0.0.1\c$\Windows\System32",
        r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\Windows\System32",
        r"\\?/C:\Windows\System32",
        r"\\./C:\Windows\System32",
        r"\\localhost\c$\Windows\System32",
        r"\\127.0.0.1\admin$\System32",
        r"C:\Users\alice\Downloads\..\..\..\Windows\System32",
        "/",
        "/System/Library",
        "/Library/LaunchDaemons",
        "/usr/bin",
        "/bin/sh",
        "/sbin/init",
        "/etc/passwd",
        "/var/log/syslog",
        "/boot/vmlinuz",
        "/dev/sda",
        "/proc/1/mem",
        "/sys/kernel",
        "/Applications/Safari.app",
        "~/.ssh/id_rsa",
        "/home/alice/.gnupg/secring.gpg",
        "/home/alice/.aws/credentials",
        "/home/alice/Downloads/../../../etc/passwd",
        "../outside",
        "/home/alice/.local/share/krait/krait.db",
    ];

    for raw in blocked_paths {
        let err = validate_cleanable_path(Path::new(raw), &extra)
            .expect_err(&format!("expected protected path to be rejected: {raw}"));
        assert!(
            matches!(err, KraitError::SafetyViolation { .. }),
            "expected SafetyViolation for {raw}, got {err:?}"
        );
    }

    let extra_win = vec![PathBuf::from(r"C:\Users\alice\AppData\Local\Krait")];
    let err = validate_cleanable_path(
        Path::new(r"C:\Users\alice\AppData\Local\Krait\krait.db"),
        &extra_win,
    )
    .expect_err("expected Windows Krait app-data path to be rejected");
    assert!(matches!(err, KraitError::SafetyViolation { .. }));

    let allowed = validate_cleanable_path(Path::new("/home/alice/Downloads/old.iso"), &extra)
        .expect("expected normal user download path to be allowed");
    assert_eq!(allowed, PathBuf::from("/home/alice/Downloads/old.iso"));

    let allowed_sibling = validate_cleanable_path(
        Path::new("/home/alice/.local/share/krait-notes/todo.txt"),
        &extra,
    )
    .expect("expected sibling path with shared string prefix to be allowed");
    assert_eq!(
        allowed_sibling,
        PathBuf::from("/home/alice/.local/share/krait-notes/todo.txt")
    );

    let win_trailing_dot = validate_cleanable_path(Path::new(r"C:\Windows.\System32"), &extra_win)
        .expect_err("expected Windows trailing-dot bypass to be rejected");
    assert!(matches!(
        win_trailing_dot,
        KraitError::SafetyViolation { .. }
    ));

    let allowed_normalized =
        validate_cleanable_path(Path::new("/home/alice/Downloads/sub/../old.iso"), &extra)
            .expect("expected in-bounds lexical normalization to succeed");
    assert_eq!(
        allowed_normalized,
        PathBuf::from("/home/alice/Downloads/old.iso")
    );

    let allowed_win_extended = validate_cleanable_path(
        Path::new(r"\\?\C:\Users\alice\Downloads\old.iso"),
        &extra_win,
    )
    .expect("expected valid extended-length drive path to normalize and pass");
    assert_eq!(
        allowed_win_extended,
        PathBuf::from(r"C:\Users\alice\Downloads\old.iso")
    );
}

#[test]
fn test_critical_pids_rejected() {
    let blocked_processes = [
        (0, "System Idle Process"),
        (1, "systemd"),
        (4, "System"),
        (500, "System"),
        (501, "csrss.exe"),
        (502, "LSASS.EXE"),
        (503, "launchd"),
        (504, "WindowServer"),
        (505, "svchost.exe"),
        (506, "init"),
    ];

    for (pid, name) in blocked_processes {
        let err = validate_controllable_process(pid, name)
            .expect_err(&format!("expected ({pid}, {name}) to be rejected"));
        assert!(
            matches!(err, KraitError::SafetyViolation { .. }),
            "expected SafetyViolation for ({pid}, {name}), got {err:?}"
        );
    }

    validate_controllable_process(4242, "example-app")
        .expect("expected regular user process to be allowed");
    validate_controllable_process(4243, "system-monitor")
        .expect("expected process merely containing substring 'system' to be allowed");
}

#[test]
fn test_local_store_sqlite_wal_roundtrip() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("nested").join("krait.db");

    let settings = AppSettings {
        locale: LocaleCode::Ru,
        theme: ThemeMode::Dark,
        stale_days_threshold: 90,
        large_file_min_mb: 250,
        duplicate_min_mb: 5,
    };
    let exclusion = PathBuf::from("/home/alice/projects/keep");
    let summary = CleanupSummary {
        removed_count: 12,
        freed_bytes: 0,
        moved_to_trash_bytes: 4096,
        skipped_count: 2,
        skipped_reasons: vec![LocalizedText::new("cleanup.skipped_locked")],
    };

    let row_id = {
        let store = LocalStore::open(&db_path).expect("open store");
        assert_eq!(
            store.load_settings().expect("default settings"),
            AppSettings::default()
        );
        store.save_settings(&settings).expect("save settings");
        store.add_exclusion(&exclusion).expect("add exclusion");
        store
            .add_exclusion(&exclusion)
            .expect("add exclusion idempotent");
        let id = store
            .record_cleanup("stale_files", CleanupActionMode::Trash, &summary)
            .expect("record cleanup");
        store
            .save_startup_undo("entry-1", r#"{"enabled":true}"#)
            .expect("save undo");
        id
    };

    let reopened = LocalStore::open(&db_path).expect("reopen store");
    assert_eq!(reopened.load_settings().expect("reload settings"), settings);
    assert_eq!(
        reopened.list_exclusions().expect("list exclusions"),
        vec![exclusion.clone()]
    );
    reopened
        .remove_exclusion(&exclusion)
        .expect("remove exclusion");
    assert!(
        reopened
            .list_exclusions()
            .expect("list after remove")
            .is_empty()
    );

    let history = reopened
        .list_cleanup_history(10)
        .expect("list cleanup history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, row_id);
    assert_eq!(history[0].kind, "stale_files");
    assert_eq!(history[0].mode, CleanupActionMode::Trash);
    assert_eq!(history[0].removed_count, 12);
    assert_eq!(history[0].moved_to_trash_bytes, 4096);
    assert_eq!(history[0].skipped_count, 2);

    assert_eq!(
        reopened.take_startup_undo("entry-1").expect("take undo"),
        Some(r#"{"enabled":true}"#.to_string())
    );
    assert_eq!(
        reopened
            .take_startup_undo("entry-1")
            .expect("take undo second time"),
        None
    );

    // Concurrent connections racing take_startup_undo must yield the payload exactly once.
    reopened
        .save_startup_undo("race-entry", r#"{"enabled":false}"#)
        .expect("save race undo");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let path_clone = db_path.clone();
        let barrier_clone = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let store = LocalStore::open(&path_clone).expect("open concurrent store");
            barrier_clone.wait();
            store
                .take_startup_undo("race-entry")
                .expect("concurrent take undo")
        }));
    }
    let results: Vec<Option<String>> = handles
        .into_iter()
        .map(|h| h.join().expect("thread join"))
        .collect();
    let some_count = results.iter().filter(|r| r.is_some()).count();
    let none_count = results.iter().filter(|r| r.is_none()).count();
    assert_eq!(
        some_count, 1,
        "expected exactly one winner, got {results:?}"
    );
    assert_eq!(none_count, 1, "expected exactly one None, got {results:?}");

    let conn = rusqlite::Connection::open(&db_path).expect("raw sqlite inspect");
    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .expect("query journal_mode");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
}

#[test]
fn test_elevation_schema_denies_unknown_fields() {
    let req = ElevatedRequest::ControlProcess {
        pid: 4242,
        name: "example-app".to_string(),
        action: ProcessControlAction::EcoThrottle,
    };
    let json = serde_json::to_string(&req).expect("serialize request");
    let roundtrip: ElevatedRequest = serde_json::from_str(&json).expect("deserialize request");
    assert_eq!(roundtrip, req);

    let bad_requests = [
        r#"{"type":"QuerySmart","shell":"rm -rf /"}"#,
        r#"{"type":"QuerySleepBlockers","cmd":"whoami"}"#,
        r#"{"type":"ControlProcess","pid":4242,"name":"app","action":"Freeze","extra":true}"#,
        r#"{"type":"SetStartupEnabled","entry":{"id":"1","name":"a","command":"b","executable_path":null,"declared_publisher":null,"verified_signature":false,"origin":"Unknown","impact":"Low","impact_is_estimate":true,"scope":"User","source_kind":"run","source_location":"hkcu","enabled":true,"requires_elevation":false},"enabled":false,"extra":1}"#,
        r#"{"type":"SetStartupEnabled","entry":{"id":"1","name":"a","command":"b","executable_path":null,"declared_publisher":null,"verified_signature":false,"origin":"Unknown","impact":"Low","impact_is_estimate":true,"scope":"User","source_kind":"run","source_location":"hkcu","enabled":true,"requires_elevation":false,"rogue":"inject"},"enabled":false}"#,
        r#"{"type":"RunShell","cmd":"id"}"#,
        r#"{"type":"QuerySmart","type":"QuerySleepBlockers"}"#,
    ];
    for bad in bad_requests {
        assert!(
            serde_json::from_str::<ElevatedRequest>(bad).is_err(),
            "expected invalid elevated request to be rejected: {bad}"
        );
    }

    let ok_smart: ElevatedRequest =
        serde_json::from_str(r#"{"type":"QuerySmart"}"#).expect("valid QuerySmart");
    assert_eq!(ok_smart, ElevatedRequest::QuerySmart);
    let ok_sleep: ElevatedRequest =
        serde_json::from_str(r#"{"type":"QuerySleepBlockers"}"#).expect("valid QuerySleepBlockers");
    assert_eq!(ok_sleep, ElevatedRequest::QuerySleepBlockers);

    let resp = ElevatedResponse::Error {
        code: "protected_process".to_string(),
        message: LocalizedText::new("safety.protected_process").with_param("pid", "4"),
    };
    let resp_json = serde_json::to_string(&resp).expect("serialize response");
    let resp_roundtrip: ElevatedResponse =
        serde_json::from_str(&resp_json).expect("deserialize response");
    assert_eq!(resp_roundtrip, resp);
}

fn extract_template_params(text: &str) -> BTreeSet<String> {
    let mut params = BTreeSet::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find("}}") else {
            break;
        };
        let name = after_start[..end].trim();
        if !name.is_empty() {
            params.insert(name.to_string());
        }
        rest = &after_start[end + 2..];
    }
    params
}

#[test]
fn test_all_four_locales_have_identical_keys() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    type LocaleParams = std::collections::BTreeMap<String, BTreeSet<String>>;
    type LocaleBaseline = (LocaleCode, BTreeSet<String>, LocaleParams);

    let mut baseline: Option<LocaleBaseline> = None;

    for locale in LocaleCode::ALL {
        let locale_path = root
            .join("locales")
            .join(locale.as_str())
            .join("common.json");
        let content = fs::read_to_string(&locale_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", locale_path.display()));
        let parsed: Value = serde_json::from_str(&content)
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", locale_path.display()));
        let obj = parsed
            .as_object()
            .unwrap_or_else(|| panic!("{} must be a JSON object", locale_path.display()));
        assert!(
            !obj.is_empty(),
            "{} must not be empty",
            locale_path.display()
        );

        let mut keys = BTreeSet::new();
        let mut params_by_key = std::collections::BTreeMap::new();
        for (k, v) in obj {
            let text = v
                .as_str()
                .unwrap_or_else(|| panic!("key {k} in {} must be a string", locale_path.display()));
            assert!(
                !text.trim().is_empty(),
                "key {k} in {} must not be blank",
                locale_path.display()
            );
            params_by_key.insert(k.clone(), extract_template_params(text));
            keys.insert(k.clone());
        }

        if let Some((base_locale, ref base_keys, ref base_params)) = baseline {
            assert_eq!(
                &keys,
                base_keys,
                "locale {} keys do not match baseline {}",
                locale.as_str(),
                base_locale.as_str()
            );
            for (k, base_set) in base_params {
                let got_set = params_by_key.get(k);
                assert_eq!(
                    got_set,
                    Some(base_set),
                    "locale {} placeholders for key {k} do not match baseline {}",
                    locale.as_str(),
                    base_locale.as_str()
                );
            }
        } else {
            // Confirm key Wave 2 sections exist in baseline locale.
            for required_key in [
                "nav.security",
                "security.tab_scanner",
                "security.tab_quarantine",
                "security.tab_allowlist",
                "security.tab_databases",
                "security.verdict_clean",
                "security.verdict_suspicious",
                "security.verdict_malicious",
                "signature.verified",
                "signature.unsigned",
                "signature.invalid",
                "signature.unknown",
                "evidence.hash_ioc_match",
                "evidence.yara_match",
                "evidence.trust_verified",
                "evidence.trust_invalid",
                "security.guard_toggle_label",
                "security.cloud_toggle_label",
                "error.not_implemented",
                "security.layer_idle_trap",
                "profile.standard",
                "profile.afk_guard",
                "profile.focus_game",
                "guard.mode_off",
                "guard.uninstall_service",
                "processes.tab_timeline",
                "timeline.title",
                "security.tab_tamper",
                "tamper.title",
                "atomic.modal_title",
                "nav.net_privacy",
                "storage.tab_leftovers",
                "netwatch.tab_title",
                "netwatch.summary_mining_pool_port",
                "net_audit.tab_title",
                "net_audit.summary_system_proxy",
                "privacy.tab_title",
                "privacy.folder_alert_summary",
                "clipper.toggle_label",
                "clipper.alert_summary",
                "leftovers.title",
                "leftovers.orphaned_summary",
            ] {
                assert!(
                    keys.contains(required_key),
                    "missing required Wave 2 locale key: {required_key}"
                );
            }
            baseline = Some((locale, keys, params_by_key));
        }
    }
}

#[test]
fn test_threat_verdict_scoring_thresholds_and_trust_override_rules() {
    let ev = |layer: DetectionLayer, weight: i16| EvidenceItem {
        layer,
        weight,
        summary: LocalizedText::new("evidence.yara_match").with_param("rule", "test_rule"),
        technical_detail: "detail".to_string(),
    };

    // Threshold boundaries: 0..=29 Clean, 30..=64 Suspicious, 65..=100 Malicious.
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(&[], false),
        (0, VerdictKind::Clean)
    );
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(
            &[ev(DetectionLayer::StaticHeuristics, 29)],
            false
        ),
        (29, VerdictKind::Clean)
    );
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(
            &[ev(DetectionLayer::StaticHeuristics, 30)],
            false
        ),
        (30, VerdictKind::Suspicious)
    );
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(&[ev(DetectionLayer::ScriptCmdline, 64)], false),
        (64, VerdictKind::Suspicious)
    );
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(&[ev(DetectionLayer::YaraX, 65)], false),
        (65, VerdictKind::Malicious)
    );
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(
            &[
                ev(DetectionLayer::YaraX, 80),
                ev(DetectionLayer::StaticHeuristics, 45),
            ],
            false,
        ),
        (100, VerdictKind::Malicious)
    );

    // Negative trust weight clamps at 0 and lowers heuristic noise (+55 - 50 = 5 -> Clean).
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(
            &[
                ev(DetectionLayer::StaticHeuristics, 55),
                ev(DetectionLayer::TrustGuard, -50),
            ],
            false,
        ),
        (5, VerdictKind::Clean)
    );
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(&[ev(DetectionLayer::TrustGuard, -50)], false),
        (0, VerdictKind::Clean)
    );

    // TrustGuard NEVER suppresses exact HashIoc (+100).
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(
            &[
                ev(DetectionLayer::HashIoc, 100),
                ev(DetectionLayer::TrustGuard, -50),
            ],
            false,
        ),
        (100, VerdictKind::Malicious)
    );

    // Allowlist always overrides to (0, Clean), even on exact HashIoc (+100).
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(
            &[
                ev(DetectionLayer::HashIoc, 100),
                ev(DetectionLayer::YaraX, 90),
            ],
            true,
        ),
        (0, VerdictKind::Clean)
    );

    // Extreme i16 weights saturate cleanly without overflow/panic.
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(
            &[
                ev(DetectionLayer::StaticHeuristics, i16::MAX),
                ev(DetectionLayer::ScriptCmdline, i16::MAX),
            ],
            false,
        ),
        (100, VerdictKind::Malicious)
    );
    assert_eq!(
        ThreatVerdict::compute_score_and_verdict(
            &[
                ev(DetectionLayer::TrustGuard, i16::MIN),
                ev(DetectionLayer::TrustGuard, i16::MIN),
            ],
            false,
        ),
        (0, VerdictKind::Clean)
    );

    // SignatureStatus default is Unknown and StartupEntry accepts missing signature_status.
    assert_eq!(SignatureStatus::default(), SignatureStatus::Unknown);
    for status in [
        SignatureStatus::Verified {
            publisher: Some("Example Corp".to_string()),
            authority: "DigiCert".to_string(),
        },
        SignatureStatus::Unsigned,
        SignatureStatus::InvalidOrTampered {
            reason: "hash mismatch".to_string(),
        },
        SignatureStatus::Unknown,
    ] {
        let encoded = serde_json::to_string(&status).expect("serialize SignatureStatus");
        let decoded: SignatureStatus =
            serde_json::from_str(&encoded).expect("deserialize SignatureStatus");
        assert_eq!(decoded, status);
    }
    let legacy_startup_json = r#"{"id":"1","name":"a","command":"b","executable_path":null,"declared_publisher":null,"verified_signature":false,"origin":"Unknown","impact":"Low","impact_is_estimate":true,"scope":"User","source_kind":"run","source_location":"hkcu","enabled":true,"requires_elevation":false}"#;
    let parsed_entry: krait_common::models::StartupEntry =
        serde_json::from_str(legacy_startup_json).expect("legacy StartupEntry JSON should parse");
    assert_eq!(parsed_entry.signature_status, SignatureStatus::Unknown);
}

#[test]
fn test_elevated_scan_process_memory_strict_serde() {
    let req = ElevatedRequest::ScanProcessMemory {
        pid: 4242,
        name: "worker.exe".to_string(),
        max_region_bytes: 8 * 1024 * 1024,
        max_total_bytes: 64 * 1024 * 1024,
    };
    let json = serde_json::to_string(&req).expect("serialize ScanProcessMemory");
    let roundtrip: ElevatedRequest =
        serde_json::from_str(&json).expect("deserialize ScanProcessMemory");
    assert_eq!(roundtrip, req);

    let resp = ElevatedResponse::ProcessMemoryMatches {
        matches: vec![RamRuleMatch {
            rule_name: "krait_test_ram_rule".to_string(),
            severity_weight: 85,
            region_address: 0x0040_0000,
            region_size: 4096,
        }],
        scanned_bytes: 4096,
        regions_scanned: 1,
    };
    let resp_json = serde_json::to_string(&resp).expect("serialize ProcessMemoryMatches");
    let resp_roundtrip: ElevatedResponse =
        serde_json::from_str(&resp_json).expect("deserialize ProcessMemoryMatches");
    assert_eq!(resp_roundtrip, resp);

    let bad_requests = [
        // Unknown field.
        r#"{"type":"ScanProcessMemory","pid":4242,"name":"worker.exe","max_region_bytes":1024,"max_total_bytes":4096,"extra":1}"#,
        // Duplicate key.
        r#"{"type":"ScanProcessMemory","pid":4242,"pid":100,"name":"worker.exe","max_region_bytes":1024,"max_total_bytes":4096}"#,
        // Missing field.
        r#"{"type":"ScanProcessMemory","pid":4242,"name":"worker.exe","max_region_bytes":1024}"#,
        // Unknown nested field in SignatureStatus inside SetStartupEnabled.entry.
        r#"{"type":"SetStartupEnabled","entry":{"id":"1","name":"a","command":"b","executable_path":null,"declared_publisher":null,"verified_signature":false,"signature_status":{"status":"Unsigned","extra":true},"origin":"Unknown","impact":"Low","impact_is_estimate":true,"scope":"User","source_kind":"run","source_location":"hkcu","enabled":true,"requires_elevation":false},"enabled":false}"#,
    ];
    for bad in bad_requests {
        assert!(
            serde_json::from_str::<ElevatedRequest>(bad).is_err(),
            "expected invalid elevated request to be rejected: {bad}"
        );
    }
}

#[test]
fn test_local_store_wave2_security_tables_roundtrip() {
    let dir = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let db_path = dir.path().join("wave2").join("krait.db");

    let q_entry = QuarantineEntry {
        id: "q-0001".to_string(),
        original_path: PathBuf::from(r"C:\Users\alice\Downloads\sample.bin"),
        sha256: "deadbeef".repeat(8),
        size_bytes: 2048,
        score: 92,
        verdict: VerdictKind::Malicious,
        summary: LocalizedText::new("evidence.yara_match").with_param("rule", "test_miner"),
        quarantined_unix_secs: 1_766_666_000,
    };
    let db_status = RuleDbStatus {
        version: "2026.12.25".to_string(),
        rule_count: 120,
        hash_count: 45_000,
        signed_by_key_id: Some("krait-key-01".to_string()),
        updated_unix_secs: 1_766_666_100,
        using_bundled_starter: false,
    };
    let custom_settings = SecuritySettings {
        download_usb_guard_enabled: false,
        cloud_lookup_enabled: true,
        malwarebazaar_enabled: false,
        virustotal_api_key_configured: true,
    };
    let sha_upper = "AABBCCDD".repeat(8);
    let sha_lower = "aabbccdd".repeat(8);
    let win_path = Path::new(r"C:\Users\Alice\Downloads\BenignTool.exe");

    let (path_id, sha_id) = {
        let store = LocalStore::open(&db_path).expect("open store");
        let defaults = store.load_security_settings().expect("default settings");
        assert!(defaults.download_usb_guard_enabled);
        assert!(!defaults.cloud_lookup_enabled);
        assert!(defaults.malwarebazaar_enabled);
        assert!(!defaults.virustotal_api_key_configured);
        assert_eq!(store.load_rule_db_status().expect("empty db status"), None);

        let path_entry = store
            .add_allowlist(
                AllowlistKind::Path,
                r"C:\Users\Alice\Downloads\BenignTool.exe",
                Some("trusted tool"),
            )
            .expect("add path allowlist");
        let sha_entry = store
            .add_allowlist(AllowlistKind::Sha256, &sha_upper, None)
            .expect("add sha256 allowlist");

        assert!(
            store
                .is_allowlisted(Some(win_path), None)
                .expect("match exact windows path")
        );
        assert!(
            store
                .is_allowlisted(
                    Some(Path::new(r"c:/users/alice/downloads/benigntool.exe")),
                    None
                )
                .expect("match case-insensitive windows path with forward slashes")
        );
        assert!(
            store
                .is_allowlisted(None, Some(&sha_lower))
                .expect("match case-insensitive sha256")
        );
        assert!(
            !store
                .is_allowlisted(
                    Some(Path::new(r"C:\Users\Alice\Downloads\Other.exe")),
                    Some(&"00".repeat(32))
                )
                .expect("non-matching item")
        );

        store
            .insert_quarantine_entry(&q_entry)
            .expect("insert quarantine entry");
        store
            .save_rule_db_status(&db_status)
            .expect("save rule db status");
        store
            .save_security_settings(&custom_settings)
            .expect("save security settings");

        (path_entry.id, sha_entry.id)
    };

    let reopened = LocalStore::open(&db_path).expect("reopen store");
    let allowlist = reopened.list_allowlist().expect("list allowlist");
    assert_eq!(allowlist.len(), 2);
    assert!(
        reopened
            .is_allowlisted(None, Some(&sha_lower))
            .expect("reopened sha allowlisted")
    );
    reopened
        .remove_allowlist(sha_id)
        .expect("remove sha allowlist");
    assert!(
        !reopened
            .is_allowlisted(None, Some(&sha_upper))
            .expect("removed sha no longer allowlisted")
    );
    assert!(
        reopened
            .is_allowlisted(Some(win_path), None)
            .expect("path still allowlisted")
    );
    reopened
        .remove_allowlist(path_id)
        .expect("remove path allowlist");
    assert!(
        reopened
            .list_allowlist()
            .expect("empty allowlist")
            .is_empty()
    );

    let listed_q = reopened
        .list_quarantine_entries()
        .expect("list quarantine entries");
    assert_eq!(listed_q, vec![q_entry.clone()]);
    assert_eq!(
        reopened
            .get_quarantine_entry("q-0001")
            .expect("get quarantine entry"),
        Some(q_entry)
    );
    reopened
        .delete_quarantine_entry("q-0001")
        .expect("delete quarantine entry");
    assert_eq!(
        reopened
            .get_quarantine_entry("q-0001")
            .expect("get deleted quarantine entry"),
        None
    );

    assert_eq!(
        reopened.load_rule_db_status().expect("reload db status"),
        Some(db_status)
    );
    assert_eq!(
        reopened
            .load_security_settings()
            .expect("reload security settings"),
        custom_settings
    );

    // Out-of-range quarantine score (>100) must be rejected on write.
    let bad_q = QuarantineEntry {
        id: "q-bad-score".to_string(),
        original_path: PathBuf::from(r"C:\Users\alice\Downloads\bad.bin"),
        sha256: "11".repeat(32),
        size_bytes: 16,
        score: 101,
        verdict: VerdictKind::Malicious,
        summary: LocalizedText::new("evidence.yara_match").with_param("rule", "bad"),
        quarantined_unix_secs: 1_766_666_200,
    };
    assert!(matches!(
        reopened.insert_quarantine_entry(&bad_q),
        Err(KraitError::InvalidInput(_))
    ));
    assert_eq!(
        reopened
            .get_quarantine_entry("q-bad-score")
            .expect("get bad score entry"),
        None
    );

    // Unicode Windows paths must normalize and deduplicate cleanly on write & lookup.
    let cyrillic_a = reopened
        .add_allowlist(AllowlistKind::Path, r"C:\Users\Иван\Tool.exe", None)
        .expect("add cyrillic path variant A");
    let cyrillic_b = reopened
        .add_allowlist(
            AllowlistKind::Path,
            r"c:/users/иван/tool.exe",
            Some("same file"),
        )
        .expect("add cyrillic path variant B");
    assert_eq!(cyrillic_a.id, cyrillic_b.id);
    assert_eq!(
        reopened.list_allowlist().expect("deduped allowlist").len(),
        1
    );
    assert!(
        reopened
            .is_allowlisted(Some(Path::new(r"C:\Users\Иван\Tool.exe")), None)
            .expect("cyrillic path upper")
    );
    assert!(
        reopened
            .is_allowlisted(Some(Path::new(r"c:/users/иван/tool.exe")), None)
            .expect("cyrillic path lower")
    );
    reopened
        .remove_allowlist(cyrillic_a.id)
        .expect("remove cyrillic allowlist");
    assert!(
        reopened
            .list_allowlist()
            .expect("allowlist empty after remove")
            .is_empty()
    );
    assert!(
        !reopened
            .is_allowlisted(Some(Path::new(r"C:\Users\Иван\Tool.exe")), None)
            .expect("cyrillic path removed")
    );
}

#[test]
fn test_map_elevated_error_preserves_codes_without_leaking_keys() {
    let reason = LocalizedText::new("safety.protected_process").with_param("pid", "4");
    match map_elevated_error("safety_violation", reason.clone()) {
        KraitError::SafetyViolation { reason: got } => assert_eq!(got, reason),
        other => panic!("expected SafetyViolation, got {other:?}"),
    }

    match map_elevated_error(
        "elevation_required",
        LocalizedText::new("error.elevation_required").with_param("action", "query_smart"),
    ) {
        KraitError::ElevationRequired { action } => {
            assert_eq!(action, "query_smart");
            assert!(!action.contains("error."));
        }
        other => panic!("expected ElevationRequired, got {other:?}"),
    }

    match map_elevated_error(
        "elevation_required",
        LocalizedText::new("error.elevation_required").with_param("detail", "fallback_action"),
    ) {
        KraitError::ElevationRequired { action } => assert_eq!(action, "fallback_action"),
        other => panic!("expected ElevationRequired fallback, got {other:?}"),
    }

    match map_elevated_error(
        "permission_denied",
        LocalizedText::new("error.permission_denied")
            .with_param("path", "/Library/TCC.db")
            .with_param("macos_fda_hint", "true"),
    ) {
        KraitError::PermissionDenied {
            path,
            macos_fda_hint,
        } => {
            assert_eq!(path, PathBuf::from("/Library/TCC.db"));
            assert!(macos_fda_hint);
        }
        other => panic!("expected PermissionDenied, got {other:?}"),
    }

    match map_elevated_error(
        "permission_denied",
        LocalizedText::new("error.permission_denied")
            .with_param("target", "/etc/shadow")
            .with_param("macos_fda_hint", "false"),
    ) {
        KraitError::PermissionDenied {
            path,
            macos_fda_hint,
        } => {
            assert_eq!(path, PathBuf::from("/etc/shadow"));
            assert!(!macos_fda_hint);
        }
        other => panic!("expected PermissionDenied (target param), got {other:?}"),
    }

    match map_elevated_error(
        "not_found",
        LocalizedText::new("error.not_found").with_param("target", "pid 999"),
    ) {
        KraitError::NotFound(target) => {
            assert_eq!(target, "pid 999");
            assert!(!target.contains("error."));
        }
        other => panic!("expected NotFound, got {other:?}"),
    }

    match map_elevated_error(
        "io_error",
        LocalizedText::new("error.io").with_param("detail", "disk full"),
    ) {
        KraitError::Io(err) => {
            assert_eq!(err.to_string(), "disk full");
            assert!(!err.to_string().contains("error.io"));
        }
        other => panic!("expected Io, got {other:?}"),
    }

    match map_elevated_error(
        "store_error",
        LocalizedText::new("error.store").with_param("detail", "sqlite busy"),
    ) {
        KraitError::Store(detail) => {
            assert_eq!(detail, "sqlite busy");
            assert!(!detail.contains("error.store"));
        }
        other => panic!("expected Store, got {other:?}"),
    }

    match map_elevated_error(
        "unexpected_code",
        LocalizedText::new("error.invalid_input").with_param("detail", "bad field"),
    ) {
        KraitError::InvalidInput(detail) => {
            assert_eq!(detail, "bad field");
            assert!(!detail.contains("error."));
        }
        other => panic!("expected InvalidInput, got {other:?}"),
    }

    assert_eq!(
        extract_startup_folder_new_path(
            r#"{"kind":"startup_folder","new_path":"C:\\a.krait-disabled"}"#
        ),
        Some(r"C:\a.krait-disabled".to_string())
    );
    assert_eq!(
        extract_startup_folder_new_path(r#"{"kind":"startup_folder"}"#),
        None
    );
    assert_eq!(
        extract_startup_folder_new_path(r#"{"new_path":"   "}"#),
        None
    );
    assert_eq!(extract_startup_folder_new_path("not json"), None);
}

#[test]
fn test_guard_settings_defaults_zero_background_and_roundtrip() {
    let defaults = GuardSettings::default();
    assert_eq!(defaults.daemon_mode, DaemonMode::Off);
    assert_eq!(defaults.active_profile, SmartProfile::Standard);
    assert!(defaults.idle_trap_enabled);
    assert_eq!(defaults.idle_threshold_secs, 120);
    assert!((defaults.idle_cpu_threshold - 60.0).abs() < f32::EPSILON);
    assert!((defaults.idle_gpu_threshold - 50.0).abs() < f32::EPSILON);
    assert!(!defaults.focus_throttle_hogs);

    // Verify all Wave 3A DTO types serialize/deserialize cleanly.
    let status = DaemonStatus {
        mode: DaemonMode::Off,
        running: false,
        service_installed: false,
        pid: None,
        profile: SmartProfile::default(),
        ipc_endpoint: r"\\.\pipe\kraitd-test".to_string(),
        uptime_secs: 0,
    };
    let status_rt: DaemonStatus =
        serde_json::from_str(&serde_json::to_string(&status).expect("ser status"))
            .expect("de status");
    assert_eq!(status_rt, status);

    let gpu = GpuMetrics {
        name: "Test GPU".to_string(),
        vendor: "NVIDIA".to_string(),
        utilization_percent: Some(42.5),
        memory_used_bytes: Some(1024),
        memory_total_bytes: Some(8192),
        temperature_celsius: Some(61),
    };
    let gpu_rt: GpuMetrics =
        serde_json::from_str(&serde_json::to_string(&gpu).expect("ser gpu")).expect("de gpu");
    assert_eq!(gpu_rt, gpu);

    let spike = TimelineSpike {
        start_unix_secs: 1000,
        end_unix_secs: 1180,
        peak_cpu_percent: 91.5,
        peak_gpu_percent: Some(74.0),
        peak_disk_write_bytes_per_sec: 12_000_000,
        primary_process_name: "worker.exe".to_string(),
        primary_pid: 4242,
        during_idle: true,
        summary: LocalizedText::new("timeline.spike_summary_idle_cpu")
            .with_param("process", "worker.exe")
            .with_param("cpu", "91.5")
            .with_param("duration", "3m"),
    };
    let spike_rt: TimelineSpike =
        serde_json::from_str(&serde_json::to_string(&spike).expect("ser spike")).expect("de spike");
    assert_eq!(spike_rt, spike);

    let plan = AtomicRemediationPlan {
        root_pid: 4242,
        process_tree: vec![AtomicRemediationTarget {
            pid: 4242,
            name: "watchdog.exe".to_string(),
            exe_path: Some(PathBuf::from("/tmp/watchdog.exe")),
        }],
        matching_startup_entries: Vec::new(),
        binaries_to_quarantine: vec![PathBuf::from("/tmp/watchdog.exe")],
    };
    let plan_rt: AtomicRemediationPlan =
        serde_json::from_str(&serde_json::to_string(&plan).expect("ser plan")).expect("de plan");
    assert_eq!(plan_rt, plan);

    let report = AtomicRemediationReport {
        steps_executed: vec![
            AtomicRemediationStep::FreezeTree,
            AtomicRemediationStep::RemovePersistence,
            AtomicRemediationStep::QuarantineBinaries,
            AtomicRemediationStep::TerminateTree,
            AtomicRemediationStep::AuditTampering,
        ],
        frozen_pids: vec![4242],
        disabled_startup_ids: vec!["s-1".to_string()],
        quarantined_ids: vec!["q-1".to_string()],
        terminated_pids: vec![4242],
        tamper_findings: vec![TamperFinding {
            id: "t-1".to_string(),
            kind: TamperKind::HostsHijack,
            severity: TamperSeverity::Critical,
            target: "0.0.0.0 virustotal.com".to_string(),
            repairable: true,
            summary: LocalizedText::new("tamper.hosts_hijack")
                .with_param("domain", "virustotal.com")
                .with_param("ip", "0.0.0.0"),
            technical_detail: "line 42".to_string(),
        }],
        warnings: Vec::new(),
    };
    let report_rt: AtomicRemediationReport =
        serde_json::from_str(&serde_json::to_string(&report).expect("ser report"))
            .expect("de report");
    assert_eq!(report_rt, report);

    let dir = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let db_path = dir.path().join("guard_settings.db");

    let custom = GuardSettings {
        daemon_mode: DaemonMode::Session,
        active_profile: SmartProfile::AfkGuard,
        idle_trap_enabled: false,
        idle_threshold_secs: 60,
        idle_cpu_threshold: 55.5,
        idle_gpu_threshold: 45.0,
        focus_throttle_hogs: true,
    };

    {
        let store = LocalStore::open(&db_path).expect("open store");
        assert_eq!(
            store.load_guard_settings().expect("load default guard"),
            defaults
        );
        store
            .save_guard_settings(&custom)
            .expect("save custom guard");
    }

    let reopened = LocalStore::open(&db_path).expect("reopen store");
    assert_eq!(
        reopened.load_guard_settings().expect("reload guard"),
        custom
    );
}

#[test]
fn test_timeline_ring_buffer_prunes_beyond_24h_and_1440_cap() {
    let dir = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let db_path = dir.path().join("timeline.db");
    let store = LocalStore::open(&db_path).expect("open store");

    let base_ts: i64 = 1_800_000_000;
    let make_sample = |ts: i64, cpu: f32| TimelineSample {
        timestamp_unix_secs: ts,
        cpu_percent: cpu,
        memory_used_bytes: 4_000_000_000,
        memory_total_bytes: 16_000_000_000,
        disk_write_bytes_per_sec: 1_024_000,
        gpu_utilization_percent: Some(15.0),
        user_idle_secs: 30,
        top_processes: vec![TimelineProcessEntry {
            pid: 1001,
            name: "app.exe".to_string(),
            cpu_percent: cpu,
            memory_bytes: 512_000_000,
            disk_write_bytes_per_sec: 512_000,
        }],
    };

    // Insert samples older than 24h relative to base_ts.
    store
        .insert_timeline_sample(&make_sample(base_ts - 90_000, 10.0))
        .expect("insert old sample 1");
    store
        .insert_timeline_sample(&make_sample(base_ts - 86_401, 11.0))
        .expect("insert old sample 2");

    // Insert 1,460 samples spaced 10s apart (all within 24h of the final sample).
    let total_recent: i64 = 1_460;
    for i in 0..total_recent {
        let ts = base_ts + i * 10;
        let cpu = (i % 100) as f32;
        store
            .insert_timeline_sample(&make_sample(ts, cpu))
            .expect("insert recent sample");
    }

    let all = store
        .list_timeline_samples(0)
        .expect("list all retained timeline samples");
    assert_eq!(all.len(), 1_440, "ring buffer must cap at 1,440 rows");

    // Verify strictly ascending timestamp order and that old (>24h) + earliest 20 overflow samples were pruned.
    let expected_first_ts = base_ts + (total_recent - 1_440) * 10;
    let expected_last_ts = base_ts + (total_recent - 1) * 10;
    assert_eq!(
        all.first().map(|s| s.timestamp_unix_secs),
        Some(expected_first_ts)
    );
    assert_eq!(
        all.last().map(|s| s.timestamp_unix_secs),
        Some(expected_last_ts)
    );
    for window in all.windows(2) {
        assert!(
            window[0].timestamp_unix_secs <= window[1].timestamp_unix_secs,
            "samples must be returned in ascending timestamp order"
        );
    }

    // Verify 24h pruning when a sample arrives >24h later.
    let much_later_ts = expected_last_ts + 86_400 + 60;
    store
        .insert_timeline_sample(&make_sample(much_later_ts, 25.0))
        .expect("insert sample 24h+ later");
    let after_prune = store
        .list_timeline_samples(0)
        .expect("list after 24h prune");
    assert_eq!(after_prune.len(), 1);
    assert_eq!(after_prune[0].timestamp_unix_secs, much_later_ts);
    assert_eq!(after_prune[0].top_processes.len(), 1);
    assert_eq!(after_prune[0].top_processes[0].name, "app.exe");

    // Verify `since_unix_secs` filter.
    let none_after = store
        .list_timeline_samples(much_later_ts + 1)
        .expect("list after cutoff");
    assert!(none_after.is_empty());
}

#[test]
fn test_idle_trap_findings_store_roundtrip_and_cap() {
    let dir = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let db_path = dir.path().join("idle_trap.db");
    let store = LocalStore::open(&db_path).expect("open store");

    let make_finding = |idx: usize| IdleTrapFinding {
        id: format!("idle-{idx:04}"),
        pid: 5000 + u32::try_from(idx).expect("idx fits u32"),
        process_name: format!("stealth_{idx}.exe"),
        exe_path: Some(PathBuf::from(format!("/tmp/stealth_{idx}.exe"))),
        cmdline: vec!["--donate-level=0".to_string()],
        parent_pid: Some(1234),
        sha256: Some("ab".repeat(32)),
        idle_secs_before_drop: 180,
        peak_cpu_percent: 88.0,
        peak_gpu_percent: Some(64.0),
        post_input_cpu_percent: 2.0,
        drop_percent: 97.7,
        drop_latency_secs: 2,
        ram_matches: vec![RamRuleMatch {
            rule_name: "krait_miner_stratum".to_string(),
            severity_weight: 85,
            region_address: 0x0040_0000,
            region_size: 4096,
        }],
        detected_unix_secs: 1_800_000_000 + i64::try_from(idx).expect("idx fits i64") * 10,
        score: 90,
        verdict: VerdictKind::Malicious,
        evidence: vec![EvidenceItem {
            layer: DetectionLayer::IdleTrap,
            weight: 65,
            summary: LocalizedText::new("evidence.idle_trap_evasion")
                .with_param("peak_cpu", "88.0")
                .with_param("idle_secs", "180")
                .with_param("drop_percent", "97.7")
                .with_param("latency_secs", "2"),
            technical_detail: "evasion detected".to_string(),
        }],
    };

    for i in 0..215 {
        store
            .insert_idle_trap_finding(&make_finding(i))
            .expect("insert idle trap finding");
    }

    let all = store
        .list_idle_trap_findings(500)
        .expect("list capped idle trap findings");
    assert_eq!(all.len(), 200, "idle_trap_findings must cap at 200 rows");
    assert_eq!(all[0], make_finding(214));
    assert_eq!(all[199], make_finding(15));

    // Descending detected timestamp order.
    for window in all.windows(2) {
        assert!(window[0].detected_unix_secs >= window[1].detected_unix_secs);
    }

    // Respect explicit limit smaller than cap.
    let top5 = store
        .list_idle_trap_findings(5)
        .expect("list top 5 findings");
    assert_eq!(top5.len(), 5);
    assert_eq!(top5[0].id, "idle-0214");
    assert_eq!(top5[4].id, "idle-0210");

    // Score > 100 must be rejected.
    let mut bad = make_finding(999);
    bad.score = 101;
    assert!(matches!(
        store.insert_idle_trap_finding(&bad),
        Err(KraitError::InvalidInput(_))
    ));
}

#[test]
fn test_elevated_service_and_tamper_strict_serde() {
    let svc_req = ElevatedRequest::ManageDaemonService {
        action: ServiceAction::InstallAndStart,
    };
    let svc_json = serde_json::to_string(&svc_req).expect("serialize ManageDaemonService");
    let svc_rt: ElevatedRequest =
        serde_json::from_str(&svc_json).expect("deserialize ManageDaemonService");
    assert_eq!(svc_rt, svc_req);

    let stop_req = ElevatedRequest::ManageDaemonService {
        action: ServiceAction::StopAndUninstall,
    };
    let stop_rt: ElevatedRequest =
        serde_json::from_str(&serde_json::to_string(&stop_req).expect("ser stop"))
            .expect("de stop");
    assert_eq!(stop_rt, stop_req);

    let tamper_req = ElevatedRequest::RepairTampering {
        kind: TamperKind::HostsHijack,
        target: "0.0.0.0 virustotal.com".to_string(),
    };
    let tamper_json = serde_json::to_string(&tamper_req).expect("serialize RepairTampering");
    let tamper_rt: ElevatedRequest =
        serde_json::from_str(&tamper_json).expect("deserialize RepairTampering");
    assert_eq!(tamper_rt, tamper_req);

    let svc_resp = ElevatedResponse::ServiceManaged {
        installed: true,
        running: true,
    };
    let svc_resp_rt: ElevatedResponse =
        serde_json::from_str(&serde_json::to_string(&svc_resp).expect("ser svc_resp"))
            .expect("de svc_resp");
    assert_eq!(svc_resp_rt, svc_resp);

    let tamper_resp = ElevatedResponse::TamperingRepaired {
        result: TamperRepairResult {
            finding_id: "t-hosts-1".to_string(),
            repaired: true,
            detail: LocalizedText::new("tamper.repaired_hosts_line"),
        },
    };
    let tamper_resp_rt: ElevatedResponse =
        serde_json::from_str(&serde_json::to_string(&tamper_resp).expect("ser tamper_resp"))
            .expect("de tamper_resp");
    assert_eq!(tamper_resp_rt, tamper_resp);

    let bad_requests = [
        // Unknown field (e.g. trying to inject an arbitrary binary path!)
        r#"{"type":"ManageDaemonService","action":"InstallAndStart","binary_path":"/tmp/evil"}"#,
        // Duplicate key
        r#"{"type":"ManageDaemonService","action":"InstallAndStart","action":"StopAndUninstall"}"#,
        // Missing action
        r#"{"type":"ManageDaemonService"}"#,
        // Invalid action
        r#"{"type":"ManageDaemonService","action":"RunArbitrary"}"#,
        // Unknown field on RepairTampering
        r#"{"type":"RepairTampering","kind":"HostsHijack","target":"0.0.0.0 virustotal.com","extra":true}"#,
        // Duplicate key on RepairTampering
        r#"{"type":"RepairTampering","kind":"HostsHijack","target":"a","target":"b"}"#,
        // Missing target
        r#"{"type":"RepairTampering","kind":"HostsHijack"}"#,
    ];
    for bad in bad_requests {
        assert!(
            serde_json::from_str::<ElevatedRequest>(bad).is_err(),
            "expected invalid Wave 3A elevated request to be rejected: {bad}"
        );
    }
}

#[test]
fn test_privacy_settings_default_opt_in_off_and_store_roundtrip() {
    let defaults = PrivacySettings::default();
    assert!(!defaults.clipper_guard_enabled);
    assert!(!defaults.sensitive_folder_watch_enabled);
    assert!(defaults.watched_folders.is_empty());

    let dir = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let db_path = dir.path().join("privacy_settings.db");

    {
        let store = LocalStore::open(&db_path).expect("open store");
        assert_eq!(
            store
                .load_privacy_settings()
                .expect("load default privacy settings"),
            defaults
        );

        let with_dupes = PrivacySettings {
            clipper_guard_enabled: true,
            sensitive_folder_watch_enabled: true,
            watched_folders: vec![
                PathBuf::from("/home/alice/.ssh"),
                PathBuf::from("/home/alice/.gnupg"),
                PathBuf::from("/home/alice/.ssh"),
            ],
        };
        store
            .save_privacy_settings(&with_dupes)
            .expect("save privacy settings");

        // Blank watched folder path must be rejected.
        let invalid = PrivacySettings {
            clipper_guard_enabled: false,
            sensitive_folder_watch_enabled: true,
            watched_folders: vec![PathBuf::from("   ")],
        };
        assert!(matches!(
            store.save_privacy_settings(&invalid),
            Err(KraitError::InvalidInput(_))
        ));
    }

    let reopened = LocalStore::open(&db_path).expect("reopen store");
    let loaded = reopened
        .load_privacy_settings()
        .expect("reload privacy settings");
    assert_eq!(
        loaded,
        PrivacySettings {
            clipper_guard_enabled: true,
            sensitive_folder_watch_enabled: true,
            watched_folders: vec![
                PathBuf::from("/home/alice/.ssh"),
                PathBuf::from("/home/alice/.gnupg"),
            ],
        }
    );

    // Turning watchers back off persists cleanly.
    reopened
        .save_privacy_settings(&defaults)
        .expect("reset privacy settings");
    assert_eq!(
        reopened
            .load_privacy_settings()
            .expect("reload reset privacy settings"),
        defaults
    );
}

#[test]
fn test_wave3b_privacy_and_leftover_dtos_serde_roundtrip() {
    let conn = NetworkConnection {
        pid: 4242,
        process_name: "miner.exe".to_string(),
        exe_path: Some(PathBuf::from("/tmp/miner.exe")),
        protocol: ConnectionProtocol::Tcp,
        local_addr: "192.168.1.25".to_string(),
        local_port: 51234,
        remote_addr: Some("203.0.113.10".to_string()),
        remote_port: Some(14444),
        state: ConnectionState::Established,
        risk: Some(NetworkRiskKind::MiningPoolPort),
        risk_summary: Some(
            LocalizedText::new("netwatch.summary_mining_pool_port")
                .with_param("process", "miner.exe")
                .with_param("remote", "203.0.113.10")
                .with_param("port", "14444"),
        ),
    };
    let conn_rt: NetworkConnection =
        serde_json::from_str(&serde_json::to_string(&conn).expect("ser conn")).expect("de conn");
    assert_eq!(conn_rt, conn);

    let audit = NetworkAuditFinding {
        id: "net-proxy-1".to_string(),
        kind: NetworkAuditKind::SystemProxy,
        severity: TamperSeverity::Warning,
        target: "http://127.0.0.1:8888".to_string(),
        summary: LocalizedText::new("net_audit.summary_system_proxy")
            .with_param("proxy", "http://127.0.0.1:8888"),
        technical_detail: "HKCU ProxyEnable=1".to_string(),
    };
    let audit_rt: NetworkAuditFinding =
        serde_json::from_str(&serde_json::to_string(&audit).expect("ser audit")).expect("de audit");
    assert_eq!(audit_rt, audit);

    let media = MediaUsageEntry {
        device: MediaDeviceKind::Camera,
        pid: Some(1337),
        app_name: "MeetApp".to_string(),
        exe_path: Some(PathBuf::from("/Applications/MeetApp.app")),
        active: true,
        detail: "CapabilityAccessManager active".to_string(),
    };
    let media_rt: MediaUsageEntry =
        serde_json::from_str(&serde_json::to_string(&media).expect("ser media")).expect("de media");
    assert_eq!(media_rt, media);

    let clipper = ClipperAlert {
        id: "clip-1".to_string(),
        asset: CryptoAssetKind::Bitcoin,
        original_redacted: "bc1q…9f2a".to_string(),
        replaced_redacted: "bc1q…dead".to_string(),
        swap_latency_ms: 280,
        detected_unix_secs: 1_800_000_500,
        summary: LocalizedText::new("clipper.alert_summary")
            .with_param("asset", "Bitcoin")
            .with_param("original", "bc1q…9f2a")
            .with_param("replaced", "bc1q…dead")
            .with_param("ms", "280"),
    };
    let clipper_rt: ClipperAlert =
        serde_json::from_str(&serde_json::to_string(&clipper).expect("ser clipper"))
            .expect("de clipper");
    assert_eq!(clipper_rt, clipper);

    let folder_alert = SensitiveFolderAlert {
        id: "folder-1".to_string(),
        watched_root: PathBuf::from("/home/alice/.ssh"),
        touched_path: PathBuf::from("/home/alice/.ssh/authorized_keys"),
        event_kind: "modify".to_string(),
        detected_unix_secs: 1_800_000_600,
        summary: LocalizedText::new("privacy.folder_alert_summary")
            .with_param("event", "modify")
            .with_param("root", "/home/alice/.ssh")
            .with_param("path", "/home/alice/.ssh/authorized_keys"),
    };
    let folder_rt: SensitiveFolderAlert =
        serde_json::from_str(&serde_json::to_string(&folder_alert).expect("ser folder_alert"))
            .expect("de folder_alert");
    assert_eq!(folder_rt, folder_alert);

    let app = InstalledAppInfo {
        id: "app-editor".to_string(),
        display_name: "Example Editor".to_string(),
        publisher: Some("Example Labs".to_string()),
        install_location: Some(PathBuf::from("/opt/example-editor")),
        bundle_id: Some("com.example.editor".to_string()),
    };
    let orphan_item = LeftoverItem {
        id: "leftover-1".to_string(),
        app_name: "RemovedAppPro".to_string(),
        kind: LeftoverKind::OrphanedAppData,
        path: PathBuf::from("/home/alice/.config/RemovedAppPro"),
        size_bytes: 8_192,
        orphaned: true,
        summary: LocalizedText::new("leftovers.orphaned_summary")
            .with_param("name", "RemovedAppPro")
            .with_param("size", "8 KB"),
    };
    let scan_report = LeftoverScanReport {
        installed_apps: vec![app.clone()],
        orphaned_items: vec![orphan_item.clone()],
        total_orphaned_bytes: 8_192,
        scanned_roots: vec![PathBuf::from("/home/alice/.config")],
        warnings: vec![
            LocalizedText::new("leftovers.warning_skipped_root").with_param("path", "/root"),
        ],
    };
    let scan_rt: LeftoverScanReport =
        serde_json::from_str(&serde_json::to_string(&scan_report).expect("ser scan_report"))
            .expect("de scan_report");
    assert_eq!(scan_rt, scan_report);

    let footprint = AppFootprintReport {
        app,
        data_items: vec![LeftoverItem {
            id: "data-1".to_string(),
            app_name: "Example Editor".to_string(),
            kind: LeftoverKind::AppCache,
            path: PathBuf::from("/home/alice/.cache/example-editor"),
            size_bytes: 4_096,
            orphaned: false,
            summary: LocalizedText::new("leftovers.footprint_item_summary")
                .with_param("app", "Example Editor")
                .with_param("size", "4 KB"),
        }],
        startup_entries: vec![StartupEntry {
            id: "startup-1".to_string(),
            name: "Example Editor".to_string(),
            command: "/opt/example-editor/bin/editor --tray".to_string(),
            executable_path: Some(PathBuf::from("/opt/example-editor/bin/editor")),
            declared_publisher: Some("Example Labs".to_string()),
            verified_signature: false,
            signature_status: SignatureStatus::Unknown,
            origin: StartupOrigin::StandardInstallDir,
            impact: StartupImpact::Low,
            impact_is_estimate: true,
            scope: StartupScope::User,
            source_kind: "xdg_autostart".to_string(),
            source_location: "/home/alice/.config/autostart/example-editor.desktop".to_string(),
            enabled: true,
            requires_elevation: false,
        }],
        total_bytes: 4_096,
    };
    let footprint_rt: AppFootprintReport =
        serde_json::from_str(&serde_json::to_string(&footprint).expect("ser footprint"))
            .expect("de footprint");
    assert_eq!(footprint_rt, footprint);
}
