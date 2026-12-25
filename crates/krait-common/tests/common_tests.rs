use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use krait_common::elevation::{
    ElevatedRequest, ElevatedResponse, extract_startup_folder_new_path, map_elevated_error,
};
use krait_common::error::KraitError;
use krait_common::i18n::{LocaleCode, LocalizedText};
use krait_common::models::{
    AppSettings, CleanupActionMode, CleanupSummary, ProcessControlAction, ThemeMode,
};
use krait_common::safety::{validate_cleanable_path, validate_controllable_process};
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

#[test]
fn test_all_four_locales_have_identical_keys() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    let mut baseline: Option<(LocaleCode, BTreeSet<String>)> = None;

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
        for (k, v) in obj {
            let text = v
                .as_str()
                .unwrap_or_else(|| panic!("key {k} in {} must be a string", locale_path.display()));
            assert!(
                !text.trim().is_empty(),
                "key {k} in {} must not be blank",
                locale_path.display()
            );
            keys.insert(k.clone());
        }

        if let Some((base_locale, ref base_keys)) = baseline {
            assert_eq!(
                &keys,
                base_keys,
                "locale {} keys do not match baseline {}",
                locale.as_str(),
                base_locale.as_str()
            );
        } else {
            baseline = Some((locale, keys));
        }
    }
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
