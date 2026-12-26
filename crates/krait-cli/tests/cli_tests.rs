use std::fs;
use std::path::Path;
use std::process::Command;

use ed25519_dalek::{Signer, SigningKey};
use krait_engine::updater::{SignedManifest, canonical_manifest_bytes};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn test_tempdir() -> TempDir {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(base).expect("create target tmpdir");
    let dir = tempfile::Builder::new()
        .prefix("krait-cli-test-")
        .tempdir_in(base)
        .expect("create tempdir in CARGO_TARGET_TMPDIR");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 test tempdir");
    }
    dir
}

#[test]
fn test_cli_clean_defaults_to_preview_and_does_not_delete() {
    let dir = test_tempdir();
    let sample_file = dir.path().join("cache-item.tmp");
    fs::write(&sample_file, vec![b'x'; 2048]).expect("write sample cache file");

    let bin = env!("CARGO_BIN_EXE_krait");
    let output = Command::new(bin)
        .args(["clean", "--root"])
        .arg(dir.path())
        .arg("--json")
        .output()
        .expect("run krait clean --json");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        sample_file.exists(),
        "default `krait clean` must preview without deleting files"
    );

    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(json.get("mode").and_then(Value::as_str), Some("preview"));
    let targets = json
        .get("targets")
        .and_then(Value::as_array)
        .expect("targets array");
    assert_eq!(targets.len(), 1);
    assert_eq!(
        targets[0].get("file_count").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        targets[0].get("total_bytes").and_then(Value::as_u64),
        Some(2048)
    );
}

#[test]
fn test_cli_disk_stale_and_duplicates_json_and_locales() {
    let dir = test_tempdir();
    let dup_a = dir.path().join("copy-a.bin");
    let dup_b = dir.path().join("copy-b.bin");
    let payload = vec![0xABu8; 4096];
    fs::write(&dup_a, &payload).expect("write dup_a");
    fs::write(&dup_b, &payload).expect("write dup_b");

    let bin = env!("CARGO_BIN_EXE_krait");

    // --stale --json
    let stale_out = Command::new(bin)
        .args(["disk", "--stale"])
        .arg(dir.path())
        .args(["--stale-days", "30", "--large-mb", "100", "--json"])
        .output()
        .expect("run krait disk --stale --json");
    assert!(
        stale_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&stale_out.stderr)
    );
    let stale_json: Value = serde_json::from_slice(&stale_out.stdout).expect("stale JSON");
    assert_eq!(
        stale_json
            .get("total_scanned_files")
            .and_then(Value::as_u64),
        Some(2)
    );
    assert!(
        stale_json
            .get("stale_items")
            .and_then(Value::as_array)
            .is_some()
    );

    // --duplicates --min-mb 0 --json
    let dup_out = Command::new(bin)
        .args(["disk", "--duplicates"])
        .arg(dir.path())
        .args(["--min-mb", "0", "--json"])
        .output()
        .expect("run krait disk --duplicates --json");
    assert!(
        dup_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dup_out.stderr)
    );
    let dup_json: Value = serde_json::from_slice(&dup_out.stdout).expect("duplicates JSON");
    let groups = dup_json.as_array().expect("duplicate groups array");
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].get("size_bytes").and_then(Value::as_u64),
        Some(4096)
    );
    assert_eq!(
        groups[0]
            .get("files")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2)
    );

    // Human-readable output across all 4 locales.
    let expected_mtime_notes = [
        ("en", "mtime"),
        ("ru", "mtime"),
        ("es", "mtime"),
        ("zh-CN", "mtime"),
    ];
    for (lang, marker) in expected_mtime_notes {
        let out = Command::new(bin)
            .args(["--lang", lang, "disk", "--stale"])
            .arg(dir.path())
            .output()
            .expect("run krait disk localized");
        assert!(
            out.status.success(),
            "lang={lang} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(marker),
            "expected localized marker '{marker}' for lang={lang}, got: {stdout}"
        );
        assert!(
            !stdout.contains("storage.mtime_note"),
            "raw localization key leaked for lang={lang}: {stdout}"
        );
    }

    // Distinct localized strings should differ across locales (spot-check clean preview).
    let en_clean = Command::new(bin)
        .args(["--lang", "en", "clean", "--root"])
        .arg(dir.path())
        .output()
        .expect("en clean");
    let ru_clean = Command::new(bin)
        .args(["--lang", "ru", "clean", "--root"])
        .arg(dir.path())
        .output()
        .expect("ru clean");
    assert!(en_clean.status.success());
    assert!(ru_clean.status.success());
    let en_text = String::from_utf8_lossy(&en_clean.stdout);
    let ru_text = String::from_utf8_lossy(&ru_clean.stdout);
    assert!(en_text.contains("Preview first"));
    assert!(ru_text.contains("Сначала предпросмотр"));
}

#[test]
fn test_cli_clean_apply_and_processes_json() {
    let dir = test_tempdir();
    let sample_file = dir.path().join("disposable.tmp");
    fs::write(&sample_file, vec![b'z'; 1024]).expect("write disposable file");

    let bin = env!("CARGO_BIN_EXE_krait");

    // --preview --docker must still not delete anything.
    let preview_docker = Command::new(bin)
        .args(["clean", "--preview", "--docker", "--root"])
        .arg(dir.path())
        .arg("--json")
        .output()
        .expect("run krait clean --preview --docker --json");
    assert!(preview_docker.status.success());
    assert!(sample_file.exists());

    // --apply removes files inside custom root.
    let apply_out = Command::new(bin)
        .args(["clean", "--apply", "--root"])
        .arg(dir.path())
        .arg("--json")
        .output()
        .expect("run krait clean --apply --json");
    assert!(
        apply_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    assert!(!sample_file.exists());
    let apply_json: Value = serde_json::from_slice(&apply_out.stdout).expect("apply JSON");
    assert_eq!(
        apply_json.get("mode").and_then(Value::as_str),
        Some("apply")
    );
    assert_eq!(
        apply_json
            .get("summary")
            .and_then(|s| s.get("removed_count"))
            .and_then(Value::as_u64),
        Some(1)
    );

    // `krait processes --json` returns valid live process snapshot JSON.
    let proc_out = Command::new(bin)
        .args(["processes", "--json"])
        .output()
        .expect("run krait processes --json");
    assert!(
        proc_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&proc_out.stderr)
    );
    let proc_json: Value = serde_json::from_slice(&proc_out.stdout).expect("processes JSON");
    assert!(
        proc_json
            .get("raw")
            .and_then(Value::as_array)
            .is_some_and(|rows| !rows.is_empty())
    );
    assert!(
        proc_json
            .get("groups")
            .and_then(Value::as_array)
            .is_some_and(|rows| !rows.is_empty())
    );
}

#[test]
fn test_cli_scan_quarantine_and_rules_status_json_and_4_locales() {
    let scan_dir = test_tempdir();
    let data_dir = test_tempdir();
    let fixture = scan_dir.path().join("synthetic-miner-config.json");
    let content = r#"{
        "autosave": true,
        "randomx": { "mode": "auto" },
        "pools": [
            {
                "url": "stratum+tcp://pool.example.invalid:3333",
                "user": "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
                "pass": "x",
                "keepalive": true
            }
        ],
        "donate-level": 1
    }"#;
    fs::write(&fixture, content).expect("write harmless synthetic XMRig fixture");

    let bin = env!("CARGO_BIN_EXE_krait");

    // `krait scan <tmp> --data-dir <data> --json`
    let scan_out = Command::new(bin)
        .arg("scan")
        .arg(scan_dir.path())
        .args(["--data-dir"])
        .arg(data_dir.path())
        .arg("--json")
        .output()
        .expect("run krait scan --json");
    assert!(
        scan_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let report: Value = serde_json::from_slice(&scan_out.stdout).expect("scan report JSON");
    assert_eq!(report.get("mode").and_then(Value::as_str), Some("Custom"));
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .expect("findings array");
    assert!(
        !findings.is_empty(),
        "expected synthetic fixture finding, got {report}"
    );
    assert_eq!(
        findings[0].get("verdict").and_then(Value::as_str),
        Some("Malicious")
    );

    // Localized human-readable scan output across all 4 locales.
    let locale_markers = [
        ("en", "Threat detected"),
        ("ru", "Обнаружена угроза"),
        ("es", "Amenaza detectada"),
        ("zh-CN", "检测到威胁"),
    ];
    for (lang, marker) in locale_markers {
        let out = Command::new(bin)
            .args(["--lang", lang, "scan"])
            .arg(scan_dir.path())
            .args(["--data-dir"])
            .arg(data_dir.path())
            .output()
            .expect("run localized krait scan");
        assert!(
            out.status.success(),
            "lang={lang} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(marker),
            "expected '{marker}' for lang={lang}, got: {stdout}"
        );
        assert!(
            !stdout.contains("security.scan_summary")
                && !stdout.contains("security.verdict_malicious")
                && !stdout.contains("evidence.yara_match"),
            "raw localization key leaked for lang={lang}: {stdout}"
        );
    }

    // `krait rules status --data-dir <data> --json`
    let rules_out = Command::new(bin)
        .args(["rules", "status", "--data-dir"])
        .arg(data_dir.path())
        .arg("--json")
        .output()
        .expect("run krait rules status --json");
    assert!(
        rules_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rules_out.stderr)
    );
    let rules_json: Value = serde_json::from_slice(&rules_out.stdout).expect("rules status JSON");
    assert_eq!(
        rules_json
            .get("using_bundled_starter")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        rules_json
            .get("rule_count")
            .and_then(Value::as_u64)
            .is_some_and(|count| count >= 8),
        "expected >= 8 bundled starter rules, got {rules_json}"
    );

    // `krait quarantine list --data-dir <data> --json`
    let q_out = Command::new(bin)
        .args(["quarantine", "list", "--data-dir"])
        .arg(data_dir.path())
        .arg("--json")
        .output()
        .expect("run krait quarantine list --json");
    assert!(
        q_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&q_out.stderr)
    );
    let q_json: Value = serde_json::from_slice(&q_out.stdout).expect("quarantine list JSON");
    assert!(
        q_json.is_array(),
        "expected JSON array from quarantine list, got {q_json}"
    );
}

#[test]
fn test_cli_rules_verify_dry_run_apply_and_processes_deep_json() {
    let bundle_dir = test_tempdir();
    let fresh_data_parent = test_tempdir();
    let fresh_data_dir = fresh_data_parent.path().join("isolated-data");

    let mut seed = [0_u8; 32];
    OsRng.try_fill_bytes(&mut seed).expect("os rng");
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let extra_rule = br#"rule Krait_CLI_Test_Rule {
    meta:
        description = "CLI verify test rule"
        severity = 55
        critical = false
    strings:
        $marker = "KRAIT_CLI_SIGNED_RULE_MARKER" ascii
    condition:
        $marker
}"#;
    let hash_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let hashes_txt = format!("{hash_hex} TestFamily\n");

    let manifest = SignedManifest {
        version: "1.0.0".to_string(),
        key_id: "cli-test-key".to_string(),
        created_unix_secs: 1_766_668_800,
        rules_file: Some("cli_extra.yar".to_string()),
        rules_sha256: Some(hex::encode(Sha256::digest(extra_rule))),
        hashes_file: Some("hashes.txt".to_string()),
        hashes_sha256: Some(hex::encode(Sha256::digest(hashes_txt.as_bytes()))),
    };
    fs::write(bundle_dir.path().join("cli_extra.yar"), extra_rule).expect("write extra rule");
    fs::write(bundle_dir.path().join("hashes.txt"), hashes_txt.as_bytes()).expect("write hashes");
    fs::write(
        bundle_dir.path().join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let canonical = canonical_manifest_bytes(&manifest).expect("canonical bytes");
    let sig = signing_key.sign(&canonical);
    fs::write(
        bundle_dir.path().join("manifest.sig"),
        hex::encode(sig.to_bytes()),
    )
    .expect("write sig");

    let bin = env!("CARGO_BIN_EXE_krait");

    // Verify without --apply must NOT create or mutate data_dir.
    let verify_out = Command::new(bin)
        .args(["rules", "verify"])
        .arg(bundle_dir.path())
        .args(["--pubkey", &pubkey_hex, "--data-dir"])
        .arg(&fresh_data_dir)
        .arg("--json")
        .output()
        .expect("run krait rules verify --json");
    assert!(
        verify_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert!(
        !fresh_data_dir.exists(),
        "rules verify without --apply must not create or mutate data_dir"
    );
    let verify_json: Value = serde_json::from_slice(&verify_out.stdout).expect("verify JSON");
    assert_eq!(
        verify_json.get("applied").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        verify_json
            .get("status")
            .and_then(|s| s.get("version"))
            .and_then(Value::as_str),
        Some("1.0.0")
    );

    // Wrong pubkey must fail cleanly.
    let wrong_pubkey = "ff".repeat(32);
    let bad_out = Command::new(bin)
        .args(["rules", "verify"])
        .arg(bundle_dir.path())
        .args(["--pubkey", &wrong_pubkey, "--data-dir"])
        .arg(&fresh_data_dir)
        .output()
        .expect("run krait rules verify with wrong pubkey");
    assert!(!bad_out.status.success());
    assert!(!fresh_data_dir.exists());

    // Verify with --apply updates data_dir and rules status.
    let apply_out = Command::new(bin)
        .args(["rules", "verify"])
        .arg(bundle_dir.path())
        .args(["--pubkey", &pubkey_hex, "--apply", "--data-dir"])
        .arg(&fresh_data_dir)
        .arg("--json")
        .output()
        .expect("run krait rules verify --apply --json");
    assert!(
        apply_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_json: Value = serde_json::from_slice(&apply_out.stdout).expect("verify apply JSON");
    assert_eq!(
        apply_json.get("applied").and_then(Value::as_bool),
        Some(true)
    );

    let status_out = Command::new(bin)
        .args(["rules", "status", "--data-dir"])
        .arg(&fresh_data_dir)
        .arg("--json")
        .output()
        .expect("run krait rules status after apply");
    assert!(
        status_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("status JSON");
    assert_eq!(
        status_json
            .get("using_bundled_starter")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        status_json.get("version").and_then(Value::as_str),
        Some("1.0.0")
    );
    assert_eq!(
        status_json.get("hash_count").and_then(Value::as_u64),
        Some(1)
    );
    assert!(
        status_json
            .get("rule_count")
            .and_then(Value::as_u64)
            .is_some_and(|count| count >= 9)
    );

    // Scanning rules/ must be excluded so installed .yar patterns do not self-match.
    let self_scan_out = Command::new(bin)
        .arg("scan")
        .arg(fresh_data_dir.join("rules"))
        .args(["--data-dir"])
        .arg(&fresh_data_dir)
        .arg("--json")
        .output()
        .expect("run krait scan on data_dir/rules");
    assert!(
        self_scan_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&self_scan_out.stderr)
    );
    let self_scan_json: Value =
        serde_json::from_slice(&self_scan_out.stdout).expect("self scan JSON");
    assert_eq!(
        self_scan_json.get("scanned_files").and_then(Value::as_u64),
        Some(0),
        "data_dir/rules must be excluded from scanning: {self_scan_json}"
    );
    assert!(
        self_scan_json
            .get("skipped_files")
            .and_then(Value::as_u64)
            .is_some_and(|n| n >= 1),
        "expected excluded rules/ root to count as skipped: {self_scan_json}"
    );
    assert!(
        self_scan_json
            .get("findings")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty),
        "installed rules/ files must not self-match when scanned: {self_scan_json}"
    );

    // Dry-run verify against an already-updated data_dir must reject downgrades and same versions.
    let downgrade_dir = test_tempdir();
    let downgrade_manifest = SignedManifest {
        version: "0.9.0".to_string(),
        key_id: "cli-test-key".to_string(),
        created_unix_secs: 1_766_668_800,
        rules_file: Some("cli_extra.yar".to_string()),
        rules_sha256: Some(hex::encode(Sha256::digest(extra_rule))),
        hashes_file: None,
        hashes_sha256: None,
    };
    fs::write(downgrade_dir.path().join("cli_extra.yar"), extra_rule)
        .expect("write downgrade rule");
    fs::write(
        downgrade_dir.path().join("manifest.json"),
        serde_json::to_vec_pretty(&downgrade_manifest).expect("serialize downgrade manifest"),
    )
    .expect("write downgrade manifest");
    let downgrade_sig = signing_key
        .sign(&canonical_manifest_bytes(&downgrade_manifest).expect("downgrade canonical bytes"));
    fs::write(
        downgrade_dir.path().join("manifest.sig"),
        hex::encode(downgrade_sig.to_bytes()),
    )
    .expect("write downgrade sig");

    let downgrade_out = Command::new(bin)
        .args(["rules", "verify"])
        .arg(downgrade_dir.path())
        .args(["--pubkey", &pubkey_hex, "--data-dir"])
        .arg(&fresh_data_dir)
        .output()
        .expect("run dry-run rules verify with downgrade bundle");
    assert!(
        !downgrade_out.status.success(),
        "dry-run verify must reject downgrade when data_dir is already at 1.0.0"
    );
    let downgrade_stderr = String::from_utf8_lossy(&downgrade_out.stderr);
    assert!(
        downgrade_stderr.contains("downgrade") || downgrade_stderr.contains("0.9.0"),
        "expected downgrade error detail, got: {downgrade_stderr}"
    );

    // Verify --deep / --ram / --elevate CLI flag parsing and dependency constraints quickly.
    let help_out = Command::new(bin)
        .args(["processes", "--help"])
        .output()
        .expect("run krait processes --help");
    assert!(help_out.status.success());
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(help_text.contains("--deep"));
    assert!(help_text.contains("--ram"));
    assert!(help_text.contains("--elevate"));

    let ram_without_deep = Command::new(bin)
        .args(["processes", "--ram"])
        .output()
        .expect("run krait processes --ram without --deep");
    assert!(!ram_without_deep.status.success());

    let elevate_without_ram = Command::new(bin)
        .args(["processes", "--deep", "--elevate"])
        .output()
        .expect("run krait processes --deep --elevate without --ram");
    assert!(!elevate_without_ram.status.success());
}

#[test]
#[ignore = "scans every live host process binary (~107s on Windows); run manually with --ignored"]
fn test_cli_processes_deep_live_host_ignored() {
    let data_dir = test_tempdir();
    let bin = env!("CARGO_BIN_EXE_krait");
    let proc_out = Command::new(bin)
        .args(["processes", "--deep", "--data-dir"])
        .arg(data_dir.path())
        .arg("--json")
        .output()
        .expect("run krait processes --deep --json");
    assert!(
        proc_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&proc_out.stderr)
    );
    let proc_json: Value = serde_json::from_slice(&proc_out.stdout).expect("processes deep JSON");
    assert!(
        proc_json
            .get("security_findings")
            .and_then(Value::as_array)
            .is_some()
    );
}

#[test]
fn test_chameleon_identity_is_neutral_and_avoids_av_keywords() {
    use std::collections::HashSet;

    let forbidden = ["krait", "antivirus", "scanner", "miner", "rescue"];
    let mut seen = HashSet::new();

    for _ in 0..32 {
        let name = krait_cli::chameleon::plan_chameleon_binary_name();
        assert!(!name.trim().is_empty(), "binary name must not be empty");
        assert!(
            !name.contains('/') && !name.contains('\\'),
            "binary name must not contain path separators: {name}"
        );
        let lower = name.to_ascii_lowercase();
        for kw in forbidden {
            assert!(
                !lower.contains(kw),
                "chameleon name '{name}' must never contain forbidden keyword '{kw}'"
            );
        }
        #[cfg(windows)]
        assert!(
            lower.ends_with(".exe"),
            "chameleon name on Windows must end with .exe: {name}"
        );
        #[cfg(not(windows))]
        assert!(
            !lower.ends_with(".exe"),
            "chameleon name on Unix should not end with .exe: {name}"
        );
        assert!(
            seen.insert(name.clone()),
            "expected unique randomized chameleon binary name, got duplicate: {name}"
        );
    }
}

#[test]
fn test_cli_timeline_audit_daemon_status_and_rescue_json() {
    let data_dir = test_tempdir();
    let scan_dir = test_tempdir();
    let chameleon_tmp = test_tempdir();

    let fixture = scan_dir.path().join("synthetic-miner-config.json");
    let content = r#"{
        "autosave": true,
        "randomx": { "mode": "auto" },
        "pools": [
            {
                "url": "stratum+tcp://pool.example.invalid:3333",
                "user": "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
                "pass": "x",
                "keepalive": true
            }
        ],
        "donate-level": 1
    }"#;
    fs::write(&fixture, content).expect("write harmless synthetic XMRig fixture");

    let bin = env!("CARGO_BIN_EXE_krait");

    // 1. `krait timeline --json`
    let timeline_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["timeline", "--json"])
        .output()
        .expect("run krait timeline --json");
    assert!(
        timeline_out.status.success(),
        "timeline stderr: {}",
        String::from_utf8_lossy(&timeline_out.stderr)
    );
    let timeline_json: Value =
        serde_json::from_slice(&timeline_out.stdout).expect("valid timeline JSON");
    assert!(
        timeline_json
            .get("samples")
            .and_then(Value::as_array)
            .is_some()
    );
    assert!(
        timeline_json
            .get("spikes")
            .and_then(Value::as_array)
            .is_some()
    );
    assert!(
        timeline_json
            .get("idle_trap_findings")
            .and_then(Value::as_array)
            .is_some()
    );

    // 2. `krait audit --system --json`
    let audit_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["audit", "--system", "--json"])
        .output()
        .expect("run krait audit --system --json");
    assert!(
        audit_out.status.success(),
        "audit stderr: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit_json: Value = serde_json::from_slice(&audit_out.stdout).expect("valid audit JSON");
    assert!(
        audit_json
            .get("findings")
            .and_then(Value::as_array)
            .is_some()
    );

    // 3. `krait daemon status --json`
    let daemon_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["daemon", "status", "--json"])
        .output()
        .expect("run krait daemon status --json");
    assert!(
        daemon_out.status.success(),
        "daemon status stderr: {}",
        String::from_utf8_lossy(&daemon_out.stderr)
    );
    let daemon_json: Value =
        serde_json::from_slice(&daemon_out.stdout).expect("valid daemon status JSON");
    assert_eq!(
        daemon_json.get("running").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(daemon_json.get("mode").and_then(Value::as_str), Some("Off"));

    // 4. `krait rescue --target <synthetic-dir> --json`
    let rescue_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["rescue", "--target"])
        .arg(scan_dir.path())
        .arg("--json")
        .output()
        .expect("run krait rescue --json");
    assert!(
        rescue_out.status.success(),
        "rescue stderr: {}",
        String::from_utf8_lossy(&rescue_out.stderr)
    );
    let rescue_json: Value = serde_json::from_slice(&rescue_out.stdout).expect("valid rescue JSON");
    assert_eq!(
        rescue_json.get("chameleon_active").and_then(Value::as_bool),
        Some(false)
    );
    assert!(
        rescue_json
            .get("file_scan")
            .and_then(|s| s.get("findings"))
            .and_then(Value::as_array)
            .is_some_and(|rows| !rows.is_empty()),
        "expected synthetic fixture finding in rescue output: {rescue_json}"
    );
    assert!(
        rescue_json
            .get("tamper_findings")
            .and_then(Value::as_array)
            .is_some()
    );

    // 5. `krait rescue --chameleon --target <synthetic-dir> --json`
    let cham_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .env("TMP", chameleon_tmp.path())
        .env("TEMP", chameleon_tmp.path())
        .env("TMPDIR", chameleon_tmp.path())
        .args(["rescue", "--chameleon", "--target"])
        .arg(scan_dir.path())
        .arg("--json")
        .output()
        .expect("run krait rescue --chameleon --json");
    assert!(
        cham_out.status.success(),
        "chameleon rescue stderr: {}",
        String::from_utf8_lossy(&cham_out.stderr)
    );
    let cham_json: Value =
        serde_json::from_slice(&cham_out.stdout).expect("valid chameleon rescue JSON");
    assert_eq!(
        cham_json.get("chameleon_active").and_then(Value::as_bool),
        Some(true)
    );
    let proc_name = cham_json
        .get("process_name")
        .and_then(Value::as_str)
        .expect("process_name string");
    assert!(
        !proc_name.to_ascii_lowercase().contains("krait"),
        "chameleon child must run under neutral executable name, got: {proc_name}"
    );
    assert!(
        cham_json
            .get("file_scan")
            .and_then(|s| s.get("findings"))
            .and_then(Value::as_array)
            .is_some_and(|rows| !rows.is_empty()),
        "expected synthetic fixture finding in chameleon rescue output: {cham_json}"
    );

    // Verify ZERO leftover chameleon temp dirs in our isolated TEMP dir!
    let leftover: Vec<_> = fs::read_dir(chameleon_tmp.path())
        .expect("read chameleon_tmp")
        .flatten()
        .map(|e| e.path())
        .collect();
    assert!(
        leftover.is_empty(),
        "chameleon re-exec must clean up its temp directory completely, found leftovers: {leftover:?}"
    );

    // 6. `krait daemon profile afk --json` persists profile offline into KRAIT_DATA_DIR
    let prof_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["daemon", "profile", "afk", "--json"])
        .output()
        .expect("run krait daemon profile afk --json");
    assert!(
        prof_out.status.success(),
        "daemon profile stderr: {}",
        String::from_utf8_lossy(&prof_out.stderr)
    );
    let prof_json: Value =
        serde_json::from_slice(&prof_out.stdout).expect("valid daemon profile JSON");
    assert_eq!(
        prof_json.get("profile").and_then(Value::as_str),
        Some("AfkGuard")
    );

    // 7. Localized human-readable daemon status & timeline output across all 4 locales
    for lang in ["en", "ru", "es", "zh-CN"] {
        let status_human = Command::new(bin)
            .env("KRAIT_DATA_DIR", data_dir.path())
            .args(["--lang", lang, "daemon", "status"])
            .output()
            .expect("run localized daemon status");
        assert!(
            status_human.status.success(),
            "lang={lang} daemon status stderr: {}",
            String::from_utf8_lossy(&status_human.stderr)
        );
        let text = String::from_utf8_lossy(&status_human.stdout);
        assert!(
            !text.contains("cli.daemon_status_title")
                && !text.contains("guard.stopped")
                && !text.contains("profile.afk_guard"),
            "raw localization key leaked for lang={lang}: {text}"
        );

        let tl_human = Command::new(bin)
            .env("KRAIT_DATA_DIR", data_dir.path())
            .args(["--lang", lang, "timeline"])
            .output()
            .expect("run localized timeline");
        assert!(
            tl_human.status.success(),
            "lang={lang} timeline stderr: {}",
            String::from_utf8_lossy(&tl_human.stderr)
        );
        let tl_text = String::from_utf8_lossy(&tl_human.stdout);
        assert!(
            !tl_text.contains("timeline.title")
                && !tl_text.contains("timeline.spikes_title")
                && !tl_text.contains("timeline.idle_trap_title"),
            "raw localization key leaked in timeline for lang={lang}: {tl_text}"
        );
    }
}

#[test]
fn test_smart_elevation_launcher_falls_back_on_unprivileged_daemon_but_never_on_safety_violation() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
    use krait_common::i18n::LocalizedText;
    use krait_common::models::{ProcessControlAction, SmartHealth};
    use krait_ipc::protocol::{IpcRequest, IpcResponse};
    use krait_ipc::server::{IpcHandler, IpcServer};
    use krait_ipc::transport::default_ipc_endpoint;
    use krait_platform::mock::MockPlatform;
    use krait_platform::traits::ElevationLauncher;

    struct UnprivilegedSessionHandler;

    impl IpcHandler for UnprivilegedSessionHandler {
        fn handle(&self, req: IpcRequest) -> IpcResponse {
            match req {
                IpcRequest::RunElevated {
                    request: ElevatedRequest::QuerySmart,
                } => IpcResponse::Elevated {
                    response: ElevatedResponse::Error {
                        code: "elevation_required".to_string(),
                        message: LocalizedText::new("error.elevation_required"),
                    },
                },
                IpcRequest::RunElevated {
                    request: ElevatedRequest::ControlProcess { .. },
                } => IpcResponse::Elevated {
                    response: ElevatedResponse::Error {
                        code: "safety_violation".to_string(),
                        message: LocalizedText::new("safety.protected_process"),
                    },
                },
                IpcRequest::Shutdown => IpcResponse::Ack,
                _ => IpcResponse::Ack,
            }
        }
    }

    let dir = test_tempdir();
    let endpoint = default_ipc_endpoint(dir.path());
    let server = IpcServer::bind(&endpoint).expect("bind mock session IPC server");
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let handle = thread::spawn(move || {
        server
            .serve_until_shutdown(Arc::new(UnprivilegedSessionHandler), shutdown_clone)
            .expect("serve mock session IPC")
    });

    let fallback = MockPlatform::new();
    fallback.configure(|s| {
        s.elevation_responses.push_back(ElevatedResponse::Smart {
            items: vec![SmartHealth {
                device_id: "fallback-nvme0".to_string(),
                model: "Fallback NVMe".to_string(),
                healthy: true,
                temperature_celsius: Some(36),
                wear_percent_used: Some(2),
                power_on_hours: Some(100),
                media_errors: Some(0),
            }],
        });
    });

    let launcher = krait_cli::elevation::SmartElevationLauncher::new(
        endpoint.clone(),
        Arc::new(fallback.clone()),
    );

    // Wait briefly for server loop to enter accept.
    let deadline = Instant::now() + Duration::from_secs(2);
    let smart_resp = loop {
        match launcher.run_elevated(&ElevatedRequest::QuerySmart) {
            Ok(resp) => break resp,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(err) => panic!("SmartElevationLauncher failed: {err}"),
        }
    };
    match smart_resp {
        ElevatedResponse::Smart { items } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].device_id, "fallback-nvme0");
        }
        other => panic!("expected Smart from fallback krait-elevate, got {other:?}"),
    }
    assert_eq!(
        fallback.snapshot().elevated_requests.len(),
        1,
        "fallback krait-elevate must be called when Session kraitd returns elevation_required"
    );

    // Safety violation from daemon must NEVER fall back to krait-elevate!
    let safety_resp = launcher
        .run_elevated(&ElevatedRequest::ControlProcess {
            pid: 4,
            name: "System".to_string(),
            action: ProcessControlAction::Terminate,
        })
        .expect("safety_violation response should be returned without fallback");
    match safety_resp {
        ElevatedResponse::Error { code, .. } => assert_eq!(code, "safety_violation"),
        other => panic!("expected safety_violation, got {other:?}"),
    }
    assert_eq!(
        fallback.snapshot().elevated_requests.len(),
        1,
        "fallback krait-elevate must NEVER be called on safety_violation"
    );

    shutdown.store(true, Ordering::SeqCst);
    let _ = krait_ipc::client::IpcClient::new(endpoint).call(&IpcRequest::Shutdown);
    handle.join().expect("mock IPC server exited cleanly");
}

#[test]
fn test_smart_elevation_launcher_offline_uac_cancel_invokes_fallback_exactly_once() {
    use std::sync::Arc;

    use krait_common::elevation::ElevatedRequest;
    use krait_common::error::KraitError;
    use krait_ipc::transport::default_ipc_endpoint;
    use krait_platform::mock::MockPlatform;
    use krait_platform::traits::ElevationLauncher;

    let dir = test_tempdir();
    let offline_endpoint = default_ipc_endpoint(dir.path());

    let fallback = MockPlatform::new();
    fallback.configure(|s| {
        s.elevation_error = Some("uac_cancelled".to_string());
    });

    let launcher = krait_cli::elevation::SmartElevationLauncher::new(
        offline_endpoint,
        Arc::new(fallback.clone()),
    );

    let err = launcher
        .run_elevated(&ElevatedRequest::QuerySmart)
        .expect_err("cancelled elevation should propagate ElevationRequired");
    assert!(
        matches!(
            err,
            KraitError::ElevationRequired { ref action } if action == "uac_cancelled"
        ),
        "expected ElevationRequired(uac_cancelled), got: {err:?}"
    );
    assert_eq!(
        fallback.snapshot().elevated_requests.len(),
        1,
        "fallback elevation launcher must be called exactly once when kraitd is offline and user cancels elevation"
    );
}

#[test]
fn test_sibling_daemon_binary_rejects_symlink_or_reparse_point() {
    let dir = test_tempdir();
    let name = if cfg!(windows) {
        "kraitd.exe"
    } else {
        "kraitd"
    };
    let link_path = dir.path().join(name);

    #[cfg(unix)]
    {
        let target = dir.path().join("real-kraitd");
        fs::write(&target, b"stub").expect("write target");
        std::os::unix::fs::symlink(&target, &link_path).expect("create symlink");
    }
    #[cfg(windows)]
    {
        let target_dir = dir.path().join("real-dir");
        fs::create_dir_all(&target_dir).expect("create target dir");
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link_path)
            .arg(&target_dir)
            .status()
            .expect("create junction");
        assert!(status.success(), "mklink /J failed");
    }

    assert!(
        krait_cli::elevation::validate_sibling_daemon_binary_in_dir(dir.path()).is_err(),
        "symlink/reparse sibling kraitd binary must be rejected"
    );
}

#[test]
fn test_chameleon_arg_builder_and_reexec_handle_hyphen_prefixed_paths() {
    let built = krait_cli::chameleon::build_chameleon_rescue_args(
        "en",
        true,
        Some(Path::new("-hyphen-target")),
        false,
        false,
        false,
        Some(Path::new("-hyphen-data")),
        Some("-custom-ep"),
    );
    assert!(built.contains(&"--target=-hyphen-target".to_string()));
    assert!(built.contains(&"--data-dir=-hyphen-data".to_string()));
    assert!(built.contains(&"--endpoint=-custom-ep".to_string()));
    assert!(built.contains(&"--lang=en".to_string()));

    // End-to-end chameleon re-exec with a real hyphen-prefixed directory name.
    let base = test_tempdir();
    let hyphen_target = base.path().join("-hyphen-dir");
    let hyphen_data = base.path().join("-hyphen-data");
    let chameleon_tmp = test_tempdir();
    fs::create_dir_all(&hyphen_target).expect("create -hyphen-dir");
    fs::create_dir_all(&hyphen_data).expect("create -hyphen-data");

    let fixture = hyphen_target.join("miner-cfg.json");
    fs::write(
        &fixture,
        r#"{
            "randomx": { "mode": "auto" },
            "pools": [{ "url": "stratum+tcp://pool.example.invalid:3333", "user": "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A", "pass": "x" }],
            "donate-level": 1
        }"#,
    )
    .expect("write fixture");

    let bin = env!("CARGO_BIN_EXE_krait");
    let out = Command::new(bin)
        .current_dir(base.path())
        .env("TMP", chameleon_tmp.path())
        .env("TEMP", chameleon_tmp.path())
        .env("TMPDIR", chameleon_tmp.path())
        .args([
            "rescue",
            "--chameleon",
            "--target=-hyphen-dir",
            "--data-dir=-hyphen-data",
            "--json",
        ])
        .output()
        .expect("run krait rescue --chameleon with hyphen-prefixed paths");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(
        parsed.get("chameleon_active").and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        parsed
            .get("file_scan")
            .and_then(|s| s.get("findings"))
            .and_then(Value::as_array)
            .is_some_and(|rows| !rows.is_empty()),
        "expected finding inside -hyphen-dir: {parsed}"
    );
    let leftover: Vec<_> = fs::read_dir(chameleon_tmp.path())
        .expect("read chameleon_tmp")
        .flatten()
        .collect();
    assert!(leftover.is_empty(), "zero leftover chameleon temp dirs");
}

#[test]
fn test_chameleon_ram_elevation_selects_ipc_when_live_and_returns_none_when_offline() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
    use krait_common::guard::{DaemonMode, DaemonStatus, SmartProfile};
    use krait_ipc::protocol::{IpcRequest, IpcResponse};
    use krait_ipc::server::{IpcHandler, IpcServer};
    use krait_ipc::transport::default_ipc_endpoint;

    struct LiveDaemonHandler {
        endpoint: String,
    }

    impl IpcHandler for LiveDaemonHandler {
        fn handle(&self, req: IpcRequest) -> IpcResponse {
            match req {
                IpcRequest::Ping => IpcResponse::Pong {
                    status: DaemonStatus {
                        mode: DaemonMode::SystemService,
                        running: true,
                        service_installed: true,
                        pid: Some(std::process::id()),
                        profile: SmartProfile::Standard,
                        ipc_endpoint: self.endpoint.clone(),
                        uptime_secs: 10,
                    },
                },
                IpcRequest::RunElevated { .. } => IpcResponse::Elevated {
                    response: ElevatedResponse::ProcessMemoryMatches {
                        matches: Vec::new(),
                        scanned_bytes: 4096,
                        regions_scanned: 1,
                    },
                },
                IpcRequest::Shutdown => IpcResponse::Ack,
                _ => IpcResponse::Ack,
            }
        }
    }

    let offline_dir = test_tempdir();
    let offline_ep = default_ipc_endpoint(offline_dir.path());
    assert!(
        krait_cli::elevation::select_chameleon_ram_elevation(std::slice::from_ref(&offline_ep))
            .is_none(),
        "offline kraitd must return None instead of attempting sibling krait-elevate lookup"
    );

    let live_dir = test_tempdir();
    let live_ep = default_ipc_endpoint(live_dir.path());
    let server = IpcServer::bind(&live_ep).expect("bind live mock daemon");
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let handler = Arc::new(LiveDaemonHandler {
        endpoint: live_ep.clone(),
    });
    let handle = thread::spawn(move || {
        server
            .serve_until_shutdown(handler, shutdown_clone)
            .expect("serve live mock daemon")
    });

    let launcher =
        krait_cli::elevation::select_chameleon_ram_elevation(&[offline_ep, live_ep.clone()])
            .expect("live kraitd on second endpoint must return IPC-only elevation launcher");

    let resp = launcher
        .run_elevated(&ElevatedRequest::ScanProcessMemory {
            pid: 1234,
            name: "sample.exe".to_string(),
            max_region_bytes: 4096,
            max_total_bytes: 8192,
        })
        .expect("chameleon IPC elevation must dispatch to live kraitd");
    assert!(matches!(
        resp,
        ElevatedResponse::ProcessMemoryMatches {
            scanned_bytes: 4096,
            regions_scanned: 1,
            ..
        }
    ));

    shutdown.store(true, Ordering::SeqCst);
    let _ = krait_ipc::client::IpcClient::new(live_ep).call(&IpcRequest::Shutdown);
    handle.join().expect("join mock daemon");
}

#[test]
fn test_cli_netwatch_audit_network_privacy_and_leftovers_json() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use krait_common::guard::TamperSeverity;
    use krait_common::i18n::LocalizedText;
    use krait_common::privacy::{
        ConnectionProtocol, ConnectionState, NetworkAuditFinding, NetworkAuditKind,
        NetworkConnection, NetworkRiskKind,
    };
    use krait_ipc::protocol::{IpcRequest, IpcResponse};
    use krait_ipc::server::{IpcHandler, IpcServer};
    use krait_ipc::transport::default_ipc_endpoint;

    struct MockNetHandler;

    impl IpcHandler for MockNetHandler {
        fn handle(&self, req: IpcRequest) -> IpcResponse {
            match req {
                IpcRequest::ListConnections => IpcResponse::Connections {
                    connections: vec![NetworkConnection {
                        pid: 4321,
                        process_name: "mock-miner".to_string(),
                        exe_path: None,
                        protocol: ConnectionProtocol::Tcp,
                        local_addr: "192.168.1.20".to_string(),
                        local_port: 50001,
                        remote_addr: Some("198.51.100.77".to_string()),
                        remote_port: Some(3333),
                        state: ConnectionState::Established,
                        risk: Some(NetworkRiskKind::MiningPoolPort),
                        risk_summary: Some(
                            LocalizedText::new("netwatch.summary_mining_pool_port")
                                .with_param("process", "mock-miner")
                                .with_param("remote", "198.51.100.77")
                                .with_param("port", "3333"),
                        ),
                    }],
                },
                IpcRequest::AuditNetwork => IpcResponse::NetworkAudit {
                    findings: vec![NetworkAuditFinding {
                        id: "net_audit:mock:proxy".to_string(),
                        kind: NetworkAuditKind::SystemProxy,
                        severity: TamperSeverity::Warning,
                        target: "http://127.0.0.1:8888".to_string(),
                        summary: LocalizedText::new("net_audit.summary_system_proxy")
                            .with_param("proxy", "http://127.0.0.1:8888"),
                        technical_detail: "mock proxy".to_string(),
                    }],
                },
                IpcRequest::Shutdown => IpcResponse::Ack,
                _ => IpcResponse::Ack,
            }
        }
    }

    let data_dir = test_tempdir();
    let leftovers_root = test_tempdir();
    let orphan_dir = leftovers_root.path().join("SyntheticOrphanApp999");
    let orphan_file = orphan_dir.join("cache.bin");
    let protected_dir = leftovers_root.path().join("Microsoft");
    let protected_file = protected_dir.join("keep.bin");
    fs::create_dir_all(&orphan_dir).expect("create synthetic orphan dir");
    fs::create_dir_all(&protected_dir).expect("create protected vendor dir");
    fs::write(&orphan_file, vec![0x5Au8; 4096]).expect("write orphan payload");
    fs::write(&protected_file, vec![0xA5u8; 2048]).expect("write protected payload");

    let bin = env!("CARGO_BIN_EXE_krait");

    // 1. `krait netwatch --json` (local fallback when daemon is offline)
    let netwatch_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["netwatch", "--json"])
        .output()
        .expect("run krait netwatch --json");
    assert!(
        netwatch_out.status.success(),
        "netwatch stderr: {}",
        String::from_utf8_lossy(&netwatch_out.stderr)
    );
    let netwatch_json: Value =
        serde_json::from_slice(&netwatch_out.stdout).expect("valid netwatch JSON");
    assert_eq!(
        netwatch_json.get("source").and_then(Value::as_str),
        Some("local")
    );
    assert!(
        netwatch_json
            .get("connections")
            .and_then(Value::as_array)
            .is_some()
    );

    // 2. `krait audit --network --json` (local fallback when daemon is offline)
    let net_audit_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["audit", "--network", "--json"])
        .output()
        .expect("run krait audit --network --json");
    assert!(
        net_audit_out.status.success(),
        "audit --network stderr: {}",
        String::from_utf8_lossy(&net_audit_out.stderr)
    );
    let net_audit_json: Value =
        serde_json::from_slice(&net_audit_out.stdout).expect("valid audit --network JSON");
    assert_eq!(
        net_audit_json.get("source").and_then(Value::as_str),
        Some("local")
    );
    assert!(
        net_audit_json
            .get("findings")
            .and_then(Value::as_array)
            .is_some()
    );

    // 3. `krait audit --system --network --json` runs BOTH system and network audits
    let both_audit_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["audit", "--system", "--network", "--json"])
        .output()
        .expect("run krait audit --system --network --json");
    assert!(
        both_audit_out.status.success(),
        "audit --system --network stderr: {}",
        String::from_utf8_lossy(&both_audit_out.stderr)
    );
    let both_audit_json: Value =
        serde_json::from_slice(&both_audit_out.stdout).expect("valid combined audit JSON");
    assert!(
        both_audit_json
            .get("findings")
            .and_then(Value::as_array)
            .is_some()
    );
    assert!(
        both_audit_json
            .get("network_findings")
            .and_then(Value::as_array)
            .is_some()
    );

    // 4. Live IPC routing for `krait netwatch --endpoint` and `krait audit --network --endpoint`
    let ipc_dir = test_tempdir();
    let ipc_ep = default_ipc_endpoint(ipc_dir.path());
    let server = IpcServer::bind(&ipc_ep).expect("bind mock net IPC server");
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let server_handle = thread::spawn(move || {
        server
            .serve_until_shutdown(Arc::new(MockNetHandler), shutdown_clone)
            .expect("serve mock net IPC")
    });

    let ipc_nw_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["netwatch", "--endpoint", &ipc_ep, "--json"])
        .output()
        .expect("run krait netwatch via IPC");
    assert!(
        ipc_nw_out.status.success(),
        "netwatch IPC stderr: {}",
        String::from_utf8_lossy(&ipc_nw_out.stderr)
    );
    let ipc_nw_json: Value =
        serde_json::from_slice(&ipc_nw_out.stdout).expect("valid IPC netwatch JSON");
    assert_eq!(
        ipc_nw_json.get("source").and_then(Value::as_str),
        Some("daemon")
    );
    assert_eq!(
        ipc_nw_json
            .get("connections")
            .and_then(Value::as_array)
            .and_then(|rows| rows.first())
            .and_then(|c| c.get("process_name"))
            .and_then(Value::as_str),
        Some("mock-miner")
    );

    let ipc_audit_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["audit", "--network", "--endpoint", &ipc_ep, "--json"])
        .output()
        .expect("run krait audit --network via IPC");
    assert!(
        ipc_audit_out.status.success(),
        "audit --network IPC stderr: {}",
        String::from_utf8_lossy(&ipc_audit_out.stderr)
    );
    let ipc_audit_json: Value =
        serde_json::from_slice(&ipc_audit_out.stdout).expect("valid IPC audit --network JSON");
    assert_eq!(
        ipc_audit_json.get("source").and_then(Value::as_str),
        Some("daemon")
    );
    assert_eq!(
        ipc_audit_json
            .get("findings")
            .and_then(Value::as_array)
            .and_then(|rows| rows.first())
            .and_then(|f| f.get("kind"))
            .and_then(Value::as_str),
        Some("SystemProxy")
    );

    shutdown.store(true, Ordering::SeqCst);
    let _ = krait_ipc::client::IpcClient::new(ipc_ep).call(&IpcRequest::Shutdown);
    server_handle.join().expect("join mock net IPC server");

    // 5. `krait privacy --json`
    let privacy_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["privacy", "--json"])
        .output()
        .expect("run krait privacy --json");
    assert!(
        privacy_out.status.success(),
        "privacy stderr: {}",
        String::from_utf8_lossy(&privacy_out.stderr)
    );
    let privacy_json: Value =
        serde_json::from_slice(&privacy_out.stdout).expect("valid privacy JSON");
    assert!(
        privacy_json
            .get("media_usage")
            .and_then(Value::as_array)
            .is_some()
    );
    assert_eq!(
        privacy_json
            .get("settings")
            .and_then(|s| s.get("clipper_guard_enabled"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        privacy_json
            .get("settings")
            .and_then(|s| s.get("sensitive_folder_watch_enabled"))
            .and_then(Value::as_bool),
        Some(false)
    );

    // 6. `krait leftovers --root <synthetic-dir> --json` (strictly preview-only!)
    let leftovers_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["leftovers", "--root"])
        .arg(leftovers_root.path())
        .arg("--json")
        .output()
        .expect("run krait leftovers --root --json");
    assert!(
        leftovers_out.status.success(),
        "leftovers stderr: {}",
        String::from_utf8_lossy(&leftovers_out.stderr)
    );
    let leftovers_json: Value =
        serde_json::from_slice(&leftovers_out.stdout).expect("valid leftovers JSON");
    let orphaned = leftovers_json
        .get("orphaned_items")
        .and_then(Value::as_array)
        .expect("orphaned_items array");
    assert!(
        orphaned.iter().any(|item| {
            item.get("app_name").and_then(Value::as_str) == Some("SyntheticOrphanApp999")
                && item.get("size_bytes").and_then(Value::as_u64) == Some(4096)
        }),
        "expected SyntheticOrphanApp999 in orphaned_items: {leftovers_json}"
    );
    assert!(
        !orphaned
            .iter()
            .any(|item| item.get("app_name").and_then(Value::as_str) == Some("Microsoft")),
        "protected vendor directory Microsoft must never be reported as leftover"
    );
    // Zero files may ever be deleted by `krait leftovers`!
    assert!(
        orphan_file.is_file(),
        "krait leftovers must be strictly read-only preview (orphan file must remain)"
    );
    assert!(
        protected_file.is_file(),
        "krait leftovers must never touch protected files"
    );

    // 6b. `krait leftovers --app <unknown>` fails cleanly without deleting anything
    let bad_app_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["leftovers", "--root"])
        .arg(leftovers_root.path())
        .args([
            "--app",
            "__definitely_nonexistent_krait_app_xyz__",
            "--json",
        ])
        .output()
        .expect("run krait leftovers --app nonexistent");
    assert!(
        !bad_app_out.status.success(),
        "unknown --app name must fail cleanly"
    );

    // 6c. If host reports at least one installed app, `--app <display_name> --json` emits valid AppFootprintReport
    if let Some(first_app_name) = leftovers_json
        .get("installed_apps")
        .and_then(Value::as_array)
        .and_then(|apps| apps.first())
        .and_then(|app| app.get("display_name"))
        .and_then(Value::as_str)
    {
        let footprint_out = Command::new(bin)
            .env("KRAIT_DATA_DIR", data_dir.path())
            .args(["leftovers", "--root"])
            .arg(leftovers_root.path())
            .args(["--app", first_app_name, "--json"])
            .output()
            .expect("run krait leftovers --app <installed> --json");
        assert!(
            footprint_out.status.success(),
            "leftovers --app stderr: {}",
            String::from_utf8_lossy(&footprint_out.stderr)
        );
        let footprint_json: Value =
            serde_json::from_slice(&footprint_out.stdout).expect("valid footprint JSON");
        assert!(
            footprint_json
                .get("data_items")
                .and_then(Value::as_array)
                .is_some()
        );
        assert!(
            footprint_json
                .get("startup_entries")
                .and_then(Value::as_array)
                .is_some()
        );
    }

    // 6d. Verify `krait leftovers` respects `LocalStore` exclusions and `krait privacy` reads persisted settings
    {
        let store = krait_common::store::LocalStore::open(&data_dir.path().join("krait.db"))
            .expect("open test LocalStore");
        store
            .add_exclusion(&orphan_dir)
            .expect("add orphan dir exclusion");
        store
            .save_privacy_settings(&krait_common::privacy::PrivacySettings {
                clipper_guard_enabled: true,
                sensitive_folder_watch_enabled: false,
                watched_folders: Vec::new(),
            })
            .expect("save privacy settings");
    }

    let excluded_leftovers_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["leftovers", "--root"])
        .arg(leftovers_root.path())
        .arg("--json")
        .output()
        .expect("run krait leftovers with exclusion");
    assert!(excluded_leftovers_out.status.success());
    let excluded_json: Value =
        serde_json::from_slice(&excluded_leftovers_out.stdout).expect("valid excluded JSON");
    assert!(
        !excluded_json
            .get("orphaned_items")
            .and_then(Value::as_array)
            .expect("orphaned_items")
            .iter()
            .any(|item| {
                item.get("app_name").and_then(Value::as_str) == Some("SyntheticOrphanApp999")
            }),
        "excluded directory must be skipped by krait leftovers"
    );

    let persisted_privacy_out = Command::new(bin)
        .env("KRAIT_DATA_DIR", data_dir.path())
        .args(["privacy", "--json"])
        .output()
        .expect("run krait privacy after saving settings");
    assert!(persisted_privacy_out.status.success());
    let persisted_privacy_json: Value = serde_json::from_slice(&persisted_privacy_out.stdout)
        .expect("valid persisted privacy JSON");
    assert_eq!(
        persisted_privacy_json
            .get("settings")
            .and_then(|s| s.get("clipper_guard_enabled"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // 7. Localized human-readable output across all 4 locales (no raw keys leaked)
    for lang in ["en", "ru", "es", "zh-CN"] {
        let nw_h = Command::new(bin)
            .env("KRAIT_DATA_DIR", data_dir.path())
            .args(["--lang", lang, "netwatch"])
            .output()
            .expect("run localized netwatch");
        assert!(nw_h.status.success());
        let nw_txt = String::from_utf8_lossy(&nw_h.stdout);
        assert!(
            !nw_txt.contains("netwatch.title") && !nw_txt.contains("netwatch.offline_note"),
            "raw key leaked in netwatch for lang={lang}: {nw_txt}"
        );

        let na_h = Command::new(bin)
            .env("KRAIT_DATA_DIR", data_dir.path())
            .args(["--lang", lang, "audit", "--network"])
            .output()
            .expect("run localized audit --network");
        assert!(na_h.status.success());
        let na_txt = String::from_utf8_lossy(&na_h.stdout);
        assert!(
            !na_txt.contains("net_audit.title") && !na_txt.contains("net_audit.empty"),
            "raw key leaked in audit --network for lang={lang}: {na_txt}"
        );

        let pr_h = Command::new(bin)
            .env("KRAIT_DATA_DIR", data_dir.path())
            .args(["--lang", lang, "privacy"])
            .output()
            .expect("run localized privacy");
        assert!(pr_h.status.success());
        let pr_txt = String::from_utf8_lossy(&pr_h.stdout);
        assert!(
            !pr_txt.contains("privacy.title")
                && !pr_txt.contains("privacy.media_title")
                && !pr_txt.contains("clipper.title"),
            "raw key leaked in privacy for lang={lang}: {pr_txt}"
        );

        let lo_h = Command::new(bin)
            .env("KRAIT_DATA_DIR", data_dir.path())
            .args(["--lang", lang, "leftovers", "--root"])
            .arg(leftovers_root.path())
            .output()
            .expect("run localized leftovers");
        assert!(lo_h.status.success());
        let lo_txt = String::from_utf8_lossy(&lo_h.stdout);
        assert!(
            !lo_txt.contains("leftovers.title")
                && !lo_txt.contains("leftovers.orphaned_title")
                && !lo_txt.contains("leftovers.orphaned_summary"),
            "raw key leaked in leftovers for lang={lang}: {lo_txt}"
        );
    }
    assert!(
        orphan_file.is_file(),
        "localized leftovers preview runs must never delete files"
    );
}

#[test]
fn test_cli_daemon_stop_waits_for_daemon_ipc_exit() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use krait_ipc::client::IpcClient;
    use krait_ipc::protocol::{IpcRequest, IpcResponse};
    use krait_ipc::server::{IpcHandler, IpcServer};
    use krait_ipc::transport::default_ipc_endpoint;

    struct ShutdownRecordingHandler {
        shutdown_received: Arc<AtomicBool>,
    }

    impl IpcHandler for ShutdownRecordingHandler {
        fn handle(&self, req: IpcRequest) -> IpcResponse {
            if matches!(req, IpcRequest::Shutdown) {
                self.shutdown_received.store(true, Ordering::SeqCst);
            }
            IpcResponse::Ack
        }
    }

    let dir = test_tempdir();
    let endpoint = default_ipc_endpoint(dir.path());
    let server = IpcServer::bind(&endpoint).expect("bind mock daemon IPC server");
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_received = Arc::new(AtomicBool::new(false));
    let handler = Arc::new(ShutdownRecordingHandler {
        shutdown_received: Arc::clone(&shutdown_received),
    });
    let server_shutdown = Arc::clone(&shutdown);
    let handle = thread::spawn(move || {
        server
            .serve_until_shutdown(handler, server_shutdown)
            .expect("serve mock daemon IPC")
    });

    let bin = env!("CARGO_BIN_EXE_krait");
    let out = Command::new(bin)
        .env("KRAIT_DATA_DIR", dir.path())
        .args(["daemon", "stop", "--endpoint", &endpoint, "--json"])
        .output()
        .expect("run krait daemon stop --json");
    assert!(
        out.status.success(),
        "daemon stop stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid daemon stop JSON");
    assert_eq!(parsed.get("stopped").and_then(Value::as_bool), Some(true));
    assert!(
        shutdown_received.load(Ordering::SeqCst),
        "krait daemon stop must deliver IpcRequest::Shutdown"
    );
    assert!(
        IpcClient::new(endpoint.clone())
            .with_timeout(Duration::from_millis(200))
            .call(&IpcRequest::Ping)
            .is_err(),
        "daemon endpoint must be unreachable once krait daemon stop returns"
    );

    handle.join().expect("mock daemon server exited cleanly");

    // Rebinding the same endpoint immediately after `krait daemon stop` must succeed cleanly.
    let rebound = IpcServer::bind(&endpoint).expect("rebind endpoint after daemon stop");
    drop(rebound);
}
