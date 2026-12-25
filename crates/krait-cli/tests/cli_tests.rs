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
    tempfile::Builder::new()
        .prefix("krait-cli-test-")
        .tempdir_in(base)
        .expect("create tempdir in CARGO_TARGET_TMPDIR")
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
