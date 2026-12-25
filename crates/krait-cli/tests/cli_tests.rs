use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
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
