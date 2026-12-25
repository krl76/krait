use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use krait_common::error::KraitError;
use krait_common::models::{CleanupActionMode, StaleCategory};
use krait_platform::mock::MockPlatform;
use krait_remediation::delete::execute_user_file_cleanup;
use krait_remediation::disk::{DiskScanOptions, scan_disk_and_stale};
use krait_remediation::duplicates::{DuplicateOptions, find_exact_duplicates};
use tempfile::TempDir;

/// Creates temporary directories inside `CARGO_TARGET_TMPDIR` so tests remain
/// under `<workspace>/target/tmp` on macOS (avoiding `/var/folders/...`, which
/// `validate_cleanable_path` intentionally rejects).
fn cleanable_tempdir() -> TempDir {
    let base = env!("CARGO_TARGET_TMPDIR");
    fs::create_dir_all(base).unwrap_or_else(|e| panic!("create CARGO_TARGET_TMPDIR failed: {e}"));
    tempfile::Builder::new()
        .prefix("krait-remediation-")
        .tempdir_in(base)
        .unwrap_or_else(|e| panic!("tempdir_in failed: {e}"))
}

fn days_ago_time(days: u64) -> SystemTime {
    let now = SystemTime::now();
    now.checked_sub(Duration::from_secs(days.saturating_mul(86_400)))
        .unwrap_or(UNIX_EPOCH)
}

fn write_sized_file_with_mtime(path: &Path, size_bytes: u64, mtime: SystemTime) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    }
    let file = File::create(path).unwrap_or_else(|e| panic!("create failed: {e}"));
    file.set_len(size_bytes)
        .unwrap_or_else(|e| panic!("set_len failed: {e}"));
    file.set_modified(mtime)
        .unwrap_or_else(|e| panic!("set_modified failed: {e}"));
}

fn write_bytes_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    }
    let mut file = File::create(path).unwrap_or_else(|e| panic!("create failed: {e}"));
    file.write_all(content)
        .unwrap_or_else(|e| panic!("write failed: {e}"));
}

#[cfg(windows)]
fn create_dir_link(link: &Path, target: &Path) {
    let output = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap_or_else(|e| panic!("mklink failed to spawn: {e}"));
    assert!(
        output.status.success(),
        "mklink /J failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
fn create_dir_link(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap_or_else(|e| panic!("symlink failed: {e}"));
}

#[test]
fn test_stale_categorization_uses_mtime_for_installers_large_and_abandoned_builds() {
    let tmp = cleanable_tempdir();
    let root = tmp.path();

    let ft_today = days_ago_time(0);
    let ft_45d = days_ago_time(45);
    let ft_90d = days_ago_time(90);
    let ft_120d = days_ago_time(120);

    // 1. Old installers / archives in Downloads (45 days old).
    let downloads = root.join("Downloads");
    let old_exe = downloads.join("setup.exe");
    let old_dmg = downloads.join("app.dmg");
    let old_zip = downloads.join("bundle.zip");
    let fresh_zip = downloads.join("recent.zip");
    write_sized_file_with_mtime(&old_exe, 4096, ft_45d);
    write_sized_file_with_mtime(&old_dmg, 8192, ft_45d);
    write_sized_file_with_mtime(&old_zip, 2048, ft_45d);
    write_sized_file_with_mtime(&fresh_zip, 2048, ft_today);

    // Also a large old archive in Downloads: must be classified ONLY as OldInstallerOrArchive.
    let large_old_iso = downloads.join("linux.iso");
    write_sized_file_with_mtime(&large_old_iso, 32 * 1024, ft_120d);

    // 2. Large untouched file outside Downloads (120 days old).
    let large_video = root.join("Videos").join("recording.mkv");
    write_sized_file_with_mtime(&large_video, 32 * 1024, ft_120d);

    // Recent large file must NOT be flagged.
    let fresh_large = root.join("Videos").join("today.mkv");
    write_sized_file_with_mtime(&fresh_large, 32 * 1024, ft_today);

    // 3. Inactive project (all source files 90 days old) -> node_modules & target flagged.
    let old_proj = root.join("projects").join("inactive");
    write_sized_file_with_mtime(&old_proj.join("src").join("main.rs"), 512, ft_90d);
    write_sized_file_with_mtime(&old_proj.join("Cargo.toml"), 256, ft_90d);
    let old_node_modules = old_proj.join("node_modules");
    let old_nm_big = old_node_modules.join("pkg").join("index.js");
    write_sized_file_with_mtime(&old_nm_big, 40 * 1024, ft_90d);
    let old_target = old_proj.join("target");
    let old_target_big = old_target.join("debug").join("app.bin");
    write_sized_file_with_mtime(&old_target_big, 48 * 1024, ft_90d);

    // Nested build dir inside abandoned node_modules must NOT be double-flagged.
    write_sized_file_with_mtime(
        &old_node_modules.join("pkg").join("dist").join("out.js"),
        1024,
        ft_90d,
    );

    // 4. Active project (one .rs file modified today) -> build dirs NOT flagged.
    let active_proj = root.join("projects").join("active");
    write_sized_file_with_mtime(&active_proj.join("src").join("lib.rs"), 512, ft_today);
    write_sized_file_with_mtime(
        &active_proj
            .join("node_modules")
            .join("dep")
            .join("index.js"),
        40 * 1024,
        ft_90d,
    );
    write_sized_file_with_mtime(
        &active_proj.join("target").join("debug").join("app.bin"),
        48 * 1024,
        ft_90d,
    );

    // Escape junction inside root pointing outside must NOT be traversed.
    let outside = cleanable_tempdir();
    let outside_large = outside.path().join("outside_huge.bin");
    write_sized_file_with_mtime(&outside_large, 64 * 1024, ft_120d);
    let escape_link = root.join("outside_link");
    create_dir_link(&escape_link, outside.path());

    let opts = DiskScanOptions {
        stale_days_threshold: 30,
        large_file_min_bytes: 16 * 1024,
        abandoned_build_days: 60,
        max_tree_depth: 3,
        max_children_per_node: 20,
        ..DiskScanOptions::default()
    };
    let cancel = AtomicBool::new(false);
    let report = scan_disk_and_stale(&[root.to_path_buf()], &opts, &cancel, |_, _| {})
        .unwrap_or_else(|e| panic!("scan failed: {e}"));

    assert!(!report.cancelled);
    assert!(report.total_scanned_files > 0);
    assert!(report.total_scanned_bytes > 0);

    // Check installers/archives.
    for installer in [&old_exe, &old_dmg, &old_zip, &large_old_iso] {
        let matches: Vec<_> = report
            .stale_items
            .iter()
            .filter(|i| i.path == *installer)
            .collect();
        assert_eq!(matches.len(), 1, "expected 1 entry for {installer:?}");
        assert_eq!(matches[0].category, StaleCategory::OldInstallerOrArchive);
        assert!(!matches[0].is_dir);
    }
    assert!(
        !report.stale_items.iter().any(|i| i.path == fresh_zip),
        "recent zip must not be flagged"
    );

    // Check large untouched.
    let large_item = report
        .stale_items
        .iter()
        .find(|i| i.path == large_video)
        .unwrap_or_else(|| panic!("large_video missing from stale_items"));
    assert_eq!(large_item.category, StaleCategory::LargeUntouched);
    assert!(!report.stale_items.iter().any(|i| i.path == fresh_large));
    assert!(!report.stale_items.iter().any(|i| i.path == outside_large));

    // Files inside abandoned build dirs must NOT be double-counted as LargeUntouched.
    assert!(!report.stale_items.iter().any(|i| i.path == old_nm_big));
    assert!(!report.stale_items.iter().any(|i| i.path == old_target_big));

    // Check abandoned build dirs.
    for build_dir in [&old_node_modules, &old_target] {
        let item = report
            .stale_items
            .iter()
            .find(|i| i.path == *build_dir)
            .unwrap_or_else(|| panic!("expected abandoned build dir {build_dir:?}"));
        assert_eq!(item.category, StaleCategory::AbandonedBuildDir);
        assert!(item.is_dir);
    }
    assert!(
        !report
            .stale_items
            .iter()
            .any(|i| i.path == old_node_modules.join("pkg").join("dist")),
        "nested dist inside node_modules must not be flagged separately"
    );
    assert!(
        !report
            .stale_items
            .iter()
            .any(|i| i.path.starts_with(&active_proj)),
        "active project build dirs must not be flagged"
    );

    let _ = fs::remove_dir(&escape_link);
}

#[test]
fn test_three_stage_duplicate_finder_ignores_hardlinks_and_symlinks() {
    let tmp = cleanable_tempdir();
    let root = tmp.path().join("scan");
    let external = tmp.path().join("external");
    fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir root failed: {e}"));
    fs::create_dir_all(&external).unwrap_or_else(|e| panic!("mkdir external failed: {e}"));

    let two_mb = 2 * 1024 * 1024;
    let mut base = vec![0x41u8; two_mb];
    // Give middle bytes a distinct pattern.
    for (idx, byte) in base.iter_mut().enumerate().take(two_mb - 4096).skip(4096) {
        *byte = (idx % 251) as u8;
    }

    let copy1 = root.join("copy1.bin");
    let copy2 = root.join("nested").join("copy2.bin");
    write_bytes_file(&copy1, &base);
    write_bytes_file(&copy2, &base);

    // Give copy1 an older mtime so sorting is deterministic.
    File::options()
        .write(true)
        .open(&copy1)
        .unwrap_or_else(|e| panic!("open copy1 failed: {e}"))
        .set_modified(days_ago_time(10))
        .unwrap_or_else(|e| panic!("set mtime copy1 failed: {e}"));
    File::options()
        .write(true)
        .open(&copy2)
        .unwrap_or_else(|e| panic!("open copy2 failed: {e}"))
        .set_modified(days_ago_time(2))
        .unwrap_or_else(|e| panic!("set mtime copy2 failed: {e}"));

    // Third 2 MB file: identical first 4 KiB and last 4 KiB, different middle bytes.
    let mut decoy = base.clone();
    let mid = two_mb / 2;
    decoy[mid] ^= 0xFF;
    decoy[mid + 1] ^= 0xAA;
    let decoy_path = root.join("decoy.bin");
    write_bytes_file(&decoy_path, &decoy);

    // Hardlink pointing to copy1 (must collapse to 1 physical file!).
    let hardlink_path = root.join("copy1_hardlink.bin");
    fs::hard_link(&copy1, &hardlink_path).unwrap_or_else(|e| panic!("hard_link failed: {e}"));

    // Put a copy in external/ and link it into root/ via symlink/junction (must not be traversed!).
    let external_copy = external.join("copy1_ext.bin");
    write_bytes_file(&external_copy, &base);
    let link_dir = root.join("linked_ext");
    create_dir_link(&link_dir, &external);

    #[cfg(unix)]
    {
        let symlink_file = root.join("copy1_symlink.bin");
        std::os::unix::fs::symlink(&copy1, &symlink_file)
            .unwrap_or_else(|e| panic!("symlink failed: {e}"));
    }

    let opts = DuplicateOptions {
        min_bytes: 1024 * 1024,
        ..DuplicateOptions::default()
    };
    let cancel = AtomicBool::new(false);
    let groups = find_exact_duplicates(std::slice::from_ref(&root), &opts, &cancel, |_, _| {})
        .unwrap_or_else(|e| panic!("find_exact_duplicates failed: {e}"));

    assert_eq!(
        groups.len(),
        1,
        "expected exactly 1 duplicate group: {groups:?}"
    );
    let group = &groups[0];
    assert_eq!(group.size_bytes, two_mb as u64);
    assert_eq!(
        group.files.len(),
        2,
        "expected only copy1 and copy2: {group:?}"
    );
    assert_eq!(group.files[0].path, copy1);
    assert_eq!(group.files[1].path, copy2);
    assert_eq!(group.hash.len(), 64, "expected full BLAKE3 hex hash");

    let _ = fs::remove_dir(&link_dir);
}

#[test]
fn test_execute_user_file_cleanup_trash_vs_permanent_and_protected_refusal() {
    let tmp = cleanable_tempdir();
    let trash_file = tmp.path().join("to_trash.bin");
    write_bytes_file(&trash_file, &vec![7u8; 4096]);

    let mock_trash = MockPlatform::new();
    let trash_summary = execute_user_file_cleanup(
        std::slice::from_ref(&trash_file),
        CleanupActionMode::Trash,
        &mock_trash,
        &[],
    )
    .unwrap_or_else(|e| panic!("trash cleanup failed: {e}"));

    assert_eq!(trash_summary.removed_count, 1);
    assert_eq!(trash_summary.moved_to_trash_bytes, 4096);
    assert_eq!(trash_summary.freed_bytes, 0);
    assert_eq!(
        mock_trash.snapshot().trashed_paths,
        vec![trash_file.clone()]
    );

    // Permanent deletion of a file + directory containing a nested junction/symlink.
    let perm_file = tmp.path().join("perm.bin");
    write_bytes_file(&perm_file, &vec![3u8; 2048]);

    let sentinel_dir = cleanable_tempdir();
    let sentinel_file = sentinel_dir.path().join("do_not_touch.txt");
    write_bytes_file(&sentinel_file, b"KEEP_ME");

    let perm_dir = tmp.path().join("perm_dir");
    let nested_file = perm_dir.join("sub").join("inner.bin");
    write_bytes_file(&nested_file, &vec![9u8; 1024]);
    let nested_link = perm_dir.join("escape_link");
    create_dir_link(&nested_link, sentinel_dir.path());

    let perm_summary = execute_user_file_cleanup(
        &[perm_file.clone(), perm_dir.clone()],
        CleanupActionMode::Permanent,
        &mock_trash,
        &[],
    )
    .unwrap_or_else(|e| panic!("permanent cleanup failed: {e}"));

    assert_eq!(perm_summary.freed_bytes, 3072);
    assert_eq!(perm_summary.moved_to_trash_bytes, 0);
    assert!(perm_summary.removed_count >= 2);
    assert!(perm_summary.skipped_count >= 1);
    assert!(!perm_file.exists());
    assert!(!nested_file.exists());
    assert!(
        sentinel_file.exists(),
        "junction target must never be deleted"
    );

    // Protected path in batch must fail with SafetyViolation BEFORE touching earlier valid paths.
    let innocent_file = tmp.path().join("innocent.txt");
    write_bytes_file(&innocent_file, b"SAFE");

    let protected_path = if cfg!(windows) {
        PathBuf::from(r"C:\Windows\System32")
    } else {
        PathBuf::from("/etc/passwd")
    };
    let err = execute_user_file_cleanup(
        &[innocent_file.clone(), protected_path],
        CleanupActionMode::Permanent,
        &mock_trash,
        &[],
    )
    .expect_err("protected path must return SafetyViolation");

    assert!(
        matches!(err, KraitError::SafetyViolation { .. }),
        "expected SafetyViolation, got {err:?}"
    );
    assert!(
        innocent_file.exists(),
        "earlier valid path must not be touched when batch contains protected path"
    );

    let _ = fs::remove_dir(&nested_link);
}

#[test]
fn test_disk_scan_respects_cancellation_token() {
    let tmp = cleanable_tempdir();
    for i in 0..20 {
        write_bytes_file(&tmp.path().join(format!("file_{i}.bin")), b"hello");
    }

    let cancel = AtomicBool::new(true);
    let report = scan_disk_and_stale(
        &[tmp.path().to_path_buf()],
        &DiskScanOptions::default(),
        &cancel,
        |_, _| {},
    )
    .unwrap_or_else(|e| panic!("cancelled scan failed: {e}"));

    assert!(report.cancelled);
    assert_eq!(report.total_scanned_files, 0);
    assert!(report.stale_items.is_empty());
}

#[test]
fn test_ancestor_link_to_protected_root_rejected_across_all_modules() {
    let target_parent = cleanable_tempdir();
    let host_dir = cleanable_tempdir();

    let real_ssh_dir = target_parent.path().join(".ssh").join("sub");
    let secret = real_ssh_dir.join("id_ed25519");
    write_bytes_file(&secret, b"SECRET_SENTINEL");

    let alias = host_dir.path().join("alias");
    create_dir_link(&alias, &target_parent.path().join(".ssh"));
    let aliased_root = alias.join("sub");

    let cancel = AtomicBool::new(false);
    let disk_err = scan_disk_and_stale(
        std::slice::from_ref(&aliased_root),
        &DiskScanOptions::default(),
        &cancel,
        |_, _| {},
    )
    .expect_err("disk scan must reject canonical .ssh root");
    assert!(matches!(disk_err, KraitError::SafetyViolation { .. }));

    let dup_err = find_exact_duplicates(
        std::slice::from_ref(&aliased_root),
        &DuplicateOptions::default(),
        &cancel,
        |_, _| {},
    )
    .expect_err("duplicate scan must reject canonical .ssh root");
    assert!(matches!(dup_err, KraitError::SafetyViolation { .. }));

    let mock_trash = MockPlatform::new();
    let del_err = execute_user_file_cleanup(
        &[aliased_root.join("id_ed25519")],
        CleanupActionMode::Permanent,
        &mock_trash,
        &[],
    )
    .expect_err("delete must reject canonical .ssh target");
    assert!(matches!(del_err, KraitError::SafetyViolation { .. }));
    assert!(secret.exists());

    let _ = fs::remove_dir(&alias);
}

#[test]
fn test_permanent_delete_respects_protected_extra_child_and_locked_file() {
    let tmp = cleanable_tempdir();
    let dir = tmp.path().join("batch_dir");
    let deletable = dir.join("ok.bin");
    let protected_child = dir.join("keep").join("important.bin");
    write_bytes_file(&deletable, &vec![1u8; 1024]);
    write_bytes_file(&protected_child, b"IMPORTANT");

    #[cfg(windows)]
    let locked_handle = {
        use std::os::windows::fs::OpenOptionsExt;

        let locked = dir.join("locked.bin");
        write_bytes_file(&locked, &vec![2u8; 512]);
        let handle = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked)
            .unwrap_or_else(|e| panic!("exclusive open failed: {e}"));
        (locked, handle)
    };

    let mock_trash = MockPlatform::new();
    let trash_err = execute_user_file_cleanup(
        std::slice::from_ref(&dir),
        CleanupActionMode::Trash,
        &mock_trash,
        &[dir.join("keep")],
    )
    .expect_err("trash mode must refuse directory containing protected_extra child");
    assert!(matches!(trash_err, KraitError::SafetyViolation { .. }));
    assert!(deletable.exists());

    let summary = execute_user_file_cleanup(
        std::slice::from_ref(&dir),
        CleanupActionMode::Permanent,
        &mock_trash,
        &[dir.join("keep")],
    )
    .unwrap_or_else(|e| panic!("permanent cleanup failed: {e}"));

    assert!(!deletable.exists());
    assert!(protected_child.exists());
    assert_eq!(summary.freed_bytes, 1024);
    assert_eq!(summary.removed_count, 1);
    assert!(summary.skipped_count >= 1);
    assert!(
        summary
            .skipped_reasons
            .iter()
            .any(|r| r.key == "cleanup.skipped_protected")
    );

    #[cfg(windows)]
    {
        assert!(locked_handle.0.exists());
        assert!(
            summary
                .skipped_reasons
                .iter()
                .any(|r| r.key == "cleanup.skipped_locked")
        );
        drop(locked_handle.1);
    }
}

#[test]
fn test_disk_tree_keeps_true_totals_when_truncated() {
    let tmp = cleanable_tempdir();
    for i in 0..5 {
        write_bytes_file(&tmp.path().join(format!("f{i}.bin")), &vec![0u8; 1000]);
    }
    write_bytes_file(
        &tmp.path().join("d1").join("d2").join("deep.bin"),
        &vec![0u8; 2500],
    );

    let opts = DiskScanOptions {
        max_tree_depth: 1,
        max_children_per_node: 2,
        ..DiskScanOptions::default()
    };
    let cancel = AtomicBool::new(false);
    let report = scan_disk_and_stale(&[tmp.path().to_path_buf()], &opts, &cancel, |_, _| {})
        .unwrap_or_else(|e| panic!("scan failed: {e}"));

    assert_eq!(report.total_scanned_files, 6);
    assert_eq!(report.total_scanned_bytes, 7500);
    assert_eq!(report.root_tree.total_bytes, 7500);
    assert_eq!(report.root_tree.file_count, 6);
    assert_eq!(report.root_tree.children.len(), 2);
}

#[test]
fn test_protected_extra_child_excluded_from_disk_stale_and_duplicates() {
    let tmp = cleanable_tempdir();
    let root = tmp.path();
    let vault = root.join("vault");
    let public = root.join("public");

    let ft_120d = days_ago_time(120);
    let vault_stale = vault.join("archive.mkv");
    let public_stale = public.join("movie.mkv");
    write_sized_file_with_mtime(&vault_stale, 32 * 1024, ft_120d);
    write_sized_file_with_mtime(&public_stale, 32 * 1024, ft_120d);

    let dup_payload = vec![0x5Au8; 64 * 1024];
    let vault_dup = vault.join("dup.bin");
    let public_dup = public.join("dup.bin");
    write_bytes_file(&vault_dup, &dup_payload);
    write_bytes_file(&public_dup, &dup_payload);

    let cancel = AtomicBool::new(false);
    let disk_opts = DiskScanOptions {
        stale_days_threshold: 30,
        large_file_min_bytes: 16 * 1024,
        protected_extra: vec![vault.clone()],
        ..DiskScanOptions::default()
    };
    let report = scan_disk_and_stale(
        std::slice::from_ref(&root.to_path_buf()),
        &disk_opts,
        &cancel,
        |_, _| {},
    )
    .unwrap_or_else(|e| panic!("disk scan failed: {e}"));

    assert!(
        !report
            .stale_items
            .iter()
            .any(|i| i.path.starts_with(&vault)),
        "protected_extra subtree must not appear in stale_items: {:?}",
        report.stale_items
    );
    assert!(
        report.stale_items.iter().any(|i| i.path == public_stale),
        "non-protected stale file should still be discovered"
    );

    let dup_opts = DuplicateOptions {
        min_bytes: 16 * 1024,
        protected_extra: vec![vault.clone()],
        ..DuplicateOptions::default()
    };
    let groups = find_exact_duplicates(
        std::slice::from_ref(&root.to_path_buf()),
        &dup_opts,
        &cancel,
        |_, _| {},
    )
    .unwrap_or_else(|e| panic!("duplicate scan failed: {e}"));
    assert!(
        groups.is_empty(),
        "protected_extra file must not be paired as duplicate: {groups:?}"
    );
}

#[test]
fn test_trash_mode_refuses_directory_containing_credential_dir() {
    let tmp = cleanable_tempdir();
    let innocent = tmp.path().join("innocent.txt");
    write_bytes_file(&innocent, b"SAFE");

    let parent_with_ssh = tmp.path().join("home_like");
    let ssh_key = parent_with_ssh
        .join("nested")
        .join(".ssh")
        .join("id_ed25519");
    write_bytes_file(&ssh_key, b"PRIVATE_KEY_SENTINEL");

    let mock_trash = MockPlatform::new();
    let err = execute_user_file_cleanup(
        &[innocent.clone(), parent_with_ssh.clone()],
        CleanupActionMode::Trash,
        &mock_trash,
        &[],
    )
    .expect_err("trash mode must refuse directory containing .ssh");
    assert!(matches!(err, KraitError::SafetyViolation { .. }));
    assert!(innocent.exists());
    assert!(ssh_key.exists());
    assert!(mock_trash.snapshot().trashed_paths.is_empty());

    // Also verify protected_extra containing a credential segment is not silently dropped.
    let err_extra = execute_user_file_cleanup(
        std::slice::from_ref(&parent_with_ssh),
        CleanupActionMode::Trash,
        &mock_trash,
        &[parent_with_ssh.join("nested").join(".ssh")],
    )
    .expect_err("trash mode must refuse directory containing protected_extra .ssh");
    assert!(matches!(err_extra, KraitError::SafetyViolation { .. }));
    assert!(mock_trash.snapshot().trashed_paths.is_empty());
}
