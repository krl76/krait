use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use krait_common::models::{StartupEntry, StartupImpact, StartupOrigin, StartupScope};
use krait_common::privacy::{InstalledAppInfo, LeftoverKind};
use krait_common::security::SignatureStatus;
use krait_remediation::leftovers::{
    default_app_data_roots, inspect_app_footprint, is_protected_leftover_name,
    scan_orphaned_leftovers,
};
use tempfile::TempDir;

fn make_tempdir() -> TempDir {
    tempfile::Builder::new()
        .prefix("krait-leftovers-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|e| panic!("failed to create tempdir in CARGO_TARGET_TMPDIR: {e}"))
}

fn write_sized_file(path: &Path, size_bytes: u64) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    }
    let file = File::create(path).unwrap_or_else(|e| panic!("create failed: {e}"));
    file.set_len(size_bytes)
        .unwrap_or_else(|e| panic!("set_len failed: {e}"));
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

fn make_app(
    id: &str,
    display_name: &str,
    publisher: Option<&str>,
    install_location: Option<&str>,
    bundle_id: Option<&str>,
) -> InstalledAppInfo {
    InstalledAppInfo {
        id: id.to_owned(),
        display_name: display_name.to_owned(),
        publisher: publisher.map(ToOwned::to_owned),
        install_location: install_location.map(PathBuf::from),
        bundle_id: bundle_id.map(ToOwned::to_owned),
    }
}

fn make_startup(
    id: &str,
    name: &str,
    command: &str,
    executable_path: Option<&str>,
    source_location: &str,
) -> StartupEntry {
    StartupEntry {
        id: id.to_owned(),
        name: name.to_owned(),
        command: command.to_owned(),
        executable_path: executable_path.map(PathBuf::from),
        declared_publisher: None,
        verified_signature: false,
        signature_status: SignatureStatus::Unknown,
        origin: StartupOrigin::StandardInstallDir,
        impact: StartupImpact::Low,
        impact_is_estimate: true,
        scope: StartupScope::User,
        source_kind: "registry_run".to_owned(),
        source_location: source_location.to_owned(),
        enabled: true,
        requires_elevation: false,
    }
}

#[test]
fn test_scan_orphaned_leftovers_finds_removed_app_and_protects_installed_vendor_krait_and_symlinks()
{
    let tmp = make_tempdir();
    let data_root = tmp.path().join("AppData").join("Roaming");
    let outside = tmp.path().join("OutsideSensitive");
    fs::create_dir_all(&data_root).unwrap_or_else(|e| panic!("mkdir data_root failed: {e}"));
    fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside failed: {e}"));

    // Outside target that symlink/junction points to (must never be reported or sized).
    let outside_file = outside.join("secret.bin");
    write_sized_file(&outside_file, 20_000);

    // 1. Orphaned leftover folder with real files + a nested symlink/junction to outside.
    let removed_dir = data_root.join("RemovedAppPro");
    let removed_file_1 = removed_dir.join("state.db");
    let removed_file_2 = removed_dir.join("cache").join("chunk.bin");
    write_sized_file(&removed_file_1, 1_500);
    write_sized_file(&removed_file_2, 2_596);
    create_dir_link(&removed_dir.join("linked_outside"), &outside);

    // 2. Installed app folder (matches display_name).
    let installed_file = data_root.join("InstalledEditor").join("settings.json");
    write_bytes_file(&installed_file, b"{\"theme\":\"dark\"}");

    // 3. Protected Krait, vendor, and credential folders.
    let krait_file = data_root.join("Krait").join("config.json");
    let ms_file = data_root.join("Microsoft").join("Crypto").join("key.dat");
    let ssh_file = data_root.join(".ssh").join("id_ed25519");
    write_bytes_file(&krait_file, b"{}");
    write_bytes_file(&ms_file, b"protected");
    write_bytes_file(&ssh_file, b"private-key");

    // 4. Direct child symlink/junction inside data_root pointing to outside.
    create_dir_link(&data_root.join("LinkedOutsideApp"), &outside);

    let apps = vec![make_app(
        "app-installed-editor",
        "Installed Editor",
        Some("Editor Works LLC"),
        Some(r"C:\Program Files\InstalledEditor"),
        Some("com.editorworks.installededitor"),
    )];

    let report = scan_orphaned_leftovers(&apps, std::slice::from_ref(&data_root), &[])
        .unwrap_or_else(|e| panic!("scan_orphaned_leftovers failed: {e}"));

    assert_eq!(report.installed_apps, apps);
    assert_eq!(report.scanned_roots.len(), 1);
    assert_eq!(report.orphaned_items.len(), 1);

    let item = &report.orphaned_items[0];
    assert_eq!(item.app_name, "RemovedAppPro");
    assert_eq!(item.path, removed_dir);
    assert_eq!(item.kind, LeftoverKind::OrphanedAppData);
    assert!(item.orphaned);
    assert_eq!(item.size_bytes, 4_096);
    assert_eq!(report.total_orphaned_bytes, 4_096);
    assert_eq!(item.summary.key, "leftovers.orphaned_summary");
    assert_eq!(
        item.summary.params.get("name").map(String::as_str),
        Some("RemovedAppPro")
    );
    assert!(
        item.summary.params.contains_key("size"),
        "orphaned_summary must include size param"
    );

    // Strictly preview-only: verify zero files were deleted or mutated.
    assert!(removed_file_1.exists());
    assert!(removed_file_2.exists());
    assert!(installed_file.exists());
    assert!(krait_file.exists());
    assert!(ms_file.exists());
    assert!(ssh_file.exists());
    assert!(outside_file.exists());
}

#[test]
fn test_inspect_app_footprint_matches_data_dirs_and_startup_entries() {
    let tmp = make_tempdir();
    let roaming = tmp.path().join("Roaming");
    let caches = tmp.path().join("Caches");
    let outside = tmp.path().join("Outside");
    fs::create_dir_all(&roaming).unwrap_or_else(|e| panic!("mkdir roaming failed: {e}"));
    fs::create_dir_all(&caches).unwrap_or_else(|e| panic!("mkdir caches failed: {e}"));
    fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside failed: {e}"));
    write_sized_file(&outside.join("big.bin"), 99_000);

    // Matching data dir by display_name in Roaming.
    let roaming_match = roaming.join("FocusWriter");
    write_sized_file(&roaming_match.join("prefs.toml"), 1_500);

    // Matching cache dir by bundle_id in Caches.
    let cache_match = caches.join("com.acme.focuswriter");
    write_sized_file(&cache_match.join("index.cache"), 2_500);

    // Unrelated app folder and protected vendor folder.
    write_sized_file(&roaming.join("UnrelatedChat").join("db.bin"), 9_000);
    write_sized_file(&roaming.join("Microsoft").join("shared.bin"), 8_000);
    write_sized_file(&roaming.join("Krait").join("state.bin"), 3_000);

    // Symlink/junction named after the app must be skipped.
    create_dir_link(&caches.join("FocusWriter"), &outside);

    let app = make_app(
        "app-focuswriter",
        "FocusWriter",
        Some("Acme Labs Inc."),
        Some(r"C:\Apps\FocusWriter"),
        Some("com.acme.focuswriter"),
    );

    let startup_entries = vec![
        make_startup(
            "st-1",
            "FocusWriter QuickLaunch",
            r#""C:\Apps\FocusWriter\focuswriter.exe" --tray"#,
            Some(r"C:\Apps\FocusWriter\focuswriter.exe"),
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        make_startup(
            "st-2",
            "com.acme.focuswriter.helper",
            "/Applications/FocusWriter.app/Contents/MacOS/helper",
            None,
            "/Users/alice/Library/LaunchAgents/com.acme.focuswriter.plist",
        ),
        make_startup(
            "st-3",
            "UnrelatedChat",
            r#""C:\Apps\UnrelatedChat\chat.exe""#,
            Some(r"C:\Apps\UnrelatedChat\chat.exe"),
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        make_startup(
            "st-4",
            "Acme Labs Sync",
            r#""C:\Apps\AcmeSync\sync.exe""#,
            Some(r"C:\Apps\AcmeSync\sync.exe"),
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        ),
    ];

    let report = inspect_app_footprint(
        &app,
        &[roaming.clone(), caches.clone()],
        &startup_entries,
        &[],
    )
    .unwrap_or_else(|e| panic!("inspect_app_footprint failed: {e}"));

    assert_eq!(report.app, app);
    assert_eq!(report.total_bytes, 4_000);
    assert_eq!(report.data_items.len(), 2);

    // Sorted by size_bytes descending: cache_match (2500) then roaming_match (1500).
    assert_eq!(report.data_items[0].path, cache_match);
    assert_eq!(report.data_items[0].size_bytes, 2_500);
    assert_eq!(report.data_items[0].kind, LeftoverKind::AppCache);
    assert!(!report.data_items[0].orphaned);
    assert_eq!(
        report.data_items[0].summary.key,
        "leftovers.footprint_item_summary"
    );
    assert_eq!(
        report.data_items[0]
            .summary
            .params
            .get("app")
            .map(String::as_str),
        Some("FocusWriter")
    );
    assert!(report.data_items[0].summary.params.contains_key("size"));

    assert_eq!(report.data_items[1].path, roaming_match);
    assert_eq!(report.data_items[1].size_bytes, 1_500);
    assert_eq!(report.data_items[1].kind, LeftoverKind::AppConfig);
    assert!(!report.data_items[1].orphaned);

    let matched_ids: Vec<&str> = report
        .startup_entries
        .iter()
        .map(|entry| entry.id.as_str())
        .collect();
    assert_eq!(matched_ids, vec!["st-1", "st-2"]);

    // Exclusions must also be honored by inspect_app_footprint.
    let excluded_report = inspect_app_footprint(
        &app,
        &[roaming.clone(), caches.clone()],
        &startup_entries,
        std::slice::from_ref(&cache_match),
    )
    .unwrap_or_else(|e| panic!("inspect_app_footprint with exclusion failed: {e}"));
    assert_eq!(excluded_report.data_items.len(), 1);
    assert_eq!(excluded_report.data_items[0].path, roaming_match);
    assert_eq!(excluded_report.total_bytes, 1_500);

    // Inspecting a Microsoft app must NEVER return AppData\Roaming\Microsoft!
    let ms_app = make_app(
        "app-ms-notes",
        "Microsoft",
        Some("Microsoft Corporation"),
        Some(r"C:\Program Files\Microsoft"),
        Some("com.microsoft.notes"),
    );
    let ms_report = inspect_app_footprint(&ms_app, &[roaming.clone(), caches], &[], &[])
        .unwrap_or_else(|e| panic!("inspect_app_footprint for Microsoft app failed: {e}"));
    assert!(
        ms_report.data_items.is_empty(),
        "protected vendor dir Microsoft must never be suggested for deletion: {:?}",
        ms_report.data_items
    );

    // Verify preview-only: files untouched.
    assert!(roaming_match.join("prefs.toml").exists());
    assert!(cache_match.join("index.cache").exists());
}

#[test]
fn test_scan_orphaned_leftovers_respects_exclusions_symlink_root_publisher_and_short_tokens() {
    let tmp = make_tempdir();
    let real_root = tmp.path().join("RealRoot");
    let link_target = tmp.path().join("SymlinkTargetRoot");
    let symlink_root = tmp.path().join("SymlinkRoot");
    fs::create_dir_all(&real_root).unwrap_or_else(|e| panic!("mkdir real_root failed: {e}"));
    fs::create_dir_all(&link_target).unwrap_or_else(|e| panic!("mkdir link_target failed: {e}"));
    write_sized_file(&link_target.join("HiddenApp").join("a.bin"), 4_000);
    create_dir_link(&symlink_root, &link_target);

    // Orphaned items of different sizes to verify descending sort.
    let small_orphan = real_root.join("GopherStudio");
    let big_orphan = real_root.join("EditorPro");
    let excluded_orphan = real_root.join("UserKeptApp");
    // Protected by installed app publisher ("JetBrains s.r.o.") and install_location basename ("FancyBin").
    let publisher_dir = real_root.join("JetBrains");
    let install_basename_dir = real_root.join("FancyBin");

    write_sized_file(&small_orphan.join("a.bin"), 500);
    write_sized_file(&big_orphan.join("b.bin"), 3_000);
    write_sized_file(&excluded_orphan.join("c.bin"), 9_000);
    write_sized_file(&publisher_dir.join("idea.log"), 1_000);
    write_sized_file(&install_basename_dir.join("cfg.ini"), 1_000);

    let apps = vec![
        // Short app names ("Go", "Ed") must NOT false-match "GopherStudio" or "EditorPro".
        make_app("app-go", "Go", None, None, None),
        make_app("app-ed", "Ed", None, None, None),
        // Publisher and install_location basename matching.
        make_app(
            "app-rider",
            "Rider 2025.1",
            Some("JetBrains s.r.o."),
            Some(r"C:\Tools\Rider"),
            None,
        ),
        make_app(
            "app-fancy",
            "Super Display Title",
            None,
            Some(r"C:\Apps\FancyBin"),
            None,
        ),
    ];

    let report = scan_orphaned_leftovers(
        &apps,
        &[real_root.clone(), symlink_root.clone(), real_root.clone()],
        std::slice::from_ref(&excluded_orphan),
    )
    .unwrap_or_else(|e| panic!("scan_orphaned_leftovers failed: {e}"));

    // Deduplicated real_root only; symlink_root skipped with warning.
    assert_eq!(report.scanned_roots.len(), 1);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.key == "leftovers.warning_skipped_root"),
        "expected warning_skipped_root for symlinked data_root, got {:?}",
        report.warnings
    );

    // Only EditorPro (3000) and GopherStudio (500) in descending size order.
    let names: Vec<(&str, u64)> = report
        .orphaned_items
        .iter()
        .map(|i| (i.app_name.as_str(), i.size_bytes))
        .collect();
    assert_eq!(names, vec![("EditorPro", 3_000), ("GopherStudio", 500)]);
    assert_eq!(report.total_orphaned_bytes, 3_500);
}

#[test]
fn test_is_protected_leftover_name_denylist_coverage() {
    let protected = [
        "",
        "   ",
        "Microsoft",
        "WINDOWS",
        "Apple",
        "Google",
        "Mozilla",
        "Krait",
        "temp",
        "TMP",
        "Packages",
        "CrashDumps",
        "ssh",
        ".ssh",
        "gnupg",
        ".gnupg",
        "keyrings",
        "systemd",
        "dbus",
        "pulse",
        "pipewire",
        "fontconfig",
        "gtk-3.0",
        "gtk-4.0",
        "dconf",
        "gvfs",
        "gnome",
        "kde",
        "xfce4",
        "nvidia",
        "AMD",
        "Intel",
        "com.apple.Safari",
        "com.apple.finder",
        "org.freedesktop.portal",
        "Mozilla Firefox",
        "Google Chrome",
        "Microsoft Edge",
        "Brave",
        "Safari",
        "Programs",
        "Common",
        "Desktop",
        "Documents",
        "Downloads",
    ];
    for name in protected {
        assert!(
            is_protected_leftover_name(name),
            "expected '{name}' to be protected"
        );
    }

    let allowed = [
        "RemovedAppPro",
        "FocusWriter",
        "Obsidian",
        "Blender",
        "com.example.focuswriter",
    ];
    for name in allowed {
        assert!(
            !is_protected_leftover_name(name),
            "expected '{name}' NOT to be protected"
        );
    }
}

#[test]
fn test_bounded_directory_sizing_enforces_depth_limit() {
    let tmp = make_tempdir();
    let root = tmp.path().join("DataRoot");
    let app_dir = root.join("DeepOrphanApp");
    write_sized_file(&app_dir.join("top.bin"), 100);

    // Build nested subdirs d1..d8 (depth 1..8). Max depth is 6, so files at depth 6
    // are counted while files at depth 8 are beyond the bound.
    let mut cursor = app_dir.clone();
    for level in 1..=8 {
        cursor = cursor.join(format!("d{level}"));
        if level == 6 {
            write_sized_file(&cursor.join("at_limit.bin"), 200);
        } else if level == 8 {
            write_sized_file(&cursor.join("beyond_limit.bin"), 5_000);
        }
    }

    let report = scan_orphaned_leftovers(&[], std::slice::from_ref(&root), &[])
        .unwrap_or_else(|e| panic!("scan_orphaned_leftovers failed: {e}"));
    assert_eq!(report.orphaned_items.len(), 1);
    assert_eq!(report.orphaned_items[0].size_bytes, 300);
}

#[test]
fn test_default_app_data_roots_has_unique_non_empty_paths() {
    let roots = default_app_data_roots();
    let mut seen = HashSet::new();
    for root in &roots {
        assert!(!root.as_os_str().is_empty());
        let key = if cfg!(windows) {
            root.to_string_lossy().to_ascii_lowercase()
        } else {
            root.to_string_lossy().into_owned()
        };
        assert!(
            seen.insert(key),
            "duplicate default root: {}",
            root.display()
        );
    }
}
