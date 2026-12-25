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
        "google-chrome",
        "google-chrome-beta",
        "google-chrome-unstable",
        "com.google.Chrome",
        "com.google.Chrome.plist",
        "org.mozilla.firefox",
        "Microsoft Edge",
        "microsoft-edge",
        "com.microsoft.edgemac",
        "Brave",
        "brave-browser",
        "com.brave.browser",
        "Safari",
        "ByHost",
        "CloudDocs",
        "AddressBook",
        "Dock",
        "CrashReporter",
        "MobileSync",
        "FileProvider",
        "Knowledge",
        "SyncServices",
        "VirtualStore",
        "Low",
        "Publishers",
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

#[test]
fn test_preferences_plist_and_saved_application_state_supported_in_both_scanners() {
    let tmp = make_tempdir();
    let library = tmp.path().join("Library");
    let preferences = library.join("Preferences");
    let saved_state = library.join("Saved Application State");
    let app_support = library.join("Application Support");
    fs::create_dir_all(&preferences).unwrap_or_else(|e| panic!("mkdir preferences failed: {e}"));
    fs::create_dir_all(&saved_state).unwrap_or_else(|e| panic!("mkdir saved_state failed: {e}"));
    fs::create_dir_all(&app_support).unwrap_or_else(|e| panic!("mkdir app_support failed: {e}"));

    // Installed app preferences & saved state.
    let installed_plist = preferences.join("com.acme.focuswriter.plist");
    let installed_saved = saved_state.join("com.acme.focuswriter.savedState");
    write_sized_file(&installed_plist, 512);
    write_sized_file(&installed_saved.join("windows.plist"), 1_024);

    // Orphaned app preferences & saved state.
    let orphan_plist = preferences.join("com.acme.removedapp.plist");
    let orphan_saved = saved_state.join("com.acme.removedapp.savedState");
    write_sized_file(&orphan_plist, 640);
    write_sized_file(&orphan_saved.join("data.data"), 768);

    // Protected macOS ByHost dir and protected browser/Apple plists must NEVER be flagged.
    write_sized_file(&preferences.join("ByHost").join("global.plist"), 999);
    write_sized_file(&preferences.join("com.google.Chrome.plist"), 888);
    write_sized_file(&preferences.join("com.apple.finder.plist"), 777);

    // Non-plist regular files in Preferences and regular .plist files outside Preferences are ignored.
    write_sized_file(&preferences.join("readme.txt"), 333);
    write_sized_file(&app_support.join("com.acme.stray.plist"), 444);

    let focus_app = make_app(
        "app-focuswriter",
        "FocusWriter",
        Some("Acme Labs"),
        Some("/Applications/FocusWriter.app"),
        Some("com.acme.focuswriter"),
    );

    let roots = vec![preferences, saved_state, app_support];

    // 1. Orphan scan flags only removedapp plist + savedState.
    let orphan_report = scan_orphaned_leftovers(std::slice::from_ref(&focus_app), &roots, &[])
        .unwrap_or_else(|e| panic!("scan_orphaned_leftovers failed: {e}"));
    let orphan_paths: Vec<(&Path, u64)> = orphan_report
        .orphaned_items
        .iter()
        .map(|item| (item.path.as_path(), item.size_bytes))
        .collect();
    assert_eq!(
        orphan_paths,
        vec![(orphan_saved.as_path(), 768), (orphan_plist.as_path(), 640),]
    );
    assert_eq!(orphan_report.total_orphaned_bytes, 1_408);

    // 2. Footprint inspector finds focuswriter plist + savedState.
    let footprint = inspect_app_footprint(&focus_app, &roots, &[], &[])
        .unwrap_or_else(|e| panic!("inspect_app_footprint failed: {e}"));
    let footprint_paths: Vec<(&Path, u64, LeftoverKind)> = footprint
        .data_items
        .iter()
        .map(|item| (item.path.as_path(), item.size_bytes, item.kind))
        .collect();
    assert_eq!(
        footprint_paths,
        vec![
            (installed_saved.as_path(), 1_024, LeftoverKind::AppConfig),
            (installed_plist.as_path(), 512, LeftoverKind::AppConfig),
        ]
    );
    assert_eq!(footprint.total_bytes, 1_536);
}

#[test]
fn test_three_char_exact_keys_protect_vlc_obs_zed_without_prefix_false_matches() {
    let tmp = make_tempdir();
    let roaming = tmp.path().join("AppData").join("Roaming");
    fs::create_dir_all(&roaming).unwrap_or_else(|e| panic!("mkdir roaming failed: {e}"));

    // Protected by installed 3-char exact keys:
    write_sized_file(&roaming.join("vlc").join("vlcrc"), 1_000);
    write_sized_file(&roaming.join("obs").join("global.ini"), 1_000);
    write_sized_file(&roaming.join("Zed").join("settings.json"), 1_000);

    // Must still be flagged as orphaned (3-char keys must NOT prefix-match longer unrelated names):
    let orphan_zeditor = roaming.join("ZeditorPro");
    let orphan_obs_other = roaming.join("obs-unrelated");
    write_sized_file(&orphan_zeditor.join("a.bin"), 2_000);
    write_sized_file(&orphan_obs_other.join("b.bin"), 1_500);

    let apps = vec![
        make_app(
            "app-vlc",
            "VLC media player",
            Some("VideoLAN"),
            Some(r"C:\Program Files\VideoLAN\VLC"),
            Some("org.videolan.vlc"),
        ),
        make_app("app-obs", "OBS", None, None, None),
        make_app("app-zed", "Zed", None, None, None),
    ];

    let report = scan_orphaned_leftovers(&apps, std::slice::from_ref(&roaming), &[])
        .unwrap_or_else(|e| panic!("scan_orphaned_leftovers failed: {e}"));

    let names: Vec<&str> = report
        .orphaned_items
        .iter()
        .map(|item| item.app_name.as_str())
        .collect();
    assert_eq!(names, vec!["ZeditorPro", "obs-unrelated"]);
}

#[test]
fn test_inspect_app_footprint_does_not_suggest_sibling_edition_or_other_major_version() {
    let tmp = make_tempdir();
    let roaming = tmp.path().join("Roaming");
    fs::create_dir_all(&roaming).unwrap_or_else(|e| panic!("mkdir roaming failed: {e}"));

    let focus_dir = roaming.join("FocusWriter");
    let focus_pro_dir = roaming.join("FocusWriter Pro");
    let py311_dir = roaming.join("Python 3.11");
    let py312_dir = roaming.join("Python 3.12");

    write_sized_file(&focus_dir.join("prefs.ini"), 1_000);
    write_sized_file(&focus_pro_dir.join("pro.ini"), 2_000);
    write_sized_file(&py311_dir.join("pip.ini"), 3_000);
    write_sized_file(&py312_dir.join("pip.ini"), 4_000);

    let focus_app = make_app("app-focus", "FocusWriter", None, None, None);
    let focus_report = inspect_app_footprint(&focus_app, std::slice::from_ref(&roaming), &[], &[])
        .unwrap_or_else(|e| panic!("inspect_app_footprint FocusWriter failed: {e}"));
    let focus_paths: Vec<&Path> = focus_report
        .data_items
        .iter()
        .map(|i| i.path.as_path())
        .collect();
    assert_eq!(focus_paths, vec![focus_dir.as_path()]);

    let py311_app = make_app("app-py311", "Python 3.11", None, None, None);
    let py_report = inspect_app_footprint(&py311_app, std::slice::from_ref(&roaming), &[], &[])
        .unwrap_or_else(|e| panic!("inspect_app_footprint Python 3.11 failed: {e}"));
    let py_paths: Vec<&Path> = py_report
        .data_items
        .iter()
        .map(|i| i.path.as_path())
        .collect();
    assert_eq!(py_paths, vec![py311_dir.as_path()]);
}

#[test]
fn test_canonicalized_symlink_alias_exclusions_honored_by_both_scanners() {
    let tmp = make_tempdir();
    let real_root = tmp.path().join("RealDataRoot");
    let alias_root = tmp.path().join("AliasDataRoot");
    fs::create_dir_all(&real_root).unwrap_or_else(|e| panic!("mkdir real_root failed: {e}"));
    create_dir_link(&alias_root, &real_root);

    let kept_orphan = real_root.join("ExcludedViaAlias");
    let visible_orphan = real_root.join("VisibleOrphan");
    write_sized_file(&kept_orphan.join("data.bin"), 4_000);
    write_sized_file(&visible_orphan.join("data.bin"), 1_000);

    // Exclusion references the folder through the symlink/junction alias rather than real_root.
    let alias_exclusion = alias_root.join("ExcludedViaAlias");

    let orphan_report = scan_orphaned_leftovers(
        &[],
        std::slice::from_ref(&real_root),
        std::slice::from_ref(&alias_exclusion),
    )
    .unwrap_or_else(|e| panic!("scan_orphaned_leftovers failed: {e}"));
    assert_eq!(orphan_report.orphaned_items.len(), 1);
    assert_eq!(orphan_report.orphaned_items[0].path, visible_orphan);

    let app = make_app("app-alias", "ExcludedViaAlias", None, None, None);
    let footprint = inspect_app_footprint(
        &app,
        std::slice::from_ref(&real_root),
        &[],
        std::slice::from_ref(&alias_exclusion),
    )
    .unwrap_or_else(|e| panic!("inspect_app_footprint failed: {e}"));
    assert!(
        footprint.data_items.is_empty(),
        "exclusion supplied via symlink alias must still exclude canonical folder: {:?}",
        footprint.data_items
    );
}

#[test]
fn test_linux_applications_and_macos_non_apple_preferences_are_protected() {
    let must_protect = [
        "applications",
        "Applications",
        ".GlobalPreferences",
        ".GlobalPreferences.plist",
        ".GlobalPreferences_m.plist",
        "MobileMeAccounts",
        "MobileMeAccounts.plist",
        "loginwindow",
        "loginwindow.plist",
        "pbs",
        "pbs.plist",
        "ContextStoreAgent",
        "SystemPreferences",
        "SystemPreferences.plist",
        "Spotlight",
        "CallHistoryDB",
        "CallHistoryTransactions",
        "DifferentialPrivacy",
        "FaceTime",
        "Mail",
        "Messages",
        "Siri",
        "Translation",
    ];
    for name in must_protect {
        assert!(
            is_protected_leftover_name(name),
            "expected '{name}' to be protected by Clean Uninstaller denylist"
        );
    }

    let tmp = make_tempdir();
    let xdg_data = tmp.path().join(".local").join("share");
    let mac_prefs = tmp.path().join("Library").join("Preferences");
    let mac_support = tmp.path().join("Library").join("Application Support");
    fs::create_dir_all(&xdg_data).unwrap_or_else(|e| panic!("mkdir xdg_data failed: {e}"));
    fs::create_dir_all(&mac_prefs).unwrap_or_else(|e| panic!("mkdir mac_prefs failed: {e}"));
    fs::create_dir_all(&mac_support).unwrap_or_else(|e| panic!("mkdir mac_support failed: {e}"));

    // Protected Linux ~/.local/share/applications user shortcuts folder
    write_sized_file(&xdg_data.join("applications").join("mytool.desktop"), 512);

    // Protected macOS non-com.apple.* preferences & dot-prefixed preference files
    write_sized_file(&mac_prefs.join(".GlobalPreferences.plist"), 1_024);
    write_sized_file(&mac_prefs.join(".GlobalPreferences_m.plist"), 512);
    write_sized_file(&mac_prefs.join(".hidden-system.plist"), 256);
    write_sized_file(&mac_prefs.join("loginwindow.plist"), 512);
    write_sized_file(&mac_prefs.join("MobileMeAccounts.plist"), 512);
    write_sized_file(&mac_prefs.join("pbs.plist"), 256);

    // Protected macOS Application Support system databases
    write_sized_file(&mac_support.join("CallHistoryDB").join("store.db"), 2_048);
    write_sized_file(&mac_support.join("Spotlight").join("index.dat"), 1_024);

    // Genuine orphaned items that MUST still be reported
    let real_orphan_dir = xdg_data.join("RemovedLinuxApp");
    let real_orphan_plist = mac_prefs.join("com.example.removedtool.plist");
    write_sized_file(&real_orphan_dir.join("state.bin"), 4_096);
    write_sized_file(&real_orphan_plist, 768);

    let report = scan_orphaned_leftovers(&[], &[xdg_data, mac_prefs, mac_support], &[])
        .unwrap_or_else(|e| panic!("scan_orphaned_leftovers failed: {e}"));

    let flagged: Vec<&Path> = report
        .orphaned_items
        .iter()
        .map(|item| item.path.as_path())
        .collect();
    assert_eq!(
        flagged,
        vec![real_orphan_dir.as_path(), real_orphan_plist.as_path()]
    );
}

#[test]
fn test_run_app_does_not_match_registry_startup_entries_and_trailing_dot_roots_classify() {
    let tmp = make_tempdir();
    let preferences = tmp.path().join("Library").join("Preferences");
    let caches = tmp.path().join("Library").join("Caches");
    fs::create_dir_all(&preferences).unwrap_or_else(|e| panic!("mkdir preferences failed: {e}"));
    fs::create_dir_all(&caches).unwrap_or_else(|e| panic!("mkdir caches failed: {e}"));

    let orphan_plist = preferences.join("com.example.gone.plist");
    let app_plist = preferences.join("com.example.runonce.plist");
    let app_cache = caches.join("com.example.runonce");
    write_sized_file(&orphan_plist, 400);
    write_sized_file(&app_plist, 300);
    write_sized_file(&app_cache.join("data.cache"), 700);

    // Passing roots with trailing `/.` must still classify Preferences and Caches via canonical_root.
    let prefs_dot = preferences.join(".");
    let caches_dot = caches.join(".");

    let run_app = make_app("app-run", "Run", None, None, None);
    let runonce_app = make_app(
        "app-runonce",
        "RunOnce",
        None,
        None,
        Some("com.example.runonce"),
    );

    let unrelated_startup = vec![
        make_startup(
            "st-unrelated-hkcu",
            "UnrelatedCloudSync",
            r#""C:\Apps\CloudSync\sync.exe""#,
            Some(r"C:\Apps\CloudSync\sync.exe"),
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        make_startup(
            "st-unrelated-hklm",
            "UnrelatedHardwareAgent",
            r#""C:\Apps\HwAgent\agent.exe""#,
            Some(r"C:\Apps\HwAgent\agent.exe"),
            r"hklm\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
    ];

    let run_footprint =
        inspect_app_footprint(&run_app, &[], &unrelated_startup, &[]).expect("footprint Run");
    assert!(
        run_footprint.startup_entries.is_empty(),
        "app named 'Run' must NOT match unrelated HKCU\\...\\Run startup entries: {:?}",
        run_footprint.startup_entries
    );

    let runonce_footprint = inspect_app_footprint(
        &runonce_app,
        &[prefs_dot.clone(), caches_dot.clone()],
        &unrelated_startup,
        &[],
    )
    .expect("footprint RunOnce");
    assert!(
        runonce_footprint.startup_entries.is_empty(),
        "app named 'RunOnce' must NOT match unrelated HKLM\\...\\RunOnce startup entries: {:?}",
        runonce_footprint.startup_entries
    );
    assert_eq!(runonce_footprint.data_items.len(), 2);
    assert_eq!(runonce_footprint.data_items[0].kind, LeftoverKind::AppCache);
    assert_eq!(
        runonce_footprint.data_items[1].kind,
        LeftoverKind::AppConfig
    );

    let orphan_report = scan_orphaned_leftovers(
        std::slice::from_ref(&runonce_app),
        &[prefs_dot, caches_dot],
        &[],
    )
    .expect("scan_orphaned_leftovers with trailing dot roots");
    assert_eq!(orphan_report.orphaned_items.len(), 1);
    assert_eq!(
        orphan_report.orphaned_items[0].app_name,
        "com.example.gone.plist"
    );
}
