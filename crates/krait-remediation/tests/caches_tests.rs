use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use krait_common::error::KraitResult;
use krait_common::i18n::LocalizedText;
use krait_common::models::CacheCategory;
use krait_platform::mock::MockPlatform;
use krait_remediation::caches::{
    CacheTargetConfig, CacheTargetEntry, DEV_CACHE_MIN_BYTES, DockerProbe, apply_safe_caches,
    preview_safe_caches,
};
use tempfile::TempDir;

struct MockDockerProbe {
    reported_bytes: Option<u64>,
    reclaimed_bytes: u64,
    prune_calls: Arc<AtomicUsize>,
}

impl DockerProbe for MockDockerProbe {
    fn build_cache_bytes(&self) -> Option<u64> {
        self.reported_bytes
    }

    fn prune_build_cache(&self) -> KraitResult<u64> {
        self.prune_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.reclaimed_bytes)
    }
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
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap_or_else(|e| panic!("mklink failed to spawn: {e}"));
    assert!(
        status.status.success(),
        "mklink /J failed: stdout={} stderr={}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
}

#[cfg(unix)]
fn create_dir_link(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap_or_else(|e| panic!("symlink failed: {e}"));
}

fn make_entry(
    id: &str,
    category: CacheCategory,
    label_key: &str,
    desc_key: &str,
    is_dev_cache: bool,
    roots: Vec<PathBuf>,
) -> CacheTargetEntry {
    CacheTargetEntry {
        id: id.to_string(),
        category,
        label: LocalizedText::new(label_key),
        description: LocalizedText::new(desc_key),
        is_dev_cache,
        is_docker_prune: false,
        roots,
    }
}

#[test]
fn test_preview_is_strictly_readonly_and_hides_small_dev_caches() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir failed: {e}"));

    let small_dev_root = tmp.path().join("dev-small");
    let small_dev_file = small_dev_root.join("pkg.crate");
    write_sized_file(&small_dev_file, 5 * 1024 * 1024);

    let large_dev_root = tmp.path().join("dev-large");
    let large_dev_file = large_dev_root.join("big.crate");
    write_sized_file(&large_dev_file, 12 * 1024 * 1024);

    let browser_profile = tmp.path().join("chrome").join("Default");
    let browser_cache_dir = browser_profile.join("Cache");
    let browser_cache_file = browser_cache_dir.join("data_0");
    write_sized_file(&browser_cache_file, 4096);

    let cookies_file = browser_profile.join("Cookies");
    let login_data_file = browser_profile.join("Login Data");
    let bookmarks_file = browser_profile.join("Bookmarks");
    let history_file = browser_profile.join("History");
    let places_file = browser_profile.join("places.sqlite");
    write_bytes_file(&cookies_file, b"cookie-sentinel");
    write_bytes_file(&login_data_file, b"login-sentinel");
    write_bytes_file(&bookmarks_file, b"bookmark-sentinel");
    write_bytes_file(&history_file, b"history-sentinel");
    write_bytes_file(&places_file, b"places-sentinel");

    // Defense-in-depth: even if a BrowserCache target points directly at a profile dir,
    // sensitive browser state files must never appear in preview or be removed.
    let many_cache_root = tmp.path().join("many-files");
    for i in 0..25 {
        write_sized_file(&many_cache_root.join(format!("item-{i:02}.tmp")), 128);
    }

    let cfg = CacheTargetConfig {
        targets: vec![
            make_entry(
                "dev-small",
                CacheCategory::DevCache,
                "cache.dev.label",
                "cache.dev.desc",
                true,
                vec![small_dev_root],
            ),
            make_entry(
                "dev-large",
                CacheCategory::DevCache,
                "cache.dev.label",
                "cache.dev.desc",
                true,
                vec![large_dev_root],
            ),
            make_entry(
                "browser-chrome",
                CacheCategory::BrowserCache,
                "cache.browser.label",
                "cache.browser.desc",
                false,
                vec![browser_cache_dir],
            ),
            make_entry(
                "browser-profile-guard",
                CacheCategory::BrowserCache,
                "cache.browser.label",
                "cache.browser.desc",
                false,
                vec![browser_profile.clone()],
            ),
            make_entry(
                "many-temp",
                CacheCategory::OsTemp,
                "cache.os_temp.label",
                "cache.os_temp.desc",
                false,
                vec![many_cache_root],
            ),
        ],
        docker_probe: None,
        dev_cache_min_bytes: DEV_CACHE_MIN_BYTES,
    };

    let previews = preview_safe_caches(&cfg, &[]).unwrap_or_else(|e| panic!("preview failed: {e}"));

    assert!(
        !previews.iter().any(|p| p.id == "dev-small"),
        "dev cache <= 10 MiB must be hidden"
    );

    let dev_large = previews
        .iter()
        .find(|p| p.id == "dev-large")
        .unwrap_or_else(|| panic!("dev-large preview missing"));
    assert!(dev_large.is_dev_cache);
    assert_eq!(dev_large.file_count, 1);
    assert_eq!(dev_large.total_bytes, 12 * 1024 * 1024);

    let browser = previews
        .iter()
        .find(|p| p.id == "browser-chrome")
        .unwrap_or_else(|| panic!("browser-chrome preview missing"));
    assert_eq!(browser.file_count, 1);
    assert_eq!(browser.total_bytes, 4096);
    assert_eq!(browser.sample_paths, vec![browser_cache_file.clone()]);

    let guarded = previews
        .iter()
        .find(|p| p.id == "browser-profile-guard")
        .unwrap_or_else(|| panic!("browser-profile-guard preview missing"));
    for protected in [
        &cookies_file,
        &login_data_file,
        &bookmarks_file,
        &history_file,
        &places_file,
    ] {
        assert!(
            !guarded.sample_paths.contains(protected),
            "protected browser file leaked into preview: {}",
            protected.display()
        );
    }
    assert_eq!(guarded.file_count, 1);
    assert_eq!(guarded.total_bytes, 4096);

    let many = previews
        .iter()
        .find(|p| p.id == "many-temp")
        .unwrap_or_else(|| panic!("many-temp preview missing"));
    assert_eq!(many.file_count, 25);
    assert_eq!(many.sample_paths.len(), 20);

    // Preview must be strictly read-only.
    assert!(small_dev_file.exists());
    assert!(large_dev_file.exists());
    assert!(browser_cache_file.exists());

    // Applying browser targets must still preserve all sensitive browser files.
    let _summary = apply_safe_caches(
        &cfg,
        &[
            "browser-chrome".to_string(),
            "browser-profile-guard".to_string(),
        ],
        false,
        &[],
    )
    .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert!(!browser_cache_file.exists());
    for protected in [
        &cookies_file,
        &login_data_file,
        &bookmarks_file,
        &history_file,
        &places_file,
    ] {
        assert!(
            protected.exists(),
            "protected browser file must remain intact: {}",
            protected.display()
        );
    }
}

#[test]
fn test_apply_deletes_directly_and_never_follows_symlink_out_of_cache() {
    let cache_dir = TempDir::new().unwrap_or_else(|e| panic!("cache tempdir failed: {e}"));
    let sentinel_dir = TempDir::new().unwrap_or_else(|e| panic!("sentinel tempdir failed: {e}"));

    let real_file_a = cache_dir.path().join("a.tmp");
    let nested_dir = cache_dir.path().join("sub").join("deep");
    let real_file_b = nested_dir.join("b.tmp");
    write_sized_file(&real_file_a, 1024);
    write_sized_file(&real_file_b, 2048);

    let sentinel_file = sentinel_dir.path().join("sentinel.txt");
    write_bytes_file(&sentinel_file, b"DO_NOT_DELETE_SENTINEL");

    let link_dir = cache_dir.path().join("escape_link");
    create_dir_link(&link_dir, sentinel_dir.path());

    #[cfg(unix)]
    {
        let link_file = cache_dir.path().join("escape_file.tmp");
        std::os::unix::fs::symlink(&sentinel_file, &link_file)
            .unwrap_or_else(|e| panic!("file symlink failed: {e}"));
    }

    let cfg = CacheTargetConfig {
        targets: vec![make_entry(
            "os-temp",
            CacheCategory::OsTemp,
            "cache.os_temp.label",
            "cache.os_temp.desc",
            false,
            vec![cache_dir.path().to_path_buf()],
        )],
        docker_probe: None,
        dev_cache_min_bytes: DEV_CACHE_MIN_BYTES,
    };

    let previews = preview_safe_caches(&cfg, &[]).unwrap_or_else(|e| panic!("preview failed: {e}"));
    let preview = previews
        .iter()
        .find(|p| p.id == "os-temp")
        .unwrap_or_else(|| panic!("os-temp preview missing"));
    assert_eq!(preview.file_count, 2);
    assert_eq!(preview.total_bytes, 3072);
    assert!(
        preview
            .sample_paths
            .iter()
            .all(|p| !p.to_string_lossy().contains("sentinel"))
    );

    let summary = apply_safe_caches(&cfg, &["os-temp".to_string()], false, &[])
        .unwrap_or_else(|e| panic!("apply failed: {e}"));

    assert_eq!(summary.removed_count, 2);
    assert_eq!(summary.freed_bytes, 3072);
    assert_eq!(summary.moved_to_trash_bytes, 0);
    assert!(summary.skipped_count >= 1);
    assert!(
        summary
            .skipped_reasons
            .iter()
            .any(|r| r.key == "cleanup.skipped_protected"),
        "expected cleanup.skipped_protected in {:?}",
        summary.skipped_reasons
    );

    assert!(!real_file_a.exists());
    assert!(!real_file_b.exists());
    assert!(!nested_dir.exists());
    assert!(cache_dir.path().exists(), "cache root itself must remain");
    assert!(
        sentinel_file.exists(),
        "sentinel target must never be deleted"
    );
    assert_eq!(
        fs::read(&sentinel_file).unwrap_or_else(|e| panic!("read sentinel failed: {e}")),
        b"DO_NOT_DELETE_SENTINEL"
    );

    // Clean up link entry explicitly before TempDir drops.
    let _ = fs::remove_dir(&link_dir);
}

#[test]
fn test_apply_skips_locked_or_excluded_files_without_aborting() {
    let cache_dir = TempDir::new().unwrap_or_else(|e| panic!("tempdir failed: {e}"));

    let cleanable = cache_dir.path().join("cleanable.tmp");
    write_sized_file(&cleanable, 2048);

    let excluded_file = cache_dir.path().join("keep_me.tmp");
    write_sized_file(&excluded_file, 1024);

    let excluded_dir = cache_dir.path().join("keep_dir");
    let excluded_nested = excluded_dir.join("nested.tmp");
    write_sized_file(&excluded_nested, 4096);

    #[cfg(windows)]
    let locked_handle = {
        use std::os::windows::fs::OpenOptionsExt;

        let locked_file = cache_dir.path().join("locked.tmp");
        write_sized_file(&locked_file, 512);
        let handle = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_file)
            .unwrap_or_else(|e| panic!("exclusive open failed: {e}"));
        (locked_file, handle)
    };

    let cfg = CacheTargetConfig {
        targets: vec![make_entry(
            "app-cache",
            CacheCategory::AppCache,
            "cache.app.label",
            "cache.app.desc",
            false,
            vec![cache_dir.path().to_path_buf()],
        )],
        docker_probe: None,
        dev_cache_min_bytes: DEV_CACHE_MIN_BYTES,
    };

    let exclusions = vec![excluded_file.clone(), excluded_dir.clone()];

    let previews =
        preview_safe_caches(&cfg, &exclusions).unwrap_or_else(|e| panic!("preview failed: {e}"));
    let preview = previews
        .iter()
        .find(|p| p.id == "app-cache")
        .unwrap_or_else(|| panic!("app-cache preview missing"));
    assert!(!preview.sample_paths.contains(&excluded_file));
    assert!(!preview.sample_paths.contains(&excluded_nested));

    let summary = apply_safe_caches(&cfg, &["app-cache".to_string()], false, &exclusions)
        .unwrap_or_else(|e| panic!("apply failed: {e}"));

    assert!(!cleanable.exists());
    assert!(excluded_file.exists());
    assert!(excluded_nested.exists());
    assert_eq!(summary.removed_count, 1);
    assert_eq!(summary.freed_bytes, 2048);
    assert_eq!(summary.moved_to_trash_bytes, 0);
    assert!(summary.skipped_count >= 1);

    #[cfg(windows)]
    {
        assert!(locked_handle.0.exists());
        assert!(
            summary
                .skipped_reasons
                .iter()
                .any(|r| r.key == "cleanup.skipped_locked"),
            "expected cleanup.skipped_locked in {:?}",
            summary.skipped_reasons
        );
        drop(locked_handle.1);
    }
}

#[test]
fn test_docker_prune_requires_explicit_flag() {
    let prune_calls = Arc::new(AtomicUsize::new(0));
    let twenty_five_mb = 25 * 1024 * 1024;
    let docker_target = CacheTargetEntry {
        id: "docker-build-cache".to_string(),
        category: CacheCategory::DockerBuildCache,
        label: LocalizedText::new("cache.docker.label"),
        description: LocalizedText::new("cache.docker.desc"),
        is_dev_cache: true,
        is_docker_prune: true,
        roots: Vec::new(),
    };

    let cfg_large = CacheTargetConfig {
        targets: vec![docker_target.clone()],
        docker_probe: Some(Arc::new(MockDockerProbe {
            reported_bytes: Some(twenty_five_mb),
            reclaimed_bytes: twenty_five_mb,
            prune_calls: prune_calls.clone(),
        })),
        dev_cache_min_bytes: DEV_CACHE_MIN_BYTES,
    };

    let previews =
        preview_safe_caches(&cfg_large, &[]).unwrap_or_else(|e| panic!("preview failed: {e}"));
    let docker_preview = previews
        .iter()
        .find(|p| p.id == "docker-build-cache")
        .unwrap_or_else(|| panic!("docker preview missing"));
    assert!(docker_preview.is_dev_cache);
    assert!(docker_preview.is_docker_prune);
    assert_eq!(docker_preview.total_bytes, twenty_five_mb);

    // Flag false -> must NOT invoke prune.
    let summary_skipped =
        apply_safe_caches(&cfg_large, &["docker-build-cache".to_string()], false, &[])
            .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert_eq!(prune_calls.load(Ordering::SeqCst), 0);
    assert_eq!(summary_skipped.freed_bytes, 0);

    // Flag true, but target NOT selected -> must NOT invoke prune.
    let summary_unselected = apply_safe_caches(&cfg_large, &[], true, &[])
        .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert_eq!(prune_calls.load(Ordering::SeqCst), 0);
    assert_eq!(summary_unselected.freed_bytes, 0);

    // Flag true AND selected -> invokes prune once and reports freed bytes.
    let summary_pruned =
        apply_safe_caches(&cfg_large, &["docker-build-cache".to_string()], true, &[])
            .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert_eq!(prune_calls.load(Ordering::SeqCst), 1);
    assert_eq!(summary_pruned.freed_bytes, twenty_five_mb);
    assert_eq!(summary_pruned.removed_count, 1);
    assert_eq!(summary_pruned.moved_to_trash_bytes, 0);

    // Below 10 MiB threshold -> omitted from preview and NEVER pruned.
    let small_calls = Arc::new(AtomicUsize::new(0));
    let cfg_small = CacheTargetConfig {
        targets: vec![docker_target],
        docker_probe: Some(Arc::new(MockDockerProbe {
            reported_bytes: Some(5 * 1024 * 1024),
            reclaimed_bytes: 5 * 1024 * 1024,
            prune_calls: small_calls.clone(),
        })),
        dev_cache_min_bytes: DEV_CACHE_MIN_BYTES,
    };
    let small_previews =
        preview_safe_caches(&cfg_small, &[]).unwrap_or_else(|e| panic!("preview failed: {e}"));
    assert!(small_previews.is_empty());

    let summary_small =
        apply_safe_caches(&cfg_small, &["docker-build-cache".to_string()], true, &[])
            .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert_eq!(small_calls.load(Ordering::SeqCst), 0);
    assert_eq!(summary_small.freed_bytes, 0);
}

#[test]
fn test_detect_native_initializes_allowlist_and_respects_protected_roots() {
    let perms_no_fda = MockPlatform::new();
    perms_no_fda.configure(|s| s.macos_fda = Some(false));
    let cfg_no_fda = CacheTargetConfig::detect_native(&perms_no_fda);
    assert_eq!(cfg_no_fda.dev_cache_min_bytes, DEV_CACHE_MIN_BYTES);
    assert!(cfg_no_fda.docker_probe.is_some());
    assert!(
        cfg_no_fda
            .targets
            .iter()
            .any(|t| t.id == "docker-build-cache" && t.is_docker_prune && t.is_dev_cache)
    );
    assert!(
        cfg_no_fda.targets.iter().all(|t| {
            t.roots
                .iter()
                .all(|r| !r.to_string_lossy().contains("com.apple.Safari"))
        }),
        "Safari cache must not be included when FDA is false"
    );

    // Rejects protected OS roots and parent traversal cleanly without deleting anything.
    let protected_cfg = CacheTargetConfig {
        targets: vec![make_entry(
            "bad-var",
            CacheCategory::OsTemp,
            "cache.os_temp.label",
            "cache.os_temp.desc",
            false,
            vec![
                PathBuf::from("/var"),
                PathBuf::from("/var/folders"),
                PathBuf::from("C:\\Windows"),
                PathBuf::from("../escape"),
            ],
        )],
        docker_probe: None,
        dev_cache_min_bytes: DEV_CACHE_MIN_BYTES,
    };
    let previews =
        preview_safe_caches(&protected_cfg, &[]).unwrap_or_else(|e| panic!("preview failed: {e}"));
    assert!(previews.is_empty());

    let summary = apply_safe_caches(&protected_cfg, &["bad-var".to_string()], false, &[])
        .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert_eq!(summary.removed_count, 0);
    assert_eq!(summary.freed_bytes, 0);
    assert!(summary.skipped_count >= 1);
}

#[test]
fn test_ancestor_link_to_protected_canonical_root_is_rejected() {
    let target_parent = TempDir::new().unwrap_or_else(|e| panic!("target tempdir failed: {e}"));
    let host_dir = TempDir::new().unwrap_or_else(|e| panic!("host tempdir failed: {e}"));

    let real_ssh_subdir = target_parent.path().join(".ssh").join("nested_cache");
    let secret_file = real_ssh_subdir.join("id_ed25519");
    write_bytes_file(&secret_file, b"SECRET_KEY_SENTINEL");

    // `alias` points to `<target_parent>/.ssh`, so `alias/nested_cache` contains no `.ssh`
    // segment lexically and is itself a real directory — only canonicalization reveals `.ssh`.
    let alias_parent = host_dir.path().join("alias");
    create_dir_link(&alias_parent, &target_parent.path().join(".ssh"));
    let aliased_root = alias_parent.join("nested_cache");

    let cfg = CacheTargetConfig {
        targets: vec![make_entry(
            "aliased-protected",
            CacheCategory::OsTemp,
            "cache.os_temp.label",
            "cache.os_temp.desc",
            false,
            vec![aliased_root],
        )],
        docker_probe: None,
        dev_cache_min_bytes: DEV_CACHE_MIN_BYTES,
    };

    let previews = preview_safe_caches(&cfg, &[]).unwrap_or_else(|e| panic!("preview failed: {e}"));
    assert!(
        previews.is_empty(),
        "preview must reject root whose canonical path contains .ssh"
    );

    let summary = apply_safe_caches(&cfg, &["aliased-protected".to_string()], false, &[])
        .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert_eq!(summary.removed_count, 0);
    assert_eq!(summary.freed_bytes, 0);
    assert!(summary.skipped_count >= 1);
    assert!(
        summary
            .skipped_reasons
            .iter()
            .any(|r| r.key == "cleanup.skipped_protected"),
        "expected cleanup.skipped_protected in {:?}",
        summary.skipped_reasons
    );
    assert!(secret_file.exists(), "secret file under .ssh must remain");
    assert_eq!(
        fs::read(&secret_file).unwrap_or_else(|e| panic!("read secret failed: {e}")),
        b"SECRET_KEY_SENTINEL"
    );

    let _ = fs::remove_dir(&alias_parent);
}
