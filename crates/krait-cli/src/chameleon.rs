//! Chameleon Rescue Mode: re-executes the CLI binary from an ephemeral `0700` temp
//! directory under a randomized neutral process name so evasive malware that terminates
//! or hides from processes named `"krait"`, `"antivirus"`, or `"scanner"` cannot detect it.

use std::fs::{self, DirBuilder};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use anyhow::{Context, bail};
use rand::RngCore;

const NEUTRAL_PREFIXES: &[&str] = &[
    "sys_helper_",
    "svc_worker_",
    "host_util_",
    "runtime_chk_",
    "cfg_sync_",
];

const FORBIDDEN_KEYWORDS: &[&str] = &["krait", "antivirus", "scanner", "miner", "rescue"];

/// Generates a randomized neutral executable filename that never contains AV/security keywords.
///
/// Appends `.exe` on Windows and uses a clean extensionless binary name on Unix.
#[must_use]
pub fn plan_chameleon_binary_name() -> String {
    let mut rng = rand::rng();
    let mut random_bytes = [0u8; 5];
    rng.fill_bytes(&mut random_bytes);

    let prefix_idx = usize::from(random_bytes[0]) % NEUTRAL_PREFIXES.len();
    let prefix = NEUTRAL_PREFIXES
        .get(prefix_idx)
        .copied()
        .unwrap_or("sys_helper_");
    let suffix = hex::encode(&random_bytes[1..5]);

    #[cfg(windows)]
    let candidate = format!("{prefix}{suffix}.exe");
    #[cfg(not(windows))]
    let candidate = format!("{prefix}{suffix}");

    debug_assert!(
        !FORBIDDEN_KEYWORDS
            .iter()
            .any(|kw| candidate.to_ascii_lowercase().contains(kw))
    );
    candidate
}

/// Builds the forwarded CLI argument vector for `krait rescue --chameleon` re-execution.
///
/// Formats all value-bearing options using `--flag=value` syntax so paths starting with `-`
/// (e.g., `-suspicious-dir`) are never misinterpreted as CLI flags by `clap`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_chameleon_rescue_args(
    lang: &str,
    json: bool,
    target: Option<&Path>,
    deep_processes: bool,
    ram: bool,
    elevate: bool,
    data_dir: Option<&Path>,
    endpoint: Option<&str>,
) -> Vec<String> {
    let mut forwarded = vec![format!("--lang={lang}")];
    if json {
        forwarded.push("--json".to_string());
    }
    forwarded.push("rescue".to_string());
    if let Some(target_path) = target {
        forwarded.push(format!("--target={}", target_path.to_string_lossy()));
    }
    if deep_processes {
        forwarded.push("--deep-processes".to_string());
    }
    if ram {
        forwarded.push("--ram".to_string());
    }
    if elevate {
        forwarded.push("--elevate".to_string());
    }
    if let Some(dir) = data_dir {
        forwarded.push(format!("--data-dir={}", dir.to_string_lossy()));
    }
    if let Some(ep) = endpoint {
        forwarded.push(format!("--endpoint={ep}"));
    }
    forwarded
}

struct ChameleonTempDirGuard(PathBuf);

impl ChameleonTempDirGuard {
    fn create() -> anyhow::Result<Self> {
        let base = std::env::temp_dir();
        let mut rng = rand::rng();

        for _ in 0..32 {
            let mut bytes = [0u8; 6];
            rng.fill_bytes(&mut bytes);
            let candidate = base.join(format!("sys-work-{}", hex::encode(bytes)));

            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }

            match builder.create(&candidate) {
                Ok(()) => return Ok(Self(candidate)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to create chameleon temp directory: {}",
                            candidate.display()
                        )
                    });
                }
            }
        }

        bail!("failed to allocate unique chameleon temp directory")
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ChameleonTempDirGuard {
    fn drop(&mut self) {
        // Retry briefly on Windows in case the OS or AV transiently holds the just-exited binary.
        for attempt in 0..5 {
            match fs::remove_dir_all(&self.0) {
                Ok(()) => return,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) if attempt < 4 => thread::sleep(Duration::from_millis(20)),
                Err(_) => return,
            }
        }
    }
}

/// Copies the current executable into an ephemeral `0700` temp directory under a randomized
/// neutral binary name, spawns it with `--chameleon-child` followed by `forwarded_args`,
/// waits for completion, and unconditionally removes the temp directory on exit.
///
/// # Errors
///
/// Returns an error if temp directory creation, executable copying, permission setup, or
/// child process spawning fails.
pub fn run_chameleon_reexec(forwarded_args: &[String]) -> anyhow::Result<i32> {
    let temp_dir = ChameleonTempDirGuard::create()?;
    let current_exe = std::env::current_exe().context("failed to determine current executable")?;
    let neutral_name = plan_chameleon_binary_name();
    let copied_exe = temp_dir.path().join(&neutral_name);

    fs::copy(&current_exe, &copied_exe).with_context(|| {
        format!(
            "failed to copy executable from {} to {}",
            current_exe.display(),
            copied_exe.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&copied_exe, fs::Permissions::from_mode(0o700)).with_context(|| {
            format!(
                "failed to set executable permissions on {}",
                copied_exe.display()
            )
        })?;
    }

    let status = Command::new(&copied_exe)
        .arg("--chameleon-child")
        .args(forwarded_args)
        .status()
        .with_context(|| {
            format!(
                "failed to spawn chameleon child process: {}",
                copied_exe.display()
            )
        })?;

    Ok(status.code().unwrap_or(1))
}
