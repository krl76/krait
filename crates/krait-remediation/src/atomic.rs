//! Strict 5-step atomic watchdog remediation planner and executor.
//!
//! Enforces the non-negotiable Krait remediation order invariant:
//! `FreezeTree -> RemovePersistence -> QuarantineBinaries -> TerminateTree -> AuditTampering`.

use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(windows)]
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{
    AtomicRemediationPlan, AtomicRemediationReport, AtomicRemediationStep, AtomicRemediationTarget,
};
use krait_common::i18n::LocalizedText;
use krait_common::models::{ProcessControlAction, ProcessInfo, StartupEntry};
use krait_common::safety::{validate_cleanable_path, validate_controllable_process};
use krait_common::security::{
    DetectionLayer, EvidenceItem, SignatureStatus, ThreatVerdict, VerdictKind,
};
use krait_common::store::LocalStore;
use krait_engine::quarantine::QuarantineVault;
use krait_platform::PlatformBundle;
use krait_platform::parsers::extract_executable_path;
use krait_platform::traits::ElevationLauncher;

use crate::processes::ProcessController;
use crate::startup::StartupAuditor;

#[cfg(windows)]
const WINDOWS_ERROR_ACCESS_DENIED: i32 = 5;
#[cfg(windows)]
const WINDOWS_ERROR_SHARING_VIOLATION: i32 = 32;

/// Builds a previewable [`AtomicRemediationPlan`] rooted at `root_pid`.
///
/// Collects:
/// - The full descendant tree of `root_pid` (BFS over `parent_pid`)
/// - Any sibling/watchdog processes sharing the exact same non-protected executable path as
///   `root_pid` (along with their descendants)
/// - Enabled [`StartupEntry`] items whose binary path or command references any cleanable binary
///   in the collected tree
/// - Deduplicated cleanable non-protected binary paths to encrypt & quarantine
///
/// # Errors
///
/// Returns [`KraitError::NotFound`] if `root_pid` is not present in `processes`, or
/// [`KraitError::SafetyViolation`] if `root_pid` identifies a critical OS process.
pub fn build_atomic_remediation_plan(
    root_pid: u32,
    processes: &[ProcessInfo],
    startup_entries: &[StartupEntry],
) -> KraitResult<AtomicRemediationPlan> {
    let Some(root) = processes.iter().find(|p| p.pid == root_pid) else {
        return Err(KraitError::NotFound(format!(
            "target process not found: PID {root_pid}"
        )));
    };

    // Immediately fail closed if the explicitly targeted root is a critical OS process.
    validate_controllable_process(root.pid, &root.name)?;

    let mut by_pid: HashMap<u32, &ProcessInfo> = HashMap::with_capacity(processes.len());
    let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
    for proc_info in processes {
        by_pid.entry(proc_info.pid).or_insert(proc_info);
        if let Some(ppid) = proc_info.parent_pid {
            children_by_parent
                .entry(ppid)
                .or_default()
                .push(proc_info.pid);
        }
    }
    for children in children_by_parent.values_mut() {
        children.sort_unstable();
        children.dedup();
    }

    let root_cleanable_exe_key = root
        .exe_path
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
        .filter(|p| !is_generic_interpreter_binary(p))
        .and_then(|p| validate_cleanable_path(p, &[]).ok())
        .filter(|validated| !is_generic_interpreter_binary(validated))
        .map(|validated| normalize_path_key(&validated));

    let mut visited: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    let mut process_tree: Vec<AtomicRemediationTarget> = Vec::new();

    visited.insert(root.pid);
    queue.push_back(root.pid);

    // Seed any sibling/watchdog processes sharing the exact same cleanable binary path as root.
    if let Some(ref root_key) = root_cleanable_exe_key {
        let mut sibling_pids: Vec<u32> = processes
            .iter()
            .filter(|p| p.pid != root.pid)
            .filter(|p| validate_controllable_process(p.pid, &p.name).is_ok())
            .filter(|p| {
                p.exe_path
                    .as_deref()
                    .is_some_and(|exe| normalize_path_key(exe) == *root_key)
            })
            .map(|p| p.pid)
            .collect();
        sibling_pids.sort_unstable();
        sibling_pids.dedup();
        for pid in sibling_pids {
            if visited.insert(pid) {
                queue.push_back(pid);
            }
        }
    }

    while let Some(pid) = queue.pop_front() {
        let Some(proc_info) = by_pid.get(&pid).copied() else {
            continue;
        };
        if validate_controllable_process(proc_info.pid, &proc_info.name).is_err() {
            continue;
        }

        process_tree.push(AtomicRemediationTarget {
            pid: proc_info.pid,
            name: proc_info.name.clone(),
            exe_path: proc_info.exe_path.clone(),
        });

        if let Some(children) = children_by_parent.get(&pid) {
            for &child_pid in children {
                if visited.contains(&child_pid) {
                    continue;
                }
                if let Some(child) = by_pid.get(&child_pid).copied()
                    && validate_controllable_process(child.pid, &child.name).is_ok()
                    && visited.insert(child_pid)
                {
                    queue.push_back(child_pid);
                }
            }
        }
    }

    // Deduplicate cleanable non-protected, non-interpreter binaries referenced by the collected tree.
    let mut binary_keys: HashSet<String> = HashSet::new();
    let mut binaries_to_quarantine: Vec<PathBuf> = Vec::new();
    for target in &process_tree {
        let Some(exe) = target.exe_path.as_deref() else {
            continue;
        };
        if exe.as_os_str().is_empty() || is_generic_interpreter_binary(exe) {
            continue;
        }
        let Ok(validated) = validate_cleanable_path(exe, &[]) else {
            continue;
        };
        if is_generic_interpreter_binary(&validated) {
            continue;
        }
        let key = normalize_path_key(&validated);
        if !key.is_empty() && binary_keys.insert(key) {
            binaries_to_quarantine.push(validated);
        }
    }

    // Collect enabled startup entries whose executable path or command references any collected binary.
    let mut seen_startup_ids: HashSet<String> = HashSet::new();
    let mut matching_startup_entries: Vec<StartupEntry> = Vec::new();
    for entry in startup_entries {
        if !entry.enabled || seen_startup_ids.contains(&entry.id) {
            continue;
        }
        let exe_matches = entry
            .executable_path
            .as_deref()
            .is_some_and(|exe| binary_keys.contains(&normalize_path_key(exe)));
        let cmd_matches = command_references_binary(&entry.command, &binary_keys);
        if (exe_matches || cmd_matches) && seen_startup_ids.insert(entry.id.clone()) {
            matching_startup_entries.push(entry.clone());
        }
    }

    Ok(AtomicRemediationPlan {
        root_pid,
        process_tree,
        matching_startup_entries,
        binaries_to_quarantine,
    })
}

/// Executes an [`AtomicRemediationPlan`] in strict 5-step causal order:
///
/// 1. [`AtomicRemediationStep::FreezeTree`]
/// 2. [`AtomicRemediationStep::RemovePersistence`]
/// 3. [`AtomicRemediationStep::QuarantineBinaries`]
/// 4. [`AtomicRemediationStep::TerminateTree`]
/// 5. [`AtomicRemediationStep::AuditTampering`]
///
/// Pre-validates every target process before Step 1; if any target is a protected OS process,
/// returns [`KraitError::SafetyViolation`] with zero side effects.
///
/// # Errors
///
/// Returns [`KraitError::InvalidInput`] if `plan.process_tree` is empty,
/// [`KraitError::SafetyViolation`] if any target in `plan.process_tree` is a critical OS process,
/// or [`KraitError::ElevationRequired`] if Step 1 (`FreezeTree`) requires elevation without a
/// launcher (after rolling back any already-frozen PIDs).
pub fn execute_atomic_remediation(
    plan: &AtomicRemediationPlan,
    platform: &PlatformBundle,
    elev: Option<&dyn ElevationLauncher>,
    vault: &QuarantineVault,
    store: &LocalStore,
) -> KraitResult<AtomicRemediationReport> {
    if plan.process_tree.is_empty() {
        return Err(KraitError::InvalidInput(
            "atomic remediation plan must contain at least one target process".to_string(),
        ));
    }

    // Fail closed with zero side effects if ANY planned process is protected.
    for target in &plan.process_tree {
        validate_controllable_process(target.pid, &target.name)?;
    }

    let mut steps_executed = Vec::with_capacity(5);
    let mut frozen_pids = Vec::new();
    let mut disabled_startup_ids = Vec::new();
    let mut quarantined_ids = Vec::new();
    let mut terminated_pids = Vec::new();
    let mut warnings: Vec<LocalizedText> = Vec::new();

    // Deduplicate target processes while preserving plan order.
    let mut unique_targets: Vec<&AtomicRemediationTarget> =
        Vec::with_capacity(plan.process_tree.len());
    let mut seen_pids: HashSet<u32> = HashSet::with_capacity(plan.process_tree.len());
    for target in &plan.process_tree {
        if seen_pids.insert(target.pid) {
            unique_targets.push(target);
        }
    }

    let mut controller = ProcessController::new();

    // Step 1: Freeze the entire process + watchdog tree.
    // If any process requires elevation and no launcher was supplied, roll back any PIDs already
    // frozen during Step 1 and return `ElevationRequired` before Steps 2-5 mutate anything.
    steps_executed.push(AtomicRemediationStep::FreezeTree);
    for target in &unique_targets {
        match controller.control(
            &*platform.processes,
            elev,
            target.pid,
            &target.name,
            ProcessControlAction::Freeze,
        ) {
            Ok(()) => frozen_pids.push(target.pid),
            Err(KraitError::NotFound(_)) => {}
            Err(KraitError::ElevationRequired { action }) => {
                // Pass `None` for elevation during rollback so cancelling a UAC/pkexec/osascript
                // prompt NEVER triggers an extra elevation prompt while unfreezing peer PIDs.
                let _ = controller.unfreeze_all(&*platform.processes, None);
                return Err(KraitError::ElevationRequired { action });
            }
            Err(err) => {
                warnings.push(step_warning("1", &err));
            }
        }
    }

    // Step 2: Disable matching startup persistence entries (with undo metadata recorded in store).
    steps_executed.push(AtomicRemediationStep::RemovePersistence);
    let startup_auditor = StartupAuditor::new();
    for entry in &plan.matching_startup_entries {
        match startup_auditor.toggle(
            &*platform.startup,
            &*platform.signatures,
            elev,
            store,
            entry,
            false,
        ) {
            Ok(updated) => disabled_startup_ids.push(updated.id),
            Err(err) => {
                warnings.push(step_warning("2", &err));
            }
        }
    }

    // Step 3: Encrypt & quarantine deduplicated cleanable binaries before terminating the tree.
    // On Windows, if a frozen process still holds a live image mapping lock on its executable,
    // defer that specific file to an immediate post-terminate retry so the binary is never left
    // behind on disk after Step 4 releases the handle.
    steps_executed.push(AtomicRemediationStep::QuarantineBinaries);
    let mut seen_binaries: HashSet<String> = HashSet::new();
    let mut retry_after_terminate: Vec<(PathBuf, ThreatVerdict)> = Vec::new();
    for raw_binary in &plan.binaries_to_quarantine {
        if is_generic_interpreter_binary(raw_binary) {
            let err = KraitError::SafetyViolation {
                reason: LocalizedText::new("safety.protected_path")
                    .with_param("target", raw_binary.to_string_lossy()),
            };
            warnings.push(step_warning("3", &err));
            continue;
        }
        let validated = match validate_cleanable_path(raw_binary, &[]) {
            Ok(path) => path,
            Err(err) => {
                warnings.push(step_warning("3", &err));
                continue;
            }
        };
        if is_generic_interpreter_binary(&validated) {
            let err = KraitError::SafetyViolation {
                reason: LocalizedText::new("safety.protected_path")
                    .with_param("target", validated.to_string_lossy()),
            };
            warnings.push(step_warning("3", &err));
            continue;
        }
        let key = normalize_path_key(&validated);
        if key.is_empty() || !seen_binaries.insert(key) {
            continue;
        }
        let verdict = build_remediation_verdict(&validated, plan.root_pid);
        match vault.quarantine_file(&validated, &verdict, store, &[]) {
            Ok(entry) => quarantined_ids.push(entry.id),
            Err(err) if is_windows_locked_binary_error(&err) => {
                retry_after_terminate.push((validated, verdict));
            }
            Err(err) => {
                warnings.push(step_warning("3", &err));
            }
        }
    }

    // Step 4: Terminate every frozen process in the tree.
    steps_executed.push(AtomicRemediationStep::TerminateTree);
    for target in &unique_targets {
        match controller.control(
            &*platform.processes,
            elev,
            target.pid,
            &target.name,
            ProcessControlAction::Terminate,
        ) {
            Ok(()) => terminated_pids.push(target.pid),
            Err(KraitError::NotFound(_)) => {}
            Err(err) => {
                warnings.push(step_warning("4", &err));
            }
        }
    }

    // Complete deferred quarantine retries now that Windows executable image locks are released.
    // Brief bounded retry absorbs asynchronous Windows image-lock release immediately after
    // TerminateProcess returns, with zero delay when the file is already unlocked.
    const POST_TERMINATE_QUARANTINE_ATTEMPTS: usize = 3;
    const POST_TERMINATE_QUARANTINE_BACKOFF: std::time::Duration =
        std::time::Duration::from_millis(50);

    for (binary_path, verdict) in retry_after_terminate {
        for attempt in 0..POST_TERMINATE_QUARANTINE_ATTEMPTS {
            match vault.quarantine_file(&binary_path, &verdict, store, &[]) {
                Ok(entry) => {
                    quarantined_ids.push(entry.id);
                    break;
                }
                Err(err)
                    if is_windows_locked_binary_error(&err)
                        && attempt + 1 < POST_TERMINATE_QUARANTINE_ATTEMPTS =>
                {
                    std::thread::sleep(POST_TERMINATE_QUARANTINE_BACKOFF);
                }
                Err(err) => {
                    warnings.push(step_warning("3", &err));
                    break;
                }
            }
        }
    }

    // Step 5: Audit OS tampering after neutralization.
    steps_executed.push(AtomicRemediationStep::AuditTampering);
    let tamper_findings = match platform.tamper.audit_tampering() {
        Ok(findings) => findings,
        Err(err) => {
            warnings.push(step_warning("5", &err));
            Vec::new()
        }
    };

    Ok(AtomicRemediationReport {
        steps_executed,
        frozen_pids,
        disabled_startup_ids,
        quarantined_ids,
        terminated_pids,
        tamper_findings,
        warnings,
    })
}

fn step_warning(step: &str, err: &KraitError) -> LocalizedText {
    LocalizedText::new("atomic.warning_step_partial")
        .with_param("step", step)
        .with_param("detail", err.to_string())
}

fn build_remediation_verdict(path: &Path, root_pid: u32) -> ThreatVerdict {
    let target_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("remediated_binary")
        .to_string();
    let scanned_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);

    ThreatVerdict {
        target_path: Some(path.to_path_buf()),
        target_pid: Some(root_pid),
        target_name,
        sha256: None,
        score: 100,
        verdict: VerdictKind::Malicious,
        signature_status: SignatureStatus::Unknown,
        evidence: vec![EvidenceItem {
            layer: DetectionLayer::IdleTrap,
            weight: 100,
            summary: LocalizedText::new("atomic.step_quarantine"),
            technical_detail: format!(
                "Quarantined during 5-step atomic remediation of PID {root_pid}"
            ),
        }],
        scanned_unix_secs,
    }
}

#[cfg(windows)]
fn is_windows_locked_binary_error(err: &KraitError) -> bool {
    match err {
        KraitError::PermissionDenied { .. } => true,
        KraitError::Io(io_err) => {
            io_err.kind() == ErrorKind::PermissionDenied
                || matches!(
                    io_err.raw_os_error(),
                    Some(WINDOWS_ERROR_ACCESS_DENIED | WINDOWS_ERROR_SHARING_VIOLATION)
                )
        }
        _ => false,
    }
}

#[cfg(not(windows))]
const fn is_windows_locked_binary_error(_err: &KraitError) -> bool {
    false
}

fn is_generic_interpreter_binary(path: &Path) -> bool {
    const GENERIC_INTERPRETERS: &[&str] = &[
        "cmd",
        "powershell",
        "pwsh",
        "python",
        "python3",
        "pythonw",
        "node",
        "sh",
        "bash",
        "zsh",
        "fish",
        "dash",
        "ruby",
        "perl",
        "java",
        "javaw",
        "dotnet",
        "wscript",
        "cscript",
        "mshta",
    ];

    let raw = path.to_string_lossy();
    let trimmed = raw.trim().trim_end_matches(['/', '\\']);
    let basename = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    if basename.is_empty() {
        return false;
    }

    let stem = basename.strip_suffix(".exe").unwrap_or(&basename);
    if stem.is_empty() {
        return false;
    }

    if GENERIC_INTERPRETERS.contains(&stem) {
        return true;
    }

    // Match versioned interpreter binaries such as `python3.12`, `python3.12.exe`,
    // `node20`, `ruby3.3`, `perl5.38`, or `pwsh7`, while still allowing malware names
    // like `python_miner.exe` or `nodeminer.exe`.
    for prefix in ["pythonw", "python", "node", "ruby", "perl", "pwsh"] {
        if let Some(suffix) = stem.strip_prefix(prefix)
            && !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-')
            && suffix.bytes().any(|b| b.is_ascii_digit())
        {
            return true;
        }
    }

    false
}

fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let bytes = stripped.as_bytes();
    let is_windows_drive = bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':');
    if cfg!(windows) || is_windows_drive {
        stripped.replace('/', "\\").to_ascii_lowercase()
    } else {
        stripped.to_string()
    }
}

fn command_references_binary(command: &str, binary_keys: &HashSet<String>) -> bool {
    if command.trim().is_empty() || binary_keys.is_empty() {
        return false;
    }
    if let Some(extracted) = extract_executable_path(command)
        && binary_keys.contains(&normalize_path_key(&extracted))
    {
        return true;
    }

    let norm_cmd_win = command.replace('/', "\\").to_ascii_lowercase();
    let norm_cmd_native = if cfg!(windows) {
        norm_cmd_win.as_str()
    } else {
        command
    };

    for key in binary_keys {
        if key.is_empty() {
            continue;
        }
        let haystack = if key.contains('\\') {
            norm_cmd_win.as_str()
        } else {
            norm_cmd_native
        };
        for (idx, _) in haystack.match_indices(key.as_str()) {
            let before_ok = idx == 0
                || haystack
                    .get(..idx)
                    .and_then(|s| s.chars().next_back())
                    .is_some_and(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '='));
            let after_idx = idx.saturating_add(key.len());
            let after_ok = after_idx == haystack.len()
                || haystack
                    .get(after_idx..)
                    .and_then(|s| s.chars().next())
                    .is_some_and(|c| c.is_whitespace() || matches!(c, '"' | '\''));
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
}
