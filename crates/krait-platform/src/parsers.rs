//! Pure cross-OS parsers for OS command outputs, startup manifests, and hardware telemetry.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{GpuMetrics, TamperFinding, TamperKind, TamperSeverity};
use krait_common::i18n::LocalizedText;
use krait_common::models::{
    BatteryInfo, SleepBlocker, SmartHealth, StartupEntry, StartupImpact, StartupOrigin,
    StartupScope,
};
use krait_common::privacy::{
    ConnectionProtocol, ConnectionState, InstalledAppInfo, MediaDeviceKind, MediaUsageEntry,
    NetworkAuditFinding, NetworkAuditKind, NetworkConnection,
};
use krait_common::security::SignatureStatus;
use serde_json::Value as JsonValue;

/// Fixed Windows SCM service name for the opt-in `kraitd` daemon.
pub const WINDOWS_SERVICE_NAME: &str = "KraitGuard";

/// Fixed macOS launchd daemon label for the opt-in `kraitd` daemon.
pub const MACOS_LAUNCHD_LABEL: &str = "io.github.krl76.kraitd";

/// Fixed Linux systemd unit name for the opt-in `kraitd` daemon.
pub const LINUX_SYSTEMD_UNIT: &str = "kraitd.service";

const POWERCFG_DENIED_SUBSTRINGS: &[&str] = &[
    "requires administrator",
    "must be executed from an elevated",
    "must be run from an elevated",
    "access is denied",
    "do not have permission",
    "0x80070005",
    "требуются права администратора",
    "необходимы права администратора",
    "отказано в доступе",
    "повышенными привилегиями",
    "privilegios de administrador",
    "acceso denegado",
    "privilegios elevados",
    "需要管理员",
    "拒绝访问",
    "提升的命令提示符",
];

const POWERCFG_NONE_TOKENS: &[&str] = &[
    "none.", "none", "нет.", "нет", "ninguno.", "ninguno", "ninguna.", "无。", "无",
];

fn contains_error_code_5(lower: &str) -> bool {
    for needle in ["error 5", "error: 5", "ошибка 5", "ошибка: 5"] {
        for (idx, _) in lower.match_indices(needle) {
            let after = lower.get(idx + needle.len()..).unwrap_or("");
            if !after.starts_with(|c: char| c.is_ascii_alphanumeric()) {
                return true;
            }
        }
    }
    false
}

/// Parses Windows `powercfg /requests` output into structured sleep blockers.
///
/// Maps localized administrator/access-denied responses to [`KraitError::ElevationRequired`].
pub fn parse_powercfg_requests(raw: &str) -> KraitResult<Vec<SleepBlocker>> {
    let lower = raw.to_lowercase();
    if POWERCFG_DENIED_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
        || contains_error_code_5(&lower)
    {
        return Err(KraitError::ElevationRequired {
            action: "query_sleep_blockers".to_string(),
        });
    }

    let mut blockers = Vec::new();
    let mut current_category: Option<String> = None;
    let mut pending_source: Option<String> = None;

    let flush_pending =
        |category: &Option<String>, pending: &mut Option<String>, out: &mut Vec<SleepBlocker>| {
            if let (Some(cat), Some(source)) = (category, pending.take()) {
                out.push(SleepBlocker {
                    category: cat.clone(),
                    process_or_source: source,
                    reason: String::new(),
                });
            }
        };

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush_pending(&current_category, &mut pending_source, &mut blockers);
            continue;
        }

        if let Some(header) = line.strip_suffix(':')
            && !header.is_empty()
            && header
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            flush_pending(&current_category, &mut pending_source, &mut blockers);
            current_category = Some(header.to_string());
            continue;
        }

        let Some(ref category) = current_category else {
            continue;
        };

        let line_lower = line.to_lowercase();
        if POWERCFG_NONE_TOKENS.contains(&line_lower.as_str()) {
            pending_source = None;
            continue;
        }

        if line.starts_with('[') && line.contains(']') {
            flush_pending(&current_category, &mut pending_source, &mut blockers);
            pending_source = Some(line.to_string());
        } else if let Some(source) = pending_source.take() {
            blockers.push(SleepBlocker {
                category: category.clone(),
                process_or_source: source,
                reason: line.to_string(),
            });
        } else {
            blockers.push(SleepBlocker {
                category: category.clone(),
                process_or_source: line.to_string(),
                reason: String::new(),
            });
        }
    }

    flush_pending(&current_category, &mut pending_source, &mut blockers);
    Ok(blockers)
}

/// Parses macOS `pmset -g assertions` output into structured sleep blockers.
#[must_use]
pub fn parse_pmset_assertions(raw: &str) -> Vec<SleepBlocker> {
    let mut blockers = Vec::new();
    let mut in_owning_section = false;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.eq_ignore_ascii_case("Listed by owning process:") {
            in_owning_section = true;
            continue;
        }
        if !in_owning_section || line.is_empty() {
            continue;
        }
        if !line.starts_with("pid ") {
            if line.ends_with(':') {
                in_owning_section = false;
            }
            continue;
        }

        // Format: pid 412(caffeinate): [0x...] 00:12:34 PreventUserIdleSystemSleep named: "Reason"
        let Some((pid_part, rest)) = line.split_once("): ") else {
            continue;
        };
        let pid_body = pid_part.strip_prefix("pid ").unwrap_or(pid_part);
        let process_or_source = match pid_body.split_once('(') {
            Some((pid_num, proc_name)) => format!("{} (pid {})", proc_name.trim(), pid_num.trim()),
            None => pid_body.trim().to_string(),
        };

        let Some((_, after_bracket)) = rest.split_once("] ") else {
            continue;
        };
        let mut tokens = after_bracket.split_whitespace();
        let _duration = tokens.next();
        let Some(category) = tokens.next() else {
            continue;
        };

        let reason = after_bracket
            .split_once("named:")
            .map(|(_, tail)| tail.trim().trim_matches('"').to_string())
            .unwrap_or_default();

        blockers.push(SleepBlocker {
            category: category.to_string(),
            process_or_source,
            reason,
        });
    }

    blockers
}

/// Parses Linux `systemd-inhibit --list` output into structured sleep blockers.
#[must_use]
pub fn parse_systemd_inhibit(raw: &str) -> Vec<SleepBlocker> {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim_end)
        .filter(|line| {
            let t = line.trim();
            !t.is_empty() && !t.ends_with("inhibitors listed.") && !t.ends_with("inhibitor listed.")
        })
        .collect();

    if lines.is_empty() {
        return Vec::new();
    }

    let Some(&first) = lines.first() else {
        return Vec::new();
    };
    let header_offsets = extract_column_offsets(
        first,
        &["WHO", "UID", "USER", "PID", "COMM", "WHAT", "WHY", "MODE"],
    );

    let data_lines = if header_offsets.is_some() {
        lines.get(1..).unwrap_or(&[])
    } else {
        lines.as_slice()
    };

    let mut blockers = Vec::new();
    for line in data_lines {
        if let Some(ref offsets) = header_offsets {
            let (Some(&c0), Some(&c1), Some(&c3), Some(&c4), Some(&c5), Some(&c6)) = (
                offsets.first(),
                offsets.get(1),
                offsets.get(3),
                offsets.get(4),
                offsets.get(5),
                offsets.get(6),
            ) else {
                continue;
            };
            let who = slice_chars(line, c0, Some(c1)).trim();
            let pid = slice_chars(line, c3, Some(c4)).trim();
            let comm = slice_chars(line, c4, Some(c5)).trim();
            let what = slice_chars(line, c5, Some(c6)).trim();
            let why_and_mode = slice_chars(line, c6, None).trim();
            // In `systemd-inhibit --list`, long WHY values push the trailing MODE token
            // past the header column offset, so strip the final MODE token safely.
            let why = match why_and_mode.rsplit_once(char::is_whitespace) {
                Some((reason_part, "block" | "delay" | "block-weak" | "block:delay")) => {
                    reason_part.trim()
                }
                _ => match offsets.get(7) {
                    Some(&c7) => slice_chars(line, c6, Some(c7)).trim(),
                    None => why_and_mode,
                },
            };
            if what.is_empty() && who.is_empty() {
                continue;
            }
            let process_or_source = format_inhibit_source(who, comm, pid);
            blockers.push(SleepBlocker {
                category: what.to_string(),
                process_or_source,
                reason: why.to_string(),
            });
        } else {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let (Some(&who), Some(&pid), Some(&comm), Some(&what)) =
                (parts.first(), parts.get(3), parts.get(4), parts.get(5))
            else {
                continue;
            };
            if parts.len() < 7 {
                continue;
            }
            let why_end = parts.len().saturating_sub(1);
            let why = parts.get(6..why_end).unwrap_or(&[]).join(" ");
            blockers.push(SleepBlocker {
                category: what.to_string(),
                process_or_source: format_inhibit_source(who, comm, pid),
                reason: why,
            });
        }
    }

    blockers
}

fn extract_column_offsets(header: &str, names: &[&str]) -> Option<Vec<usize>> {
    let mut offsets = Vec::with_capacity(names.len());
    let mut search_from = 0usize;
    for name in names {
        let rest = header.get(search_from..)?;
        let byte_rel = rest.find(name)?;
        let byte_abs = search_from + byte_rel;
        let char_idx = header.get(..byte_abs)?.chars().count();
        offsets.push(char_idx);
        search_from = byte_abs + name.len();
    }
    Some(offsets)
}

fn slice_chars(s: &str, start_char: usize, end_char: Option<usize>) -> &str {
    let start_byte = s
        .char_indices()
        .nth(start_char)
        .map_or(s.len(), |(idx, _)| idx);
    let end_byte = match end_char {
        Some(end) => s.char_indices().nth(end).map_or(s.len(), |(idx, _)| idx),
        None => s.len(),
    };
    if start_byte >= end_byte {
        return "";
    }
    s.get(start_byte..end_byte).unwrap_or("")
}

fn format_inhibit_source(who: &str, comm: &str, pid: &str) -> String {
    if !who.is_empty() && !pid.is_empty() {
        format!("{who} (pid {pid})")
    } else if !who.is_empty() {
        who.to_string()
    } else if !comm.is_empty() {
        comm.to_string()
    } else {
        "unknown".to_string()
    }
}

/// Parses a Linux XDG `.desktop` autostart entry into a [`StartupEntry`].
///
/// Minimal user override files that omit `Exec=` (for example `[Desktop Entry]\nHidden=true\n`)
/// are preserved with an empty `command` so [`merge_xdg_desktop_entries`] can apply them over
/// matching `/etc/xdg/autostart/*.desktop` entries.
#[must_use]
pub fn parse_xdg_desktop_entry(
    path: &Path,
    scope: StartupScope,
    content: &str,
) -> Option<StartupEntry> {
    let mut in_desktop_entry = false;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut hidden = false;
    let mut gnome_enabled = true;
    let mut saw_hidden = false;
    let mut saw_gnome_enabled = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Name" if name.is_none() => name = Some(value.to_string()),
            "Exec" => exec = Some(value.to_string()),
            "Hidden" => {
                saw_hidden = true;
                hidden = value.eq_ignore_ascii_case("true");
            }
            "X-GNOME-Autostart-enabled" => {
                saw_gnome_enabled = true;
                gnome_enabled = !value.eq_ignore_ascii_case("false");
            }
            _ => {}
        }
    }

    let command = exec.filter(|s| !s.is_empty()).unwrap_or_default();
    if command.is_empty() && !saw_hidden && !saw_gnome_enabled {
        return None;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("entry.desktop");
    let display_name = name
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| file_name.trim_end_matches(".desktop").to_string());
    let executable_path = if command.is_empty() {
        None
    } else {
        extract_executable_path(&command)
    };
    let origin = classify_startup_origin(executable_path.as_deref());
    let scope_tag = scope_tag(scope);

    Some(StartupEntry {
        id: format!("xdg:{scope_tag}:{file_name}"),
        name: display_name,
        command,
        executable_path,
        declared_publisher: None,
        verified_signature: false,
        signature_status: krait_common::security::SignatureStatus::Unknown,
        impact: estimate_startup_impact(origin),
        origin,
        impact_is_estimate: true,
        scope,
        source_kind: "xdg_autostart".to_string(),
        source_location: path.to_string_lossy().into_owned(),
        enabled: !hidden && gnome_enabled,
        requires_elevation: false,
    })
}

/// Merges system (`/etc/xdg/autostart`) and user (`$XDG_CONFIG_HOME/autostart`) XDG entries.
///
/// Minimal user overrides (`command.is_empty()`) shadow the matching system entry's `enabled`
/// state while preserving the system entry's display metadata.
#[must_use]
pub fn merge_xdg_desktop_entries(
    system_entries: Vec<StartupEntry>,
    user_entries: Vec<StartupEntry>,
) -> Vec<StartupEntry> {
    let mut by_name: BTreeMap<String, StartupEntry> = BTreeMap::new();
    for mut sys_entry in system_entries {
        if let Some(file_name) = Path::new(&sys_entry.source_location)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        {
            sys_entry.requires_elevation = false;
            by_name.insert(file_name, sys_entry);
        }
    }

    for user_entry in user_entries {
        let Some(file_name) = Path::new(&user_entry.source_location)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };

        if user_entry.command.is_empty() {
            if let Some(existing) = by_name.get_mut(&file_name) {
                existing.enabled = user_entry.enabled;
                existing.requires_elevation = false;
            }
            continue;
        }
        by_name.insert(file_name, user_entry);
    }

    by_name.into_values().collect()
}

/// Updates an XDG `.desktop` entry's `Hidden` and `X-GNOME-Autostart-enabled` flags.
///
/// Handles arbitrary whitespace around `=` and clears `X-GNOME-Autostart-enabled=false` when
/// re-enabling an entry.
#[must_use]
pub fn update_xdg_desktop_enabled(content: &str, enabled: bool) -> String {
    let mut out = Vec::new();
    let mut in_desktop_entry = false;
    let mut wrote_hidden = false;
    let hidden_line = format!("Hidden={}", !enabled);

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_desktop_entry && !wrote_hidden {
                out.push(hidden_line.clone());
                wrote_hidden = true;
            }
            in_desktop_entry = trimmed == "[Desktop Entry]";
            out.push(line.to_string());
            continue;
        }
        if in_desktop_entry && let Some((key, value)) = trimmed.split_once('=') {
            let key_trimmed = key.trim();
            if key_trimmed == "Hidden" {
                if !wrote_hidden {
                    out.push(hidden_line.clone());
                    wrote_hidden = true;
                }
                continue;
            }
            if key_trimmed == "X-GNOME-Autostart-enabled" {
                if enabled && value.trim().eq_ignore_ascii_case("false") {
                    out.push("X-GNOME-Autostart-enabled=true".to_string());
                } else {
                    out.push(line.to_string());
                }
                continue;
            }
        }
        out.push(line.to_string());
    }

    if in_desktop_entry && !wrote_hidden {
        out.push(hidden_line);
    } else if !wrote_hidden {
        out.push("[Desktop Entry]".to_string());
        out.push(hidden_line);
    }

    let mut joined = out.join("\n");
    joined.push('\n');
    joined
}

/// Parses a macOS `launchd` XML `.plist` agent or daemon definition.
#[must_use]
pub fn parse_launchd_plist(
    path: &Path,
    scope: StartupScope,
    content: &str,
) -> Option<StartupEntry> {
    let value = plist::Value::from_reader_xml(content.as_bytes()).ok()?;
    let dict = value.as_dictionary()?;

    let label = dict
        .get("Label")
        .and_then(plist::Value::as_string)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);

    let program_args: Vec<String> = dict
        .get("ProgramArguments")
        .and_then(plist::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(plist::Value::as_string)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let program = dict
        .get("Program")
        .and_then(plist::Value::as_string)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);

    let executable_path = program_args
        .first()
        .cloned()
        .or_else(|| program.clone())
        .map(PathBuf::from);

    let command = if !program_args.is_empty() {
        program_args
            .iter()
            .map(|arg| {
                if arg.contains(' ') {
                    format!("\"{arg}\"")
                } else {
                    arg.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        program?
    };

    let disabled = dict
        .get("Disabled")
        .and_then(plist::Value::as_boolean)
        .unwrap_or(false);

    let display_name = label.or_else(|| {
        path.file_stem()
            .and_then(|s| s.to_str())
            .map(str::to_string)
    })?;

    let path_str = path.to_string_lossy();
    let is_global_launch_agent = path.parent() == Some(Path::new("/Library/LaunchAgents"));
    let is_system_daemon = matches!(scope, StartupScope::System)
        && (path.parent() == Some(Path::new("/Library/LaunchDaemons"))
            || path_str.contains("LaunchDaemons"));
    let effective_scope = if is_global_launch_agent {
        StartupScope::User
    } else {
        scope
    };
    let source_kind = if is_system_daemon {
        "launchd_daemon"
    } else {
        "launchd_agent"
    };
    let origin = classify_startup_origin(executable_path.as_deref());

    Some(StartupEntry {
        id: format!("launchd:{}:{display_name}", scope_tag(effective_scope)),
        name: display_name,
        command,
        executable_path,
        declared_publisher: None,
        verified_signature: false,
        signature_status: krait_common::security::SignatureStatus::Unknown,
        impact: estimate_startup_impact(origin),
        origin,
        impact_is_estimate: true,
        scope: effective_scope,
        source_kind: source_kind.to_string(),
        source_location: path_str.into_owned(),
        enabled: !disabled,
        requires_elevation: matches!(effective_scope, StartupScope::System),
    })
}

/// Parses macOS 13+ `sfltool dumpbtm` output into startup entries.
#[must_use]
pub fn parse_btm_dump(raw: &str) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    let mut current = BtmRecord::default();
    let mut in_item = false;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.starts_with('#') && line.ends_with(':') {
            if in_item && let Some(entry) = current.into_entry() {
                entries.push(entry);
            }
            current = BtmRecord::default();
            in_item = true;
            continue;
        }
        if !in_item || line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Name" => current.name = Some(value.to_string()),
            "Developer Name" if !value.eq_ignore_ascii_case("(null)") && !value.is_empty() => {
                current.developer = Some(value.to_string());
            }
            "Disposition" => current.disposition = Some(value.to_string()),
            "Identifier" => current.identifier = Some(value.to_string()),
            "URL" => current.url = Some(value.to_string()),
            "Executable Path" => current.executable_path = Some(value.to_string()),
            "Type" => current.item_type = Some(value.to_string()),
            _ => {}
        }
    }

    if in_item && let Some(entry) = current.into_entry() {
        entries.push(entry);
    }

    entries
}

#[derive(Default)]
struct BtmRecord {
    name: Option<String>,
    developer: Option<String>,
    disposition: Option<String>,
    identifier: Option<String>,
    url: Option<String>,
    executable_path: Option<String>,
    item_type: Option<String>,
}

impl BtmRecord {
    fn into_entry(self) -> Option<StartupEntry> {
        let name = self.name.filter(|s| !s.is_empty())?;
        let raw_path = self
            .executable_path
            .or_else(|| {
                self.url
                    .as_deref()
                    .map(|u| decode_file_url_path(u.strip_prefix("file://").unwrap_or(u)))
            })
            .filter(|s| !s.is_empty());

        let command = raw_path
            .clone()
            .or_else(|| self.identifier.clone())
            .unwrap_or_else(|| name.clone());
        let executable_path = raw_path.as_deref().map(PathBuf::from);
        let origin = classify_startup_origin(executable_path.as_deref());

        let enabled = match self.disposition.as_deref() {
            Some(disp) => {
                let lower = disp.to_ascii_lowercase();
                if lower.contains("disabled") {
                    false
                } else {
                    lower.contains("enabled")
                }
            }
            None => true,
        };

        let is_system_daemon = raw_path
            .as_deref()
            .is_some_and(|p| p.starts_with("/Library/LaunchDaemons"))
            || self
                .item_type
                .as_deref()
                .is_some_and(|t| t.to_ascii_lowercase().contains("daemon"));
        let scope = if is_system_daemon {
            StartupScope::System
        } else {
            StartupScope::User
        };

        let id_key = self.identifier.as_deref().unwrap_or(&name);
        Some(StartupEntry {
            id: format!("btm:{}:{id_key}", scope_tag(scope)),
            name,
            command,
            executable_path,
            declared_publisher: self.developer,
            verified_signature: false,
            signature_status: krait_common::security::SignatureStatus::Unknown,
            impact: estimate_startup_impact(origin),
            origin,
            impact_is_estimate: true,
            scope,
            source_kind: "macos_btm".to_string(),
            source_location: self.url.or(raw_path).unwrap_or_default(),
            enabled,
            requires_elevation: matches!(scope, StartupScope::System),
        })
    }
}

/// Parses Windows `schtasks /query /xml` output and extracts logon/boot-triggered startup tasks.
#[must_use]
pub fn parse_schtasks_xml(raw: &str) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    let mut remaining = raw;

    while let Some(task_start) = remaining.find("<Task") {
        let after_start = remaining.get(task_start..).unwrap_or("");
        let Some(task_end_rel) = after_start.find("</Task>") else {
            break;
        };
        let block = after_start
            .get(..task_end_rel + "</Task>".len())
            .unwrap_or("");
        remaining = after_start
            .get(task_end_rel + "</Task>".len()..)
            .unwrap_or("");

        let is_startup_trigger = block.contains("<LogonTrigger") || block.contains("<BootTrigger");
        if !is_startup_trigger {
            continue;
        }

        let Some(command_raw) = extract_xml_tag_text(block, "Command") else {
            continue;
        };
        let command_raw = decode_xml_entities(command_raw.trim());
        if command_raw.is_empty() {
            continue;
        }

        let arguments = extract_xml_tag_text(block, "Arguments")
            .map(|a| decode_xml_entities(a.trim()))
            .unwrap_or_default();
        let command = if arguments.is_empty() {
            command_raw.clone()
        } else {
            format!("{command_raw} {arguments}")
        };

        let uri = extract_xml_tag_text(block, "URI")
            .map(|u| decode_xml_entities(u.trim()))
            .unwrap_or_default();
        let display_name = uri
            .rsplit('\\')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&command_raw)
            .to_string();

        let enabled = extract_xml_tag_text(block, "Settings")
            .and_then(|settings| extract_xml_tag_text(settings, "Enabled"))
            .or_else(|| extract_xml_tag_text(block, "Enabled"))
            .map(|v| !v.trim().eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let author = extract_xml_tag_text(block, "Author")
            .map(|a| decode_xml_entities(a.trim()))
            .filter(|a| !a.is_empty());

        let is_microsoft_system = uri.starts_with("\\Microsoft\\");
        if is_microsoft_system {
            continue;
        }

        let scope = if block.contains("<BootTrigger") {
            StartupScope::System
        } else {
            StartupScope::User
        };
        let executable_path = extract_executable_path(&command_raw);
        let origin = classify_startup_origin(executable_path.as_deref());

        entries.push(StartupEntry {
            id: format!("schtask:{}:{uri}", scope_tag(scope)),
            name: display_name,
            command,
            executable_path,
            declared_publisher: author,
            verified_signature: false,
            signature_status: krait_common::security::SignatureStatus::Unknown,
            impact: estimate_startup_impact(origin),
            origin,
            impact_is_estimate: true,
            scope,
            source_kind: "scheduled_task".to_string(),
            source_location: uri,
            enabled,
            requires_elevation: matches!(scope, StartupScope::System),
        });
    }

    entries
}

fn extract_xml_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start_rel = xml.find(&open)? + open.len();
    let tail = xml.get(start_rel..)?;
    let end_rel = tail.find(&close)?;
    tail.get(..end_rel)
}

fn decode_file_url_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(d1), Some(d2)) = (hex_val(h1), hex_val(h2))
        {
            out.push((d1 << 4) | d2);
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_xml_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Parses `smartctl -j` output into S.M.A.R.T. health records.
#[must_use]
pub fn parse_smartctl_json(raw: &str) -> Vec<SmartHealth> {
    let Ok(root) = serde_json::from_str::<JsonValue>(raw) else {
        return Vec::new();
    };

    let Some(device_id) = root
        .get("device")
        .and_then(|d| d.get("name"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Vec::new();
    };

    let model = root
        .get("model_name")
        .or_else(|| root.get("model_family"))
        .and_then(JsonValue::as_str)
        .unwrap_or("Unknown drive")
        .to_string();

    let Some(healthy) = root
        .get("smart_status")
        .and_then(|s| s.get("passed"))
        .and_then(JsonValue::as_bool)
    else {
        return Vec::new();
    };

    let temperature_celsius = root
        .get("temperature")
        .and_then(|t| t.get("current"))
        .and_then(JsonValue::as_i64)
        .and_then(|v| i32::try_from(v).ok());

    let power_on_hours = root
        .get("power_on_time")
        .and_then(|p| p.get("hours"))
        .and_then(JsonValue::as_u64);

    let nvme_log = root.get("nvme_smart_health_information_log");
    let wear_percent_used = nvme_log
        .and_then(|l| l.get("percentage_used"))
        .and_then(JsonValue::as_u64)
        .and_then(|v| u8::try_from(v).ok());
    let media_errors = nvme_log
        .and_then(|l| l.get("media_errors"))
        .and_then(JsonValue::as_u64);

    vec![SmartHealth {
        device_id: device_id.to_string(),
        model,
        healthy,
        temperature_celsius,
        wear_percent_used,
        power_on_hours,
        media_errors,
    }]
}

/// Parses `ioreg -r -c AppleSmartBattery -a` XML plist output into [`BatteryInfo`].
#[must_use]
pub fn parse_ioreg_battery_plist(raw: &str) -> Option<BatteryInfo> {
    let value = plist::Value::from_reader_xml(raw.as_bytes()).ok()?;
    let dict = match value {
        plist::Value::Array(arr) => arr.into_iter().next()?.into_dictionary()?,
        plist::Value::Dictionary(d) => d,
        _ => return None,
    };

    let current = dict
        .get("CurrentCapacity")
        .and_then(plist::Value::as_unsigned_integer)?;
    let max = dict
        .get("MaxCapacity")
        .and_then(plist::Value::as_unsigned_integer)
        .filter(|&v| v > 0)?;
    let charge_percent = ((current as f64 / max as f64) * 100.0).clamp(0.0, 100.0) as f32;
    let is_charging = dict
        .get("IsCharging")
        .and_then(plist::Value::as_boolean)
        .unwrap_or(false);

    let cycle_count = dict
        .get("CycleCount")
        .and_then(plist::Value::as_unsigned_integer)
        .and_then(|v| u32::try_from(v).ok());

    let design = dict
        .get("DesignCapacity")
        .and_then(plist::Value::as_unsigned_integer)
        .and_then(|v| u32::try_from(v).ok());

    let full = dict
        .get("AppleRawMaxCapacity")
        .or_else(|| dict.get("NominalChargeCapacity"))
        .and_then(plist::Value::as_unsigned_integer)
        .and_then(|v| u32::try_from(v).ok());

    let health_percent = match (full, design) {
        (Some(f), Some(d)) if d > 0 => {
            Some(((f as f64 / d as f64) * 100.0).clamp(0.0, 100.0) as f32)
        }
        _ => None,
    };

    Some(BatteryInfo {
        charge_percent,
        is_charging,
        health_percent,
        cycle_count,
        design_capacity_mwh: design,
        full_charge_capacity_mwh: full,
    })
}

/// Parses Linux `/sys/class/power_supply/BAT*` attribute strings into [`BatteryInfo`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn parse_linux_battery_sysfs(
    capacity: Option<&str>,
    status: Option<&str>,
    cycle_count: Option<&str>,
    energy_full: Option<&str>,
    energy_full_design: Option<&str>,
    charge_full: Option<&str>,
    charge_full_design: Option<&str>,
    voltage_min_design: Option<&str>,
) -> Option<BatteryInfo> {
    let charge_percent = capacity?.trim().parse::<f32>().ok()?.clamp(0.0, 100.0);
    let is_charging = status
        .map(|s| s.trim().eq_ignore_ascii_case("charging"))
        .unwrap_or(false);
    let cycles = cycle_count
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&c| c > 0);

    let (full_mwh, design_mwh) = if let (Some(ef), Some(ed)) = (
        energy_full.and_then(|s| s.trim().parse::<u64>().ok()),
        energy_full_design.and_then(|s| s.trim().parse::<u64>().ok()),
    ) {
        (u32::try_from(ef / 1000).ok(), u32::try_from(ed / 1000).ok())
    } else if let (Some(cf), Some(cd), Some(v)) = (
        charge_full.and_then(|s| s.trim().parse::<u64>().ok()),
        charge_full_design.and_then(|s| s.trim().parse::<u64>().ok()),
        voltage_min_design.and_then(|s| s.trim().parse::<u64>().ok()),
    ) {
        let full = cf.saturating_mul(v) / 1_000_000_000;
        let design = cd.saturating_mul(v) / 1_000_000_000;
        (u32::try_from(full).ok(), u32::try_from(design).ok())
    } else {
        (None, None)
    };

    let health_percent = match (full_mwh, design_mwh) {
        (Some(f), Some(d)) if d > 0 => {
            Some(((f as f64 / d as f64) * 100.0).clamp(0.0, 100.0) as f32)
        }
        _ => None,
    };

    Some(BatteryInfo {
        charge_percent,
        is_charging,
        health_percent,
        cycle_count: cycles,
        design_capacity_mwh: design_mwh,
        full_charge_capacity_mwh: full_mwh,
    })
}

/// Classifies a startup executable path into a coarse origin bucket.
#[must_use]
pub fn classify_startup_origin(exe_path: Option<&Path>) -> StartupOrigin {
    let Some(path) = exe_path else {
        return StartupOrigin::Unknown;
    };
    let lower = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();

    if lower.contains("\\windows\\")
        || lower.starts_with("\\system\\")
        || lower.starts_with("\\usr\\")
        || lower.starts_with("\\bin\\")
        || lower.starts_with("\\sbin\\")
        || lower.starts_with("\\library\\")
    {
        return StartupOrigin::SystemLocation;
    }

    if lower.contains("\\temp\\")
        || lower.contains("\\tmp\\")
        || lower.contains("\\downloads\\")
        || lower.contains("\\appdata\\local\\temp\\")
    {
        return StartupOrigin::UserTempOrDownloads;
    }

    if lower.contains("\\program files\\")
        || lower.contains("\\program files (x86)\\")
        || lower.starts_with("\\applications\\")
        || lower.starts_with("\\opt\\")
    {
        return StartupOrigin::StandardInstallDir;
    }

    if lower.contains("\\users\\") || lower.starts_with("\\home\\") || lower.contains("\\appdata\\")
    {
        return StartupOrigin::UserProfile;
    }

    StartupOrigin::Unknown
}

/// Extracts the leading executable path from a command-line string, supporting quotes.
#[must_use]
pub fn extract_executable_path(command: &str) -> Option<PathBuf> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }

    let first = trimmed.chars().next()?;
    let token = if first == '"' || first == '\'' {
        let rest = trimmed.get(first.len_utf8()..)?;
        let end = rest.find(first)?;
        rest.get(..end)?
    } else {
        trimmed.split_whitespace().next()?
    };

    if token.is_empty() {
        None
    } else {
        Some(PathBuf::from(token))
    }
}

fn estimate_startup_impact(origin: StartupOrigin) -> StartupImpact {
    match origin {
        StartupOrigin::SystemLocation => StartupImpact::Low,
        StartupOrigin::UserTempOrDownloads | StartupOrigin::Unknown => StartupImpact::High,
        StartupOrigin::StandardInstallDir | StartupOrigin::UserProfile => StartupImpact::Medium,
    }
}

fn scope_tag(scope: StartupScope) -> &'static str {
    match scope {
        StartupScope::User => "user",
        StartupScope::System => "system",
    }
}

/// Parsed fields extracted from an NVMe Health Information Log page (at least 168 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvmeHealthLog {
    pub healthy: bool,
    pub temperature_celsius: Option<i32>,
    pub wear_percent_used: Option<u8>,
    pub power_on_hours: Option<u64>,
    pub media_errors: Option<u64>,
}

/// Interprets the 8-byte output `CurrentTaskFile` returned by `ATA_PASS_THROUGH_EX` for
/// ATA `SMART_RETURN_STATUS` (`0xDA`).
///
/// Rejects responses where the ATA Status register (`task_file[6]`) still holds the input
/// command byte (`0xB0`) or reports `BSY` (`0x80`), `DF` (`0x20`), or `ERR` (`0x01`).
#[must_use]
pub fn parse_ata_smart_return_status(task_file: &[u8; 8]) -> Option<bool> {
    let &[_, _, _, cyl_low, cyl_high, _, status, _] = task_file;
    if status == 0xB0 || (status & (0x80 | 0x20 | 0x01)) != 0 {
        return None;
    }
    match (cyl_low, cyl_high) {
        (0x4F, 0xC2) => Some(true),
        (0xF4, 0x2C) => Some(false),
        _ => None,
    }
}

/// Parses a raw NVMe Health Information Log buffer (log page `0x02`).
///
/// Returns `None` when `log` is shorter than the 168 bytes required for media error counters.
#[must_use]
pub fn parse_nvme_health_log(log: &[u8]) -> Option<NvmeHealthLog> {
    if log.len() < 168 {
        return None;
    }
    let critical_warning = *log.first()?;
    let temp_kelvin = u16::from_le_bytes([*log.get(1)?, *log.get(2)?]);
    let temperature_celsius = if temp_kelvin > 200 {
        Some(i32::from(temp_kelvin) - 273)
    } else {
        None
    };
    let wear_percent_used = Some(*log.get(5)?);
    let power_on_hours = Some(u64::from_le_bytes([
        *log.get(128)?,
        *log.get(129)?,
        *log.get(130)?,
        *log.get(131)?,
        *log.get(132)?,
        *log.get(133)?,
        *log.get(134)?,
        *log.get(135)?,
    ]));
    let media_errors = Some(u64::from_le_bytes([
        *log.get(160)?,
        *log.get(161)?,
        *log.get(162)?,
        *log.get(163)?,
        *log.get(164)?,
        *log.get(165)?,
        *log.get(166)?,
        *log.get(167)?,
    ]));
    Some(NvmeHealthLog {
        healthy: critical_warning == 0,
        temperature_celsius,
        wear_percent_used,
        power_on_hours,
        media_errors,
    })
}

/// Decodes Windows CLI command bytes handling UTF-16LE/BE BOM, UTF-8 BOM, valid UTF-8,
/// and BOM-less NUL-interleaved UTF-16LE. Returns `None` when bytes are non-UTF-8 OEM text.
#[must_use]
pub fn decode_windows_cmd_output_strict(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[hi, lo]| u16::from_be_bytes([hi, lo]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return std::str::from_utf8(rest).ok().map(str::to_string);
    }
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let pairs = bytes.as_chunks::<2>().0;
        let odd_zeros = pairs.iter().filter(|&&[_, hi]| hi == 0).count();
        let even_nonzero = pairs.iter().filter(|&&[lo, _]| lo != 0).count();
        if odd_zeros * 4 >= pairs.len() && even_nonzero * 2 >= pairs.len() {
            let units: Vec<u16> = pairs
                .iter()
                .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
                .collect();
            return Some(String::from_utf16_lossy(&units));
        }
    }
    std::str::from_utf8(bytes).ok().map(str::to_string)
}

/// Decodes Windows CLI command bytes, falling back to lossy UTF-8 for unrecognized codepages.
#[must_use]
pub fn decode_windows_cmd_output(bytes: &[u8]) -> String {
    decode_windows_cmd_output_strict(bytes)
        .unwrap_or_else(|| String::from_utf8_lossy(bytes).into_owned())
}

/// Validates that `path` is a direct child file inside one of `allowed_roots`, rejecting
/// relative paths, traversal (`..`), control characters, leading `-`, wrong extensions,
/// symlinks, and Windows reparse points.
pub fn validate_startup_file_in_roots(
    path: &Path,
    allowed_roots: &[&Path],
    required_ext: Option<&str>,
    reject_leading_dash: bool,
    case_insensitive: bool,
) -> KraitResult<PathBuf> {
    let raw = path
        .to_str()
        .ok_or_else(|| KraitError::InvalidInput("startup path is not valid UTF-8".into()))?;
    if raw.trim().is_empty() || raw.contains(['\0', '\r', '\n']) {
        return Err(KraitError::InvalidInput(
            "startup path is empty or contains control characters".into(),
        ));
    }
    if !path.is_absolute() {
        return Err(KraitError::InvalidInput(format!(
            "startup path must be absolute: {raw}"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(KraitError::InvalidInput(format!(
            "startup path traversal rejected: {raw}"
        )));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| KraitError::InvalidInput(format!("invalid startup filename: {raw}")))?;
    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains(['/', '\\', ':'])
    {
        return Err(KraitError::InvalidInput(format!(
            "invalid startup filename: {raw}"
        )));
    }
    if reject_leading_dash && file_name.starts_with('-') {
        return Err(KraitError::InvalidInput(format!(
            "startup filename must not start with '-': {file_name}"
        )));
    }

    if let Some(ext) = required_ext {
        let matches_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case(ext));
        if !matches_ext {
            return Err(KraitError::InvalidInput(format!(
                "startup file must have .{ext} extension: {file_name}"
            )));
        }
    }

    let parent = path
        .parent()
        .ok_or_else(|| KraitError::InvalidInput(format!("startup path has no parent: {raw}")))?;
    let normalize_dir = |p: &Path| -> String {
        let s = p.to_string_lossy();
        let trimmed = s.trim_end_matches(['/', '\\']);
        if case_insensitive {
            trimmed.replace('/', "\\").to_ascii_lowercase()
        } else {
            trimmed.to_string()
        }
    };
    let parent_norm = normalize_dir(parent);
    let in_allowed_root = allowed_roots.iter().any(|root| {
        if normalize_dir(root) == parent_norm {
            return true;
        }
        if let (Ok(cp), Ok(cr)) = (fs::canonicalize(parent), fs::canonicalize(root)) {
            return normalize_dir(&cp) == normalize_dir(&cr);
        }
        false
    });
    if !in_allowed_root {
        return Err(KraitError::InvalidInput(format!(
            "startup path is outside allowed startup directory: {raw}"
        )));
    }

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(KraitError::InvalidInput(format!(
                "startup target must be a regular non-symlink file: {raw}"
            )));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(KraitError::InvalidInput(format!(
                    "startup target must not be a reparse point: {raw}"
                )));
            }
        }
    }

    Ok(path.to_path_buf())
}

/// Resolves the `launchctl` domain (`gui/<uid>` or `system`) for a macOS launchd entry.
///
/// Rejects scope/kind mismatches so `/Library/LaunchAgents` never targets `system`
/// and `/Library/LaunchDaemons` never targets `gui/<uid>`.
pub fn launchd_domain_for_entry(
    source_kind: &str,
    scope: StartupScope,
    uid: u32,
) -> KraitResult<String> {
    match (source_kind, scope) {
        ("launchd_agent", StartupScope::User) => Ok(format!("gui/{uid}")),
        ("launchd_daemon", StartupScope::System) => Ok("system".to_string()),
        _ => Err(KraitError::InvalidInput(format!(
            "invalid launchd source_kind/scope combination: {source_kind} / {scope:?}"
        ))),
    }
}

/// Rejects startup labels (e.g. `launchd` labels) that could inject CLI flags or path traversal.
pub fn validate_startup_label(label: &str) -> KraitResult<()> {
    if label.trim().is_empty()
        || label.starts_with('-')
        || label.contains(['/', '\\', '\0', '\r', '\n'])
        || label.contains("..")
        || label.chars().any(char::is_control)
    {
        return Err(KraitError::InvalidInput(format!(
            "invalid startup label: {label}"
        )));
    }
    Ok(())
}

/// Validates a Linux `systemd` unit name passed to `systemctl enable|disable`.
pub fn validate_systemd_unit_name(unit: &str) -> KraitResult<()> {
    if unit.is_empty()
        || unit.starts_with('-')
        || unit.contains(['/', '\\', '\0', '\r', '\n'])
        || unit.contains("..")
        || unit.chars().any(|c| c.is_whitespace() || c.is_control())
        || !(unit.ends_with(".service") || unit.ends_with(".timer"))
    {
        return Err(KraitError::InvalidInput(format!(
            "invalid systemd unit name: {unit}"
        )));
    }
    Ok(())
}

/// Validates a Windows Task Scheduler URI passed to `schtasks /change /tn`.
pub fn validate_scheduled_task_uri(uri: &str) -> KraitResult<()> {
    if uri.len() < 2
        || !uri.starts_with('\\')
        || uri.contains(['\0', '\r', '\n', '/'])
        || uri.contains("..")
        || uri.chars().any(char::is_control)
    {
        return Err(KraitError::InvalidInput(format!(
            "invalid scheduled task URI: {uri}"
        )));
    }
    Ok(())
}

/// Parses macOS `codesign --verify` / `codesign -dv` combined output into a [`SignatureStatus`].
///
/// Ad-hoc signatures (`Signature=adhoc` or missing `Authority=` lines) are honestly reported
/// as [`SignatureStatus::Unsigned`] rather than [`SignatureStatus::Verified`].
#[must_use]
pub fn parse_codesign_output(exit_ok: bool, stdout: &str, stderr: &str) -> SignatureStatus {
    let combined = format!("{stdout}\n{stderr}");
    let lower = combined.to_ascii_lowercase();

    if lower.contains("code object is not signed at all") || lower.contains("not signed at all") {
        return SignatureStatus::Unsigned;
    }

    for line in combined.lines() {
        let trimmed = line.trim();
        let line_lower = trimmed.to_ascii_lowercase();
        if line_lower.contains("invalid signature")
            || line_lower.contains("a sealed resource is missing or invalid")
            || line_lower.contains("code has been modified")
            || (!exit_ok && line_lower.contains("modified"))
        {
            return SignatureStatus::InvalidOrTampered {
                reason: trimmed.to_string(),
            };
        }
    }

    if !exit_ok {
        return SignatureStatus::Unknown;
    }

    if !lower.contains("valid on disk") {
        return SignatureStatus::Unknown;
    }

    let authorities: Vec<&str> = combined
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Authority="))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .collect();

    if authorities.is_empty() {
        if lower.contains("signature=adhoc") {
            return SignatureStatus::Unsigned;
        }
        return SignatureStatus::Unknown;
    }

    let publisher = authorities.first().map(|value| (*value).to_string());
    let authority = if authorities.len() >= 2 {
        authorities.last().map_or_else(
            || "Apple codesign".to_string(),
            |value| (*value).to_string(),
        )
    } else {
        "Apple codesign".to_string()
    };

    SignatureStatus::Verified {
        publisher,
        authority,
    }
}

/// Parses Linux package-manager ownership and integrity output into a [`SignatureStatus`].
///
/// Supports `dpkg --verify`, `rpm -V`, and `pacman -Qkk`. An empty `pkg_name` or explicit
/// not-owned message maps to [`SignatureStatus::Unsigned`].
#[must_use]
pub fn parse_linux_pkg_verify(
    pkg_manager: &str,
    pkg_name: &str,
    verify_stdout: &str,
    verify_ok: bool,
) -> SignatureStatus {
    let trimmed_pkg = pkg_name.trim();
    let lower_stdout = verify_stdout.to_ascii_lowercase();
    if trimmed_pkg.is_empty()
        || lower_stdout.contains("not owned")
        || lower_stdout.contains("no path found matching pattern")
        || lower_stdout.contains("no package owns")
    {
        return SignatureStatus::Unsigned;
    }

    let mgr_lower = pkg_manager.trim().to_ascii_lowercase();
    for raw_line in verify_stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let line_lower = line.to_ascii_lowercase();

        if mgr_lower == "pacman" {
            if line.contains("MODIFIED")
                || line_lower.contains("checksum mismatch")
                || line_lower.contains("sha256sum mismatch")
                || line_lower.contains("md5sum mismatch")
            {
                return SignatureStatus::InvalidOrTampered {
                    reason: line.to_string(),
                };
            }
            continue;
        }

        if let Some(flags) = line.split_whitespace().next() {
            if flags == "missing" {
                return SignatureStatus::InvalidOrTampered {
                    reason: line.to_string(),
                };
            }
            let is_status_flags = flags.len() >= 3
                && flags.len() <= 10
                && flags.bytes().all(|b| {
                    matches!(
                        b,
                        b'S' | b'M' | b'5' | b'D' | b'L' | b'U' | b'G' | b'T' | b'P' | b'.' | b'?'
                    )
                });
            if is_status_flags && flags.as_bytes().get(2) == Some(&b'5') {
                return SignatureStatus::InvalidOrTampered {
                    reason: line.to_string(),
                };
            }
        }
    }

    if verify_ok {
        if verify_stdout.trim().is_empty() {
            return SignatureStatus::Verified {
                publisher: Some(trimmed_pkg.to_string()),
                authority: pkg_manager.trim().to_string(),
            };
        }
        if mgr_lower == "pacman"
            && verify_stdout.lines().all(|raw_line| {
                let t = raw_line.trim();
                t.is_empty() || t.ends_with("0 altered files")
            })
        {
            return SignatureStatus::Verified {
                publisher: Some(trimmed_pkg.to_string()),
                authority: pkg_manager.trim().to_string(),
            };
        }
    }

    SignatureStatus::Unknown
}

/// Extracts `(start_address, length)` pairs for readable non-special regions in `/proc/<pid>/maps`.
///
/// Skips unreadable mappings, zero-length regions, and kernel pseudo-mappings
/// (`[vvar]`, `[vdso]`, `[vsyscall]`).
#[must_use]
pub fn parse_proc_maps_readable_regions(raw: &str) -> Vec<(u64, u64)> {
    let mut regions = Vec::new();
    for raw_line in raw.lines() {
        let mut parts = raw_line.split_whitespace();
        let Some(range) = parts.next() else {
            continue;
        };
        let Some(perms) = parts.next() else {
            continue;
        };
        if perms.len() != 4 || !perms.starts_with('r') {
            continue;
        }
        // Skip offset, dev, inode.
        let _offset = parts.next();
        let _dev = parts.next();
        let _inode = parts.next();
        if let Some(pathname) = parts.next()
            && matches!(pathname, "[vvar]" | "[vdso]" | "[vsyscall]")
        {
            continue;
        }

        let Some((start_hex, end_hex)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            u64::from_str_radix(start_hex, 16),
            u64::from_str_radix(end_hex, 16),
        ) else {
            continue;
        };
        let Some(len) = end.checked_sub(start) else {
            continue;
        };
        if len == 0 {
            continue;
        }
        regions.push((start, len));
    }
    regions
}

/// Classifies a non-zero Windows `WinVerifyTrust` HRESULT status code into a [`SignatureStatus`].
///
/// File access/locking/offline errors (`CRYPT_E_FILE_ERROR`, `HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION)`,
/// `HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)`, `CRYPT_E_REVOCATION_OFFLINE`) and unknown trust providers
/// (`TRUST_E_PROVIDER_UNKNOWN`) map to [`SignatureStatus::Unknown`] rather than
/// [`SignatureStatus::InvalidOrTampered`]. Missing or unsupported subject formats
/// (`TRUST_E_NOSIGNATURE`, `TRUST_E_SUBJECT_FORM_UNKNOWN`) map to [`SignatureStatus::Unsigned`].
#[must_use]
pub fn classify_wintrust_status(status: i32) -> SignatureStatus {
    const ERROR_SHARING_VIOLATION_HRESULT: i32 = 0x8007_0020_u32 as i32;
    const ERROR_ACCESS_DENIED_HRESULT: i32 = 0x8007_0005_u32 as i32;
    const CRYPT_E_REVOCATION_OFFLINE: i32 = 0x8009_2013_u32 as i32;
    const CRYPT_E_FILE_ERROR: i32 = 0x8009_2003_u32 as i32;
    const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;
    const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B_0004_u32 as i32;
    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
    const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32 as i32;
    const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B_0111_u32 as i32;
    const CERT_E_REVOKED: i32 = 0x800B_010C_u32 as i32;
    const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109_u32 as i32;
    const CRYPT_E_SECURITY_SETTINGS: i32 = 0x8009_2026_u32 as i32;
    const TRUST_E_TIME_STAMP: i32 = 0x8009_6005_u32 as i32;
    const CERT_E_EXPIRED: i32 = 0x800B_0101_u32 as i32;
    const CERT_E_CHAINING: i32 = 0x800B_010A_u32 as i32;
    const TRUST_E_COUNTER_SIGNER: i32 = 0x8009_6003_u32 as i32;

    match status {
        ERROR_SHARING_VIOLATION_HRESULT
        | ERROR_ACCESS_DENIED_HRESULT
        | CRYPT_E_REVOCATION_OFFLINE
        | CRYPT_E_FILE_ERROR
        | TRUST_E_PROVIDER_UNKNOWN => SignatureStatus::Unknown,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN => SignatureStatus::Unsigned,
        TRUST_E_BAD_DIGEST => SignatureStatus::InvalidOrTampered {
            reason: "File digest mismatch (TRUST_E_BAD_DIGEST)".to_string(),
        },
        TRUST_E_EXPLICIT_DISTRUST => SignatureStatus::InvalidOrTampered {
            reason: "Explicitly distrusted signature (TRUST_E_EXPLICIT_DISTRUST)".to_string(),
        },
        TRUST_E_SUBJECT_NOT_TRUSTED => SignatureStatus::InvalidOrTampered {
            reason: "Signature is not trusted (TRUST_E_SUBJECT_NOT_TRUSTED)".to_string(),
        },
        CERT_E_REVOKED => SignatureStatus::InvalidOrTampered {
            reason: "Signing certificate was revoked (CERT_E_REVOKED)".to_string(),
        },
        CERT_E_UNTRUSTEDROOT => SignatureStatus::InvalidOrTampered {
            reason: "Signing certificate chains to an untrusted root (CERT_E_UNTRUSTEDROOT)"
                .to_string(),
        },
        CRYPT_E_SECURITY_SETTINGS => SignatureStatus::InvalidOrTampered {
            reason: "Signature blocked by security settings (CRYPT_E_SECURITY_SETTINGS)"
                .to_string(),
        },
        TRUST_E_TIME_STAMP => SignatureStatus::InvalidOrTampered {
            reason: "Invalid signature timestamp (TRUST_E_TIME_STAMP)".to_string(),
        },
        CERT_E_EXPIRED => SignatureStatus::InvalidOrTampered {
            reason: "Signing certificate has expired (CERT_E_EXPIRED)".to_string(),
        },
        CERT_E_CHAINING => SignatureStatus::InvalidOrTampered {
            reason: "Signing certificate chain could not be built (CERT_E_CHAINING)".to_string(),
        },
        TRUST_E_COUNTER_SIGNER => SignatureStatus::InvalidOrTampered {
            reason: "Countersigner verification failed (TRUST_E_COUNTER_SIGNER)".to_string(),
        },
        other => SignatureStatus::InvalidOrTampered {
            reason: format!("WinVerifyTrust failed with status 0x{:08x}", other as u32),
        },
    }
}

const PROTECTED_SECURITY_DOMAINS: &[&str] = &[
    "microsoft.com",
    "windowsupdate.com",
    "virustotal.com",
    "malwarebytes.com",
    "kaspersky.com",
    "bitdefender.com",
    "apple.com",
    "github.com",
    "avast.com",
    "avg.com",
    "eset.com",
    "norton.com",
    "mcafee.com",
    "sophos.com",
    "crowdstrike.com",
    "sentinelone.com",
    "symantec.com",
    "trendmicro.com",
    "drweb.com",
    "abuse.ch",
    "clamav.net",
    "ubuntu.com",
    "debian.org",
    "archlinux.org",
    "fedoraproject.org",
    "mozilla.org",
];

const LOCALHOST_ALIASES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "localhost4",
    "localhost4.localdomain4",
    "localhost6",
    "localhost6.localdomain6",
    "ip6-localhost",
    "ip6-loopback",
    "broadcasthost",
];

fn normalize_domain(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_localhost_alias(host: &str) -> bool {
    let norm = normalize_domain(host);
    LOCALHOST_ALIASES.contains(&norm.as_str())
}

fn is_protected_security_domain(host: &str) -> bool {
    let norm = normalize_domain(host);
    if norm.is_empty() || is_localhost_alias(&norm) {
        return false;
    }
    PROTECTED_SECURITY_DOMAINS.iter().any(|&protected| {
        norm == protected
            || norm
                .strip_suffix(protected)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// Deterministic finding ID for a `HostsHijack` tamper finding or repair target.
///
/// Accepts either `"<ip> <domain>"` (canonical [`TamperFinding::target`]) or `"<domain>"`.
#[must_use]
pub fn hosts_tamper_finding_id(target_entry: &str) -> String {
    let tokens: Vec<&str> = target_entry.split_whitespace().collect();
    match tokens.as_slice() {
        [ip, host] => format!("tamper:hosts:{}:{}", normalize_domain(host), ip.trim()),
        [host] => format!("tamper:hosts:{}", normalize_domain(host)),
        _ => format!("tamper:hosts:{}", target_entry.trim()),
    }
}

/// Deterministic finding ID for a `DefenderExclusion` tamper finding or repair target.
#[must_use]
pub fn defender_tamper_finding_id(category: &str, value: &str) -> String {
    let norm_cat = category.trim().to_ascii_lowercase();
    let norm_val = value.trim().to_ascii_lowercase();
    if norm_cat.is_empty() {
        format!("tamper:defender:{norm_val}")
    } else {
        format!("tamper:defender:{norm_cat}:{norm_val}")
    }
}

/// Deterministic finding ID for an `LdSoPreload` tamper finding or repair target.
#[must_use]
pub fn ld_so_preload_finding_id(entry: &str) -> String {
    format!("tamper:ld_so_preload:{}", entry.trim())
}

/// Resolves which Defender exclusion `(category, exact_value)` entries match `target`
/// (optionally filtered by `requested_category`), matching values case-insensitively.
#[must_use]
pub fn resolve_defender_exclusion_categories(
    entries: &[(String, String)],
    requested_category: &str,
    target: &str,
) -> Vec<(String, String)> {
    let req_cat = requested_category.trim();
    let clean_target = target.trim();
    if clean_target.is_empty() {
        return Vec::new();
    }
    entries
        .iter()
        .filter(|(cat, val)| {
            (req_cat.is_empty() || cat.trim().eq_ignore_ascii_case(req_cat))
                && val.trim().eq_ignore_ascii_case(clean_target)
        })
        .map(|(cat, val)| (cat.trim().to_string(), val.clone()))
        .collect()
}

/// Maps a Windows Defender exclusion category name to its `Remove-MpPreference` parameter flag.
#[must_use]
pub fn defender_ps_param_for_category(category: &str) -> Option<&'static str> {
    match category.trim().to_ascii_lowercase().as_str() {
        "path" | "paths" | "exclusionpath" => Some("-ExclusionPath"),
        "extension" | "extensions" | "exclusionextension" => Some("-ExclusionExtension"),
        "process" | "processes" | "exclusionprocess" => Some("-ExclusionProcess"),
        _ => None,
    }
}

/// Parses an OS `hosts` file and flags redirects of security, antivirus, or OS-update domains.
///
/// Comments, blank lines, optional leading UTF-8 BOM, and standard `localhost` mappings are
/// handled cleanly.
#[must_use]
pub fn parse_hosts_tampering(contents: &str) -> Vec<TamperFinding> {
    let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
    let mut findings = Vec::new();
    for raw_line in contents.lines() {
        let code_part = raw_line
            .split_once('#')
            .map_or(raw_line, |(before, _)| before)
            .trim();
        if code_part.is_empty() {
            continue;
        }
        let mut tokens = code_part.split_whitespace();
        let Some(ip_str) = tokens.next() else {
            continue;
        };
        if ip_str.parse::<IpAddr>().is_err() {
            continue;
        }
        for host in tokens {
            let domain = normalize_domain(host);
            if !is_protected_security_domain(&domain) {
                continue;
            }
            let target = format!("{ip_str} {domain}");
            findings.push(TamperFinding {
                id: hosts_tamper_finding_id(&target),
                kind: TamperKind::HostsHijack,
                severity: TamperSeverity::Critical,
                target,
                repairable: true,
                summary: LocalizedText::new("tamper.hosts_hijack")
                    .with_param("domain", &domain)
                    .with_param("ip", ip_str),
                technical_detail: raw_line.trim().to_string(),
            });
        }
    }
    findings
}

/// Removes ONLY the matching hijacked security-domain entry from a `hosts` file while preserving
/// comments, `localhost` lines, and unrelated user entries.
///
/// Never removes `localhost` lines or unrelated non-security entries.
#[must_use]
pub fn remove_hosts_hijack_line(contents: &str, target_entry: &str) -> (String, bool) {
    let target_tokens: Vec<&str> = target_entry.split_whitespace().collect();
    let (target_ip, target_host) = match target_tokens.as_slice() {
        [ip, host] => (Some(*ip), normalize_domain(host)),
        [host] => (None, normalize_domain(host)),
        _ => return (contents.to_string(), false),
    };

    if target_host.is_empty()
        || is_localhost_alias(&target_host)
        || !is_protected_security_domain(&target_host)
    {
        return (contents.to_string(), false);
    }

    let line_ending = if contents.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let trailing_newline = contents.ends_with('\n');

    let mut out_lines: Vec<String> = Vec::new();
    let mut removed = false;

    for (line_idx, raw_line) in contents.lines().enumerate() {
        let (line_bom, effective_line) = if line_idx == 0 {
            match raw_line.strip_prefix('\u{feff}') {
                Some(rest) => ("\u{feff}", rest),
                None => ("", raw_line),
            }
        } else {
            ("", raw_line)
        };
        let (code_raw, comment_part) = match effective_line.split_once('#') {
            Some((before, after)) => (before, Some(after)),
            None => (effective_line, None),
        };
        let code_trimmed = code_raw.trim();
        if code_trimmed.is_empty() {
            out_lines.push(raw_line.to_string());
            continue;
        }

        let mut tokens = code_trimmed.split_whitespace();
        let Some(ip_str) = tokens.next() else {
            out_lines.push(raw_line.to_string());
            continue;
        };
        if ip_str.parse::<IpAddr>().is_err() {
            out_lines.push(raw_line.to_string());
            continue;
        }

        let ip_matches = match target_ip {
            Some(expected_ip) => ip_str.eq_ignore_ascii_case(expected_ip),
            None => true,
        };
        let hosts: Vec<&str> = tokens.collect();
        let has_target_host =
            ip_matches && hosts.iter().any(|h| normalize_domain(h) == target_host);

        if !has_target_host {
            out_lines.push(raw_line.to_string());
            continue;
        }

        let remaining_hosts: Vec<&str> = hosts
            .into_iter()
            .filter(|h| normalize_domain(h) != target_host)
            .collect();
        removed = true;

        if !remaining_hosts.is_empty() {
            // Preserve legitimate co-located hosts (such as `localhost`) on the same line,
            // along with any leading UTF-8 BOM on line 1.
            let mut rebuilt = format!("{line_bom}{ip_str} {}", remaining_hosts.join(" "));
            if let Some(comment) = comment_part {
                rebuilt.push_str(" #");
                rebuilt.push_str(comment);
            }
            out_lines.push(rebuilt);
        }
    }

    if !removed {
        return (contents.to_string(), false);
    }

    let mut result = out_lines.join(line_ending);
    if trailing_newline && !result.is_empty() {
        result.push_str(line_ending);
    }
    (result, true)
}

fn is_na_token(token: &str) -> bool {
    let lower = token.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "n/a" | "[n/a]" | "[not supported]" | "not supported" | "-" | "none"
    )
}

fn parse_gpu_percent(token: &str) -> Option<Option<f32>> {
    let trimmed = token.trim();
    if is_na_token(trimmed) {
        return Some(None);
    }
    let cleaned = trimmed.trim_end_matches('%').trim();
    let val = cleaned.parse::<f32>().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    Some(Some(val.clamp(0.0, 100.0)))
}

fn parse_gpu_mem_bytes(token: &str) -> Option<Option<u64>> {
    let trimmed = token.trim();
    if is_na_token(trimmed) {
        return Some(None);
    }
    let lower = trimmed.to_ascii_lowercase();
    let (num_str, multiplier): (&str, u64) = if let Some(s) = lower.strip_suffix("gib") {
        (s.trim(), 1024 * 1024 * 1024)
    } else if let Some(s) = lower.strip_suffix("gb") {
        (s.trim(), 1024 * 1024 * 1024)
    } else if let Some(s) = lower.strip_suffix("mib") {
        (s.trim(), 1024 * 1024)
    } else if let Some(s) = lower.strip_suffix("mb") {
        (s.trim(), 1024 * 1024)
    } else if let Some(s) = lower.strip_suffix("kib") {
        (s.trim(), 1024)
    } else if let Some(s) = lower.strip_suffix("kb") {
        (s.trim(), 1024)
    } else if let Some(s) = lower.strip_suffix('b') {
        (s.trim(), 1)
    } else {
        // Default `nvidia-smi --format=csv,noheader,nounits` unit is MiB.
        (lower.as_str(), 1024 * 1024)
    };

    let parsed = if let Ok(v) = num_str.parse::<u64>() {
        v.saturating_mul(multiplier)
    } else if let Ok(f) = num_str.parse::<f64>()
        && f.is_finite()
        && f >= 0.0
    {
        (f * (multiplier as f64)).round() as u64
    } else {
        return None;
    };
    Some(Some(parsed))
}

fn parse_gpu_temp(token: &str) -> Option<Option<i16>> {
    let trimmed = token.trim();
    if is_na_token(trimmed) {
        return Some(None);
    }
    let cleaned = trimmed
        .trim_end_matches('C')
        .trim_end_matches('c')
        .trim_end_matches('°')
        .trim();
    let val = cleaned.parse::<i16>().ok()?;
    if !(-50..=200).contains(&val) {
        return None;
    }
    Some(Some(val))
}

fn infer_gpu_vendor(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.contains("nvidia")
        || lower.contains("geforce")
        || lower.contains("quadro")
        || lower.contains("tesla")
        || lower.contains("rtx")
        || lower.contains("gtx")
    {
        "NVIDIA".to_string()
    } else if lower.contains("amd") || lower.contains("radeon") {
        "AMD".to_string()
    } else if lower.contains("intel") {
        "Intel".to_string()
    } else if lower.contains("apple") {
        "Apple".to_string()
    } else {
        "NVIDIA".to_string()
    }
}

/// Parses `nvidia-smi --query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu --format=csv,noheader,nounits`
/// output into [`GpuMetrics`] rows, safely skipping headers and malformed lines.
#[must_use]
pub fn parse_nvidia_smi_csv(output: &str) -> Vec<GpuMetrics> {
    let mut gpus = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if cols.len() < 5 {
            continue;
        }
        let (Some(&name), Some(&util_col), Some(&used_col), Some(&total_col), Some(&temp_col)) = (
            cols.first(),
            cols.get(1),
            cols.get(2),
            cols.get(3),
            cols.get(4),
        ) else {
            continue;
        };
        if name.is_empty() || name.eq_ignore_ascii_case("name") {
            continue;
        }

        let (
            Some(utilization_percent),
            Some(memory_used_bytes),
            Some(memory_total_bytes),
            Some(temperature_celsius),
        ) = (
            parse_gpu_percent(util_col),
            parse_gpu_mem_bytes(used_col),
            parse_gpu_mem_bytes(total_col),
            parse_gpu_temp(temp_col),
        )
        else {
            continue;
        };

        if utilization_percent.is_none()
            && memory_used_bytes.is_none()
            && memory_total_bytes.is_none()
            && temperature_celsius.is_none()
        {
            continue;
        }

        gpus.push(GpuMetrics {
            name: name.to_string(),
            vendor: infer_gpu_vendor(name),
            utilization_percent,
            memory_used_bytes,
            memory_total_bytes,
            temperature_celsius,
        });
    }
    gpus
}

/// Parses Linux AMD/Intel DRM sysfs attributes into a [`GpuMetrics`] entry.
#[must_use]
pub fn parse_linux_amdgpu_sysfs(
    name: &str,
    vendor: &str,
    busy_percent: Option<&str>,
    vram_used: Option<&str>,
    vram_total: Option<&str>,
    temp_millic: Option<&str>,
) -> Option<GpuMetrics> {
    let utilization_percent = busy_percent
        .and_then(|s| s.trim().parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v.clamp(0.0, 100.0));
    let memory_used_bytes = vram_used.and_then(|s| s.trim().parse::<u64>().ok());
    let memory_total_bytes = vram_total.and_then(|s| s.trim().parse::<u64>().ok());
    let temperature_celsius = temp_millic
        .and_then(|s| s.trim().parse::<i64>().ok())
        .map(|mc| mc / 1000)
        .and_then(|c| i16::try_from(c).ok())
        .filter(|c| (-50..=200).contains(c));

    if utilization_percent.is_none()
        && memory_used_bytes.is_none()
        && memory_total_bytes.is_none()
        && temperature_celsius.is_none()
    {
        return None;
    }

    Some(GpuMetrics {
        name: name.to_string(),
        vendor: vendor.to_string(),
        utilization_percent,
        memory_used_bytes,
        memory_total_bytes,
        temperature_celsius,
    })
}

/// Parses macOS `ioreg -r -d 1 -w 0 -c IOAccelerator -a` XML plist output into [`GpuMetrics`].
#[must_use]
pub fn parse_macos_gpu_plist(raw: &str) -> Vec<GpuMetrics> {
    let Ok(value) = plist::Value::from_reader_xml(raw.as_bytes()) else {
        return Vec::new();
    };
    let items: Vec<plist::Dictionary> = match value {
        plist::Value::Array(arr) => arr
            .into_iter()
            .filter_map(plist::Value::into_dictionary)
            .collect(),
        plist::Value::Dictionary(d) => vec![d],
        _ => return Vec::new(),
    };

    let mut out = Vec::new();
    for dict in items {
        let name = dict
            .get("model")
            .or_else(|| dict.get("IOClass"))
            .and_then(plist::Value::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("macOS GPU")
            .to_string();

        let stats = dict
            .get("PerformanceStatistics")
            .and_then(plist::Value::as_dictionary);

        let utilization_percent = stats
            .and_then(|s| {
                s.get("Device Utilization %")
                    .or_else(|| s.get("Renderer Utilization %"))
            })
            .and_then(plist::Value::as_unsigned_integer)
            .map(|v| (v as f32).clamp(0.0, 100.0));

        let memory_used_bytes = stats
            .and_then(|s| {
                s.get("In use system memory")
                    .or_else(|| s.get("vramUsedBytes"))
            })
            .and_then(plist::Value::as_unsigned_integer);

        let memory_total_bytes = stats
            .and_then(|s| s.get("Alloc system memory"))
            .and_then(plist::Value::as_unsigned_integer);

        if utilization_percent.is_none()
            && memory_used_bytes.is_none()
            && memory_total_bytes.is_none()
        {
            continue;
        }

        let vendor = if name.to_ascii_lowercase().contains("amd")
            || name.to_ascii_lowercase().contains("radeon")
        {
            "AMD"
        } else if name.to_ascii_lowercase().contains("intel") {
            "Intel"
        } else {
            "Apple"
        };

        out.push(GpuMetrics {
            name,
            vendor: vendor.to_string(),
            utilization_percent,
            memory_used_bytes,
            memory_total_bytes,
            temperature_celsius: None,
        });
    }
    out
}

const HIGH_RISK_DEFENDER_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".scr",
    ".com", ".pif", ".msi", ".sys", ".ocx", ".*", "*",
];

const HIGH_RISK_DEFENDER_PROCESSES: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msiexec.exe",
    "svchost.exe",
    "explorer.exe",
    "*",
];

fn is_broad_defender_path(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return false;
    }
    let norm = trimmed.replace('/', "\\").to_ascii_lowercase();
    let stripped = norm.trim_end_matches('\\');

    if stripped == "*" || stripped == "\\" || stripped == "." {
        return true;
    }

    // Drive roots such as `C:`, `C:\`, `D:\*`
    let bytes = stripped.as_bytes();
    if bytes.len() == 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return true;
    }
    if bytes.len() == 4
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1..4) == Some(b":\\*")
    {
        return true;
    }

    // Environment-variable broad roots
    for env_token in [
        "%temp%",
        "%tmp%",
        "%appdata%",
        "%localappdata%",
        "%programdata%",
        "%userprofile%",
        "%public%",
        "%windir%",
        "%systemroot%",
        "%systemdrive%",
    ] {
        if stripped.contains(env_token) {
            return true;
        }
    }

    // High-risk staging directories anywhere in path
    let segments: Vec<&str> = stripped.split('\\').filter(|s| !s.is_empty()).collect();
    if segments.iter().any(|&seg| {
        matches!(
            seg,
            "temp" | "tmp" | "appdata" | "downloads" | "programdata"
        )
    }) {
        return true;
    }

    // Broad top-level OS/user directories: `C:\Users`, `C:\Users\<name>`, `C:\Windows`, `C:\Program Files`
    let after_drive: &[&str] = match segments.first() {
        Some(first) if first.len() == 2 && first.ends_with(':') => segments.get(1..).unwrap_or(&[]),
        _ => segments.as_slice(),
    };
    matches!(
        after_drive,
        ["users"]
            | ["users", _]
            | ["windows"]
            | ["windows", "system32"]
            | ["windows", "syswow64"]
            | ["program files"]
            | ["program files (x86)"]
    )
}

fn is_high_risk_defender_extension(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "*" || trimmed == ".*" {
        return true;
    }
    let with_dot = if trimmed.starts_with('.') {
        trimmed
    } else {
        format!(".{trimmed}")
    };
    HIGH_RISK_DEFENDER_EXTENSIONS.contains(&with_dot.as_str())
}

fn is_high_risk_defender_process(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"').to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed.as_str());
    HIGH_RISK_DEFENDER_PROCESSES.contains(&base)
}

/// Checks whether a single `(category, value)` Windows Defender exclusion is broad or high-risk.
#[must_use]
pub fn is_high_risk_defender_exclusion(category: &str, value: &str) -> bool {
    match category.trim().to_ascii_lowercase().as_str() {
        "path" | "paths" | "exclusionpath" => is_broad_defender_path(value),
        "extension" | "extensions" | "exclusionextension" => is_high_risk_defender_extension(value),
        "process" | "processes" | "exclusionprocess" => is_high_risk_defender_process(value),
        _ => {
            is_broad_defender_path(value)
                || is_high_risk_defender_extension(value)
                || is_high_risk_defender_process(value)
        }
    }
}

/// Evaluates Windows Defender `(category, value)` exclusions and flags broad or high-risk entries.
#[must_use]
pub fn parse_defender_exclusions(entries: &[(String, String)]) -> Vec<TamperFinding> {
    let mut findings = Vec::new();
    for (category, raw_value) in entries {
        let value = raw_value.trim();
        if value.is_empty() || !is_high_risk_defender_exclusion(category, value) {
            continue;
        }
        findings.push(TamperFinding {
            id: defender_tamper_finding_id(category, value),
            kind: TamperKind::DefenderExclusion,
            severity: TamperSeverity::Critical,
            target: value.to_string(),
            repairable: true,
            summary: LocalizedText::new("tamper.defender_exclusion").with_param("target", value),
            technical_detail: format!("Windows Defender {category} exclusion: {value}"),
        });
    }
    findings
}

/// Parses macOS `spctl --status` and `csrutil status` outputs into [`TamperFinding`] items.
#[must_use]
pub fn parse_spctl_and_csrutil(
    spctl_out: Option<&str>,
    csrutil_out: Option<&str>,
) -> Vec<TamperFinding> {
    let mut findings = Vec::new();

    if let Some(spctl) = spctl_out {
        let lower = spctl.to_ascii_lowercase();
        if lower.contains("assessments disabled") {
            findings.push(TamperFinding {
                id: "tamper:macos:gatekeeper".to_string(),
                kind: TamperKind::GatekeeperDisabled,
                severity: TamperSeverity::Critical,
                target: "Gatekeeper".to_string(),
                repairable: false,
                summary: LocalizedText::new("tamper.gatekeeper_disabled"),
                technical_detail: spctl.trim().to_string(),
            });
        }
    }

    if let Some(csrutil) = csrutil_out {
        let lower = csrutil.to_ascii_lowercase();
        if lower.contains("system integrity protection status: disabled")
            || lower.contains("status: disabled")
        {
            findings.push(TamperFinding {
                id: "tamper:macos:sip".to_string(),
                kind: TamperKind::SipDisabled,
                severity: TamperSeverity::Critical,
                target: "SIP".to_string(),
                repairable: false,
                summary: LocalizedText::new("tamper.sip_disabled"),
                technical_detail: csrutil.trim().to_string(),
            });
        }
    }

    findings
}

/// Parses Linux `/etc/ld.so.preload` contents and flags every injected shared library entry.
#[must_use]
pub fn parse_ld_so_preload(contents: &str) -> Vec<TamperFinding> {
    let mut findings = Vec::new();
    for raw_line in contents.lines() {
        let code_part = raw_line
            .split_once('#')
            .map_or(raw_line, |(before, _)| before)
            .trim();
        if code_part.is_empty() {
            continue;
        }
        for entry in code_part.split(|c: char| c.is_whitespace() || c == ':') {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            findings.push(TamperFinding {
                id: ld_so_preload_finding_id(trimmed),
                kind: TamperKind::LdSoPreload,
                severity: TamperSeverity::Critical,
                target: trimmed.to_string(),
                repairable: true,
                summary: LocalizedText::new("tamper.ld_so_preload").with_param("target", trimmed),
                technical_detail: raw_line.trim().to_string(),
            });
        }
    }
    findings
}

/// Removes ONLY the matching library entry from `/etc/ld.so.preload` contents while preserving
/// comments and any other lines.
#[must_use]
pub fn remove_ld_so_preload_entry(contents: &str, target_entry: &str) -> (String, bool) {
    let target = target_entry.trim();
    if target.is_empty() || target.contains(['\0', '\r', '\n']) {
        return (contents.to_string(), false);
    }

    let trailing_newline = contents.ends_with('\n');
    let mut out_lines: Vec<String> = Vec::new();
    let mut removed = false;

    for raw_line in contents.lines() {
        let (code_raw, comment_part) = match raw_line.split_once('#') {
            Some((before, after)) => (before, Some(after)),
            None => (raw_line, None),
        };
        let code_trimmed = code_raw.trim();
        if code_trimmed.is_empty() {
            out_lines.push(raw_line.to_string());
            continue;
        }

        let entries: Vec<&str> = code_trimmed
            .split(|c: char| c.is_whitespace() || c == ':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !entries.contains(&target) {
            out_lines.push(raw_line.to_string());
            continue;
        }

        removed = true;
        let remaining: Vec<&str> = entries.into_iter().filter(|&e| e != target).collect();
        if !remaining.is_empty() {
            let mut rebuilt = remaining.join(" ");
            if let Some(comment) = comment_part {
                rebuilt.push_str(" #");
                rebuilt.push_str(comment);
            }
            out_lines.push(rebuilt);
        }
    }

    if !removed {
        return (contents.to_string(), false);
    }

    let mut result = out_lines.join("\n");
    if trailing_newline && !result.is_empty() {
        result.push('\n');
    }
    (result, true)
}

/// Parses macOS `ioreg -c IOHIDSystem -d 4` output for `"HIDIdleTime"` (nanoseconds) into seconds.
#[must_use]
pub fn parse_ioreg_hid_idle_secs(output: &str) -> Option<u64> {
    for line in output.lines() {
        if !line.contains("HIDIdleTime") {
            continue;
        }
        let Some((_, rhs)) = line.split_once('=') else {
            continue;
        };
        if let Ok(nanos) = rhs.trim().parse::<u64>() {
            return Some(nanos / 1_000_000_000);
        }
    }
    None
}

/// Parses Linux `xprintidle` millisecond output into whole idle seconds.
#[must_use]
pub fn parse_xprintidle_ms(output: &str) -> Option<u64> {
    output.trim().parse::<u64>().ok().map(|ms| ms / 1000)
}

/// Parses GNOME Mutter `GetIdletime` (`(uint64 12345,)`) millisecond output into whole idle seconds.
#[must_use]
pub fn parse_gnome_idle_ms(output: &str) -> Option<u64> {
    let digits: String = output
        .split_once("uint64")
        .map_or(output, |(_, tail)| tail)
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok().map(|ms| ms / 1000)
}

/// Parses Windows `sc.exe query KraitGuard` output and exit code into `(installed, running)`.
///
/// Works across localized Windows editions (English `STATE`, Russian `СОСТОЯНИЕ`, Spanish
/// `ESTADO`, etc.) by inspecting the invariant numeric state code and English enum token
/// (`: 4  RUNNING`) rather than matching localized field labels.
#[must_use]
pub fn parse_windows_sc_query(output: &str, exit_code: Option<i32>) -> (bool, bool) {
    if exit_code == Some(1060) {
        return (false, false);
    }
    let upper = output.to_ascii_uppercase();
    if upper.contains("1060:") || upper.contains("FAILED 1060") {
        return (false, false);
    }
    let installed = !upper.trim().is_empty()
        && (exit_code == Some(0)
            || upper.contains(WINDOWS_SERVICE_NAME.to_ascii_uppercase().as_str()));
    if !installed {
        return (false, false);
    }
    let running = upper.lines().any(|line| {
        let Some((_, rhs)) = line.split_once(':') else {
            return false;
        };
        let mut tokens = rhs.split_whitespace();
        matches!((tokens.next(), tokens.next()), (Some("4"), Some("RUNNING")))
            || rhs.split_whitespace().any(|tok| tok == "RUNNING")
    });
    (true, running)
}

/// Validates a `kraitd` binary path before rendering service manifests or registering an OS service.
///
/// Rejects relative paths, `..` traversal, control characters, XML/shell metacharacters,
/// missing files, directories, symlinks, and Windows reparse points.
pub fn validate_daemon_binary_path(daemon_binary: &Path) -> KraitResult<PathBuf> {
    let raw = daemon_binary
        .to_str()
        .ok_or_else(|| KraitError::InvalidInput("daemon binary path must be valid UTF-8".into()))?;
    if raw.trim().is_empty()
        || raw.chars().any(char::is_control)
        || raw.contains(['<', '>', '&', '"', '\'', '`', '$', ';', '|', '%'])
    {
        return Err(KraitError::InvalidInput(
            "daemon binary path contains forbidden characters".into(),
        ));
    }
    if !daemon_binary.is_absolute() {
        return Err(KraitError::InvalidInput(format!(
            "daemon binary path must be absolute: {raw}"
        )));
    }
    if daemon_binary
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(KraitError::InvalidInput(format!(
            "daemon binary path must not contain traversal: {raw}"
        )));
    }
    let meta = fs::symlink_metadata(daemon_binary).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            KraitError::NotFound(format!("daemon binary not found: {raw}"))
        } else {
            KraitError::Io(err)
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(KraitError::InvalidInput(format!(
            "daemon binary must be a regular non-symlink file: {raw}"
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(KraitError::InvalidInput(format!(
                "daemon binary must not be a reparse point: {raw}"
            )));
        }
    }
    Ok(daemon_binary.to_path_buf())
}

/// Renders the fixed-identity macOS LaunchDaemon XML plist for [`MACOS_LAUNCHD_LABEL`].
pub fn render_macos_launchd_plist(daemon_binary: &Path) -> KraitResult<String> {
    let raw = daemon_binary
        .to_str()
        .ok_or_else(|| KraitError::InvalidInput("daemon binary path must be valid UTF-8".into()))?;
    if raw.trim().is_empty()
        || raw.chars().any(char::is_control)
        || raw.contains(['<', '>', '&', '"', '\'', '%'])
    {
        return Err(KraitError::InvalidInput(
            "daemon binary path contains forbidden XML or control characters".into(),
        ));
    }
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{MACOS_LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{raw}</string>
    <string>--service</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
"#
    ))
}

/// Renders the Windows Service Control Manager `binPath=` value for [`WINDOWS_SERVICE_NAME`].
///
/// Passes `--service` so `kraitd` registers with the Windows SCM dispatcher (`StartServiceCtrlDispatcherW`).
pub fn render_windows_service_bin_path(daemon_binary: &Path) -> KraitResult<String> {
    let raw = daemon_binary
        .to_str()
        .ok_or_else(|| KraitError::InvalidInput("daemon binary path must be valid UTF-8".into()))?;
    if raw.trim().is_empty()
        || raw.chars().any(char::is_control)
        || raw.contains(['<', '>', '&', '"', '\'', '`', '$', ';', '|', '%'])
    {
        return Err(KraitError::InvalidInput(
            "daemon binary path contains forbidden service or control characters".into(),
        ));
    }
    Ok(format!("\"{raw}\" --service"))
}

/// Renders the fixed-identity Linux systemd unit file for [`LINUX_SYSTEMD_UNIT`].
pub fn render_linux_systemd_unit(daemon_binary: &Path) -> KraitResult<String> {
    let raw = daemon_binary
        .to_str()
        .ok_or_else(|| KraitError::InvalidInput("daemon binary path must be valid UTF-8".into()))?;
    if raw.trim().is_empty()
        || raw.chars().any(char::is_control)
        || raw.contains(['<', '>', '&', '"', '\'', '`', '$', ';', '|', '%', '\\'])
    {
        return Err(KraitError::InvalidInput(
            "daemon binary path contains forbidden unit or control characters".into(),
        ));
    }
    Ok(format!(
        "[Unit]\nDescription=Krait Opt-In Background Guard ({LINUX_SYSTEMD_UNIT})\nAfter=local-fs.target\n\n[Service]\nType=simple\nExecStart=\"{raw}\" --service\nRestart=on-failure\nRestartSec=5\nNoNewPrivileges=yes\n\n[Install]\nWantedBy=multi-user.target\n"
    ))
}

/// Hard upper bound (4 KiB) for transient, in-memory clipboard reads.
pub const MAX_CLIPBOARD_TRANSIENT_BYTES: usize = 4096;

/// Caps a transient clipboard string at [`MAX_CLIPBOARD_TRANSIENT_BYTES`] on a valid UTF-8
/// boundary, returning `None` if empty. Never logs or persists input.
#[must_use]
pub fn truncate_clipboard_transient(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let mut end = raw.len().min(MAX_CLIPBOARD_TRANSIENT_BYTES);
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    let slice = raw.get(..end)?;
    if slice.is_empty() {
        None
    } else {
        Some(slice.to_string())
    }
}

fn normalize_net_audit_id_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut last_sep = false;
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_sep = false;
        } else if !last_sep && !out.is_empty() {
            out.push('_');
            last_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "item".to_string()
    } else {
        out
    }
}

fn parse_proc_net_endpoint(token: &str, ipv6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !ipv6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        return Some((IpAddr::V4(Ipv4Addr::from(raw.to_le_bytes())), port));
    }

    if ip_hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for word_idx in 0..4 {
        let start = word_idx * 8;
        let chunk = ip_hex.get(start..start + 8)?;
        let word = u32::from_str_radix(chunk, 16).ok()?;
        let dst = octets.get_mut(word_idx * 4..word_idx * 4 + 4)?;
        dst.copy_from_slice(&word.to_le_bytes());
    }
    Some((IpAddr::V6(Ipv6Addr::from(octets)), port))
}

/// Parses Linux `/proc/net/{tcp,tcp6,udp,udp6}` text into `(socket_inode, NetworkConnection)` rows.
///
/// Malformed or truncated rows are safely skipped with zero panics.
#[must_use]
pub fn parse_proc_net_table(
    contents: &str,
    protocol: ConnectionProtocol,
    ipv6: bool,
) -> Vec<(u64, NetworkConnection)> {
    let mut out = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("sl") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        let (Some(&local_tok), Some(&remote_tok), Some(&state_tok), Some(&inode_tok)) =
            (cols.get(1), cols.get(2), cols.get(3), cols.get(9))
        else {
            continue;
        };

        let Some((local_ip, local_port)) = parse_proc_net_endpoint(local_tok, ipv6) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_proc_net_endpoint(remote_tok, ipv6) else {
            continue;
        };
        let Ok(state_byte) = u8::from_str_radix(state_tok, 16) else {
            continue;
        };
        let Ok(inode) = inode_tok.parse::<u64>() else {
            continue;
        };

        let state = match state_byte {
            0x01 => ConnectionState::Established,
            0x02 => ConnectionState::SynSent,
            0x06 => ConnectionState::TimeWait,
            0x08 => ConnectionState::CloseWait,
            0x0A => ConnectionState::Listen,
            0x07 if protocol == ConnectionProtocol::Udp && remote_port == 0 => {
                ConnectionState::Listen
            }
            _ => ConnectionState::Other,
        };

        let (remote_addr, remote_port_opt) = if remote_port == 0 && remote_ip.is_unspecified() {
            (None, None)
        } else {
            (Some(remote_ip.to_string()), Some(remote_port))
        };

        out.push((
            inode,
            NetworkConnection {
                pid: 0,
                process_name: String::new(),
                exe_path: None,
                protocol,
                local_addr: local_ip.to_string(),
                local_port,
                remote_addr,
                remote_port: remote_port_opt,
                state,
                risk: None,
                risk_summary: None,
            },
        ));
    }
    out
}

fn unescape_lsof_command(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes.get(idx) == Some(&b'\\')
            && bytes.get(idx + 1) == Some(&b'x')
            && let Some(hex_slice) = raw.get(idx + 2..idx + 4)
            && let Ok(val) = u8::from_str_radix(hex_slice, 16)
        {
            out.push(val);
            idx += 4;
            continue;
        }
        if let Some(&b) = bytes.get(idx) {
            out.push(b);
        }
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_lsof_endpoint(raw: &str, ipv6: bool) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (host_raw, port_raw) = trimmed.rsplit_once(':')?;
    let port = port_raw.parse::<u16>().ok()?;
    let host_unbracketed = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);
    let host_no_zone = host_unbracketed
        .split_once('%')
        .map_or(host_unbracketed, |(h, _)| h);
    let host = if host_no_zone == "*" {
        if ipv6 { "::" } else { "0.0.0.0" }.to_string()
    } else if host_no_zone.is_empty() {
        return None;
    } else {
        host_no_zone.to_string()
    };
    Some((host, port))
}

/// Parses macOS `lsof -nP -iTCP -iUDP` output into [`NetworkConnection`] entries.
///
/// Malformed or truncated rows are safely skipped with zero panics.
#[must_use]
pub fn parse_lsof_network_output(output: &str) -> Vec<NetworkConnection> {
    let mut out = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("COMMAND") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        let (Some(&cmd_raw), Some(&pid_raw)) = (cols.first(), cols.get(1)) else {
            continue;
        };
        let Ok(pid) = pid_raw.parse::<u32>() else {
            continue;
        };

        let is_ipv6 = cols.iter().take(6).any(|c| c.eq_ignore_ascii_case("ipv6"));

        let Some((proto_idx, protocol)) = cols.iter().enumerate().skip(4).find_map(|(i, &tok)| {
            if tok.eq_ignore_ascii_case("tcp") {
                Some((i, ConnectionProtocol::Tcp))
            } else if tok.eq_ignore_ascii_case("udp") {
                Some((i, ConnectionProtocol::Udp))
            } else {
                None
            }
        }) else {
            continue;
        };

        let Some(&endpoint_tok) = cols.get(proto_idx + 1) else {
            continue;
        };
        let state_tok = cols
            .get(proto_idx + 2)
            .copied()
            .map(|s| s.trim_matches(|c| c == '(' || c == ')'));

        let (local_part, remote_part) = match endpoint_tok.split_once("->") {
            Some((l, r)) => (l, Some(r)),
            None => (endpoint_tok, None),
        };
        let Some((local_addr, local_port)) = parse_lsof_endpoint(local_part, is_ipv6) else {
            continue;
        };
        let (remote_addr, remote_port) = match remote_part {
            Some(r) => match parse_lsof_endpoint(r, is_ipv6) {
                Some((addr, port)) => (Some(addr), Some(port)),
                None => continue,
            },
            None => (None, None),
        };

        let state = match state_tok {
            Some(s) if s.eq_ignore_ascii_case("LISTEN") => ConnectionState::Listen,
            Some(s) if s.eq_ignore_ascii_case("ESTABLISHED") => ConnectionState::Established,
            Some(s) if s.eq_ignore_ascii_case("SYN_SENT") => ConnectionState::SynSent,
            Some(s) if s.eq_ignore_ascii_case("TIME_WAIT") => ConnectionState::TimeWait,
            Some(s) if s.eq_ignore_ascii_case("CLOSE_WAIT") => ConnectionState::CloseWait,
            None if protocol == ConnectionProtocol::Udp => {
                if remote_addr.is_none() {
                    ConnectionState::Listen
                } else {
                    ConnectionState::Established
                }
            }
            _ => ConnectionState::Other,
        };

        out.push(NetworkConnection {
            pid,
            process_name: unescape_lsof_command(cmd_raw),
            exe_path: None,
            protocol,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            risk: None,
            risk_summary: None,
        });
    }
    out
}

fn is_expected_or_well_known_dns(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() {
                return true;
            }
            let octets = v4.octets();
            // RFC 6598 CGNAT / Tailscale MagicDNS (100.64.0.0/10)
            if octets[0] == 100 && (octets[1] & 0xC0) == 64 {
                return true;
            }
            matches!(
                octets,
                [1, 1, 1, 1]
                    | [1, 0, 0, 1]
                    | [8, 8, 8, 8]
                    | [8, 8, 4, 4]
                    | [9, 9, 9, 9]
                    | [149, 112, 112, 112]
                    | [208, 67, 222, 222]
                    | [208, 67, 220, 220]
                    | [94, 140, 14, 14]
                    | [94, 140, 15, 15]
                    | [76, 76, 2, 0]
                    | [76, 76, 10, 0]
            )
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return true;
            }
            let segs = v6.segments();
            // Link-local fe80::/10 or ULA fc00::/7
            if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            matches!(
                v6.to_string().as_str(),
                "2606:4700:4700::1111"
                    | "2606:4700:4700::1001"
                    | "2001:4860:4860::8888"
                    | "2001:4860:4860::8844"
                    | "2620:fe::fe"
                    | "2620:fe::9"
                    | "2620:119:35::35"
                    | "2620:119:53::53"
            )
        }
    }
}

/// Evaluates configured DNS server IP strings and flags unrecognized custom DNS servers.
///
/// Ignores loopback (`127.0.0.53`, `127.0.0.1`, `::1`), RFC1918/ULA/link-local router DNS,
/// and well-known public resolvers (Cloudflare, Google, Quad9, OpenDNS, AdGuard, ControlD).
#[must_use]
pub fn parse_dns_servers_custom(servers: &[String], source: &str) -> Vec<NetworkAuditFinding> {
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    for raw in servers {
        let trimmed = raw
            .trim()
            .split_once('%')
            .map_or(raw.trim(), |(ip_part, _)| ip_part);
        let Ok(ip) = trimmed.parse::<IpAddr>() else {
            continue;
        };
        if is_expected_or_well_known_dns(ip) {
            continue;
        }
        let canonical = ip.to_string();
        if !seen.insert(canonical.clone()) {
            continue;
        }
        findings.push(NetworkAuditFinding {
            id: format!("net_audit:dns:{}", normalize_net_audit_id_token(&canonical)),
            kind: NetworkAuditKind::CustomDns,
            severity: TamperSeverity::Warning,
            target: canonical.clone(),
            summary: LocalizedText::new("net_audit.summary_custom_dns")
                .with_param("server", &canonical),
            technical_detail: format!("{source}: {canonical}"),
        });
    }
    findings
}

/// Evaluates Windows `HKCU\...\Internet Settings` `ProxyEnable` + `ProxyServer` registry values.
#[must_use]
pub fn parse_windows_proxy_setting(
    proxy_enable: u32,
    proxy_server: Option<&str>,
) -> Option<NetworkAuditFinding> {
    if proxy_enable == 0 {
        return None;
    }
    let server = proxy_server?.trim();
    if server.is_empty() {
        return None;
    }
    Some(NetworkAuditFinding {
        id: format!("net_audit:proxy:{}", normalize_net_audit_id_token(server)),
        kind: NetworkAuditKind::SystemProxy,
        severity: TamperSeverity::Warning,
        target: server.to_string(),
        summary: LocalizedText::new("net_audit.summary_system_proxy").with_param("proxy", server),
        technical_detail: format!(
            "Windows WinINET ProxyEnable={proxy_enable}, ProxyServer={server}"
        ),
    })
}

/// Parses macOS `scutil --proxy` and `scutil --dns` output into [`NetworkAuditFinding`] items.
#[must_use]
pub fn parse_scutil_proxy_and_dns(
    proxy_out: Option<&str>,
    dns_out: Option<&str>,
) -> Vec<NetworkAuditFinding> {
    let mut findings = Vec::new();

    if let Some(proxy_raw) = proxy_out {
        let mut kv: BTreeMap<String, String> = BTreeMap::new();
        for raw_line in proxy_raw.lines() {
            let line = raw_line.trim();
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if !key.is_empty() && !val.is_empty() && !val.starts_with('<') {
                    kv.insert(key.to_string(), val.to_string());
                }
            }
        }

        let mut push_proxy = |scheme: &str, host_key: &str, port_key: &str, enable_key: &str| {
            let enabled = kv
                .get(enable_key)
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            if enabled == 0 {
                return;
            }
            let Some(host) = kv
                .get(host_key)
                .map(String::as_str)
                .filter(|s| !s.is_empty())
            else {
                return;
            };
            let proxy_str = match kv
                .get(port_key)
                .map(String::as_str)
                .filter(|s| !s.is_empty())
            {
                Some(port) => format!("{scheme}://{host}:{port}"),
                None => format!("{scheme}://{host}"),
            };
            findings.push(NetworkAuditFinding {
                id: format!(
                    "net_audit:proxy:{}",
                    normalize_net_audit_id_token(&proxy_str)
                ),
                kind: NetworkAuditKind::SystemProxy,
                severity: TamperSeverity::Warning,
                target: proxy_str.clone(),
                summary: LocalizedText::new("net_audit.summary_system_proxy")
                    .with_param("proxy", &proxy_str),
                technical_detail: format!("macOS scutil --proxy ({enable_key}=1): {proxy_str}"),
            });
        };

        push_proxy("http", "HTTPProxy", "HTTPPort", "HTTPEnable");
        push_proxy("https", "HTTPSProxy", "HTTPSPort", "HTTPSEnable");
        push_proxy("socks", "SOCKSProxy", "SOCKSPort", "SOCKSEnable");

        let pac_enabled = kv
            .get("ProxyAutoConfigEnable")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        if pac_enabled != 0
            && let Some(pac_url) = kv
                .get("ProxyAutoConfigURLString")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
        {
            findings.push(NetworkAuditFinding {
                id: format!("net_audit:proxy:{}", normalize_net_audit_id_token(pac_url)),
                kind: NetworkAuditKind::SystemProxy,
                severity: TamperSeverity::Warning,
                target: pac_url.to_string(),
                summary: LocalizedText::new("net_audit.summary_system_proxy")
                    .with_param("proxy", pac_url),
                technical_detail: format!(
                    "macOS scutil --proxy (ProxyAutoConfigEnable=1): {pac_url}"
                ),
            });
        }
    }

    if let Some(dns_raw) = dns_out {
        let mut servers = Vec::new();
        for raw_line in dns_raw.lines() {
            let line = raw_line.trim();
            if line.starts_with("nameserver[")
                && let Some((_, val)) = line.split_once(':')
            {
                let ip_str = val.trim();
                if !ip_str.is_empty() {
                    servers.push(ip_str.to_string());
                }
            }
        }
        findings.extend(parse_dns_servers_custom(&servers, "macOS scutil --dns"));
    }

    findings
}

/// Parses Linux `/etc/resolv.conf` contents and flags unrecognized custom DNS servers.
#[must_use]
pub fn parse_resolv_conf_custom_dns(contents: &str) -> Vec<NetworkAuditFinding> {
    let mut servers = Vec::new();
    for raw_line in contents.lines() {
        let without_comment = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = without_comment.split_whitespace();
        if let (Some(key), Some(val)) = (parts.next(), parts.next())
            && key.eq_ignore_ascii_case("nameserver")
        {
            servers.push(val.to_string());
        }
    }
    parse_dns_servers_custom(&servers, "/etc/resolv.conf")
}

/// Parses HTTP/HTTPS/ALL proxy environment variables on Linux into [`NetworkAuditFinding`] items.
#[must_use]
pub fn parse_proxy_env_vars(pairs: &[(&str, String)]) -> Vec<NetworkAuditFinding> {
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    for (var_name, raw_val) in pairs {
        let trimmed = raw_val.trim();
        if trimmed.is_empty() || !seen.insert(trimmed.to_ascii_lowercase()) {
            continue;
        }
        findings.push(NetworkAuditFinding {
            id: format!("net_audit:proxy:{}", normalize_net_audit_id_token(trimmed)),
            kind: NetworkAuditKind::SystemProxy,
            severity: TamperSeverity::Warning,
            target: trimmed.to_string(),
            summary: LocalizedText::new("net_audit.summary_system_proxy")
                .with_param("proxy", trimmed),
            technical_detail: format!("Environment proxy {var_name}={trimmed}"),
        });
    }
    findings
}

const STANDARD_OS_ROOT_CA_NAMES: &[&str] = &[
    "microsoft root certificate authority",
    "microsoft root certificate authority 2010",
    "microsoft root certificate authority 2011",
    "microsoft root authority",
    "microsoft ecc root certificate authority 2017",
    "microsoft rsa root certificate authority 2017",
    "apple root ca",
    "apple root ca - g2",
    "apple root ca - g3",
    "digicert global root ca",
    "digicert global root g2",
    "digicert global root g3",
    "isrg root x1",
    "isrg root x2",
    "globalsign root ca",
    "baltimore cybertrust root",
    "usertrust rsa certification authority",
    "sectigo",
];

/// Evaluates certificate subject names from a user trust store and flags non-standard root CAs.
#[must_use]
pub fn parse_user_root_ca_names(
    cert_subjects: &[String],
    source: &str,
) -> Vec<NetworkAuditFinding> {
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    for raw in cert_subjects {
        let subject = raw.trim();
        if subject.is_empty() {
            continue;
        }
        let lower = subject.to_ascii_lowercase();
        if STANDARD_OS_ROOT_CA_NAMES.contains(&lower.as_str()) {
            continue;
        }
        if !seen.insert(lower) {
            continue;
        }
        findings.push(NetworkAuditFinding {
            id: format!(
                "net_audit:user_root_ca:{}",
                normalize_net_audit_id_token(subject)
            ),
            kind: NetworkAuditKind::UserRootCa,
            severity: TamperSeverity::Critical,
            target: subject.to_string(),
            summary: LocalizedText::new("net_audit.summary_user_root_ca")
                .with_param("subject", subject),
            technical_detail: format!("{source}: {subject}"),
        });
    }
    findings
}

/// Extracts certificate subject names from macOS `security dump-trust-settings` stdout.
#[must_use]
pub fn parse_macos_trust_settings_subjects(output: &str) -> Vec<String> {
    let mut subjects = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.starts_with("Cert ")
            && let Some((_, name)) = line.split_once(':')
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                subjects.push(trimmed.to_string());
            }
        }
    }
    subjects
}

/// Parses a macOS `.app/Contents/Info.plist` (XML or binary plist bytes) into [`InstalledAppInfo`].
#[must_use]
pub fn parse_macos_app_plist_bytes(bytes: &[u8], app_path: &Path) -> Option<InstalledAppInfo> {
    let value = plist::Value::from_reader(Cursor::new(bytes)).ok()?;
    let dict = value.as_dictionary()?;

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let fallback_name = app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let display_name = dict
        .get("CFBundleDisplayName")
        .or_else(|| dict.get("CFBundleName"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(fallback_name)?;

    let publisher = dict
        .get("CFBundlePublisher")
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let id = match bundle_id.as_deref() {
        Some(bid) => format!("macos:{bid}"),
        None => format!("macos:{}", normalize_net_audit_id_token(&display_name)),
    };

    Some(InstalledAppInfo {
        id,
        display_name,
        publisher,
        install_location: Some(app_path.to_path_buf()),
        bundle_id,
    })
}

/// Parses a Linux Freedesktop `.desktop` application manifest into [`InstalledAppInfo`].
#[must_use]
pub fn parse_linux_desktop_app(contents: &str, desktop_path: &Path) -> Option<InstalledAppInfo> {
    let mut in_desktop_entry = false;
    let mut entry_type: Option<String> = None;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut try_exec: Option<String> = None;
    let mut hidden = false;
    let mut no_display = false;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "Type" if entry_type.is_none() => entry_type = Some(val.to_string()),
            "Name" if name.is_none() => name = Some(val.to_string()),
            "Exec" if exec.is_none() => exec = Some(val.to_string()),
            "TryExec" if try_exec.is_none() => try_exec = Some(val.to_string()),
            "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
            "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if hidden || no_display {
        return None;
    }
    if let Some(ref ty) = entry_type
        && !ty.eq_ignore_ascii_case("Application")
    {
        return None;
    }

    let display_name = name.filter(|s| !s.is_empty())?;
    let stem = desktop_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| display_name.clone());

    let install_location = exec
        .as_deref()
        .and_then(extract_executable_path)
        .or_else(|| try_exec.as_deref().and_then(extract_executable_path));

    Some(InstalledAppInfo {
        id: format!("linux:{stem}"),
        display_name,
        publisher: None,
        install_location,
        bundle_id: Some(stem),
    })
}

/// Parses Windows `CapabilityAccessManager\ConsentStore\{webcam,microphone}` subkey entries
/// `(device, subkey_name, LastUsedTimeStart, LastUsedTimeStop)` into [`MediaUsageEntry`] items.
///
/// Active usage is `start > 0 && stop == 0`; recent inactive usage is `start > 0 && stop > 0`;
/// never-used entries (`start == 0`) are skipped.
#[must_use]
pub fn parse_windows_capability_media_entries(
    entries: &[(MediaDeviceKind, String, u64, u64)],
) -> Vec<MediaUsageEntry> {
    let mut sortable: Vec<(bool, u64, MediaUsageEntry)> = Vec::new();

    for (device, raw_key, start, stop) in entries {
        if *start == 0 {
            continue;
        }
        let key = raw_key.trim();
        if key.is_empty() {
            continue;
        }
        let active = *stop == 0;
        let (app_name, exe_path) = if key.contains('#') {
            let decoded = key.replace('#', "\\");
            let path = PathBuf::from(&decoded);
            let name = decoded
                .rsplit(['\\', '/'])
                .next()
                .map(|file| {
                    file.strip_suffix(".exe")
                        .or_else(|| file.strip_suffix(".EXE"))
                        .unwrap_or(file)
                })
                .filter(|s| !s.is_empty())
                .unwrap_or(&decoded)
                .to_string();
            (name, Some(path))
        } else {
            let clean_name = key
                .split_once('_')
                .map_or(key, |(prefix, _)| prefix)
                .to_string();
            (clean_name, None)
        };

        let detail = format!("LastUsedTimeStart={start}, LastUsedTimeStop={stop}");
        sortable.push((
            active,
            *start,
            MediaUsageEntry {
                device: *device,
                pid: None,
                app_name,
                exe_path,
                active,
                detail,
            },
        ));
    }

    sortable.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.app_name.cmp(&b.2.app_name))
    });

    sortable.into_iter().map(|(_, _, entry)| entry).collect()
}

const MACOS_CAMERA_ASSERTION_MARKERS: &[&str] = &[
    "vdcassistant",
    "applecamera",
    "appleh13cam",
    "cmio",
    "camera",
];

const MACOS_MIC_ASSERTION_MARKERS: &[&str] = &[
    "applehdaengineinput",
    "audioinput",
    "microphone",
    "coreaudio.input",
    "audio-input",
    "audiocapture",
    "voicechat",
];

const MACOS_OUTPUT_ONLY_ASSERTION_MARKERS: &[&str] =
    &["applehdaengineoutput", "audiooutput", "playback"];

/// Parses macOS `pmset -g assertions` output into active camera and microphone usage entries.
///
/// Only explicit capture/input markers match [`MediaDeviceKind::Microphone`] and camera markers
/// match [`MediaDeviceKind::Camera`]. Generic audio assertions (such as `com.apple.audio` or
/// `coreaudio` playback) and explicit output-only markers (`AppleHDAEngineOutput`, `audiooutput`,
/// `playback`) are excluded so speaker playback never false-positives as Microphone usage.
#[must_use]
pub fn parse_macos_pmset_media_assertions(output: &str) -> Vec<MediaUsageEntry> {
    let blockers = parse_pmset_assertions(output);
    let mut entries = Vec::new();
    for blocker in blockers {
        let combined = format!(
            "{} {} {}",
            blocker.process_or_source, blocker.category, blocker.reason
        )
        .to_ascii_lowercase();

        let device = if MACOS_CAMERA_ASSERTION_MARKERS
            .iter()
            .any(|marker| combined.contains(marker))
        {
            Some(MediaDeviceKind::Camera)
        } else if MACOS_OUTPUT_ONLY_ASSERTION_MARKERS
            .iter()
            .any(|marker| combined.contains(marker))
        {
            None
        } else if MACOS_MIC_ASSERTION_MARKERS
            .iter()
            .any(|marker| combined.contains(marker))
        {
            Some(MediaDeviceKind::Microphone)
        } else {
            None
        };
        let Some(device) = device else {
            continue;
        };

        let app_name = blocker
            .process_or_source
            .split_once(" (pid ")
            .map_or(blocker.process_or_source.as_str(), |(name, _)| name)
            .trim()
            .to_string();
        let pid = blocker
            .process_or_source
            .split_once(" (pid ")
            .and_then(|(_, rest)| rest.strip_suffix(')'))
            .and_then(|digits| digits.trim().parse::<u32>().ok());
        entries.push(MediaUsageEntry {
            device,
            pid,
            app_name,
            exe_path: None,
            active: true,
            detail: format!("{}: {}", blocker.category, blocker.reason),
        });
    }
    entries
}
