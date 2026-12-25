//! Script and command-line heuristic analyzer with bounded PowerShell Base64 decoding.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use krait_common::i18n::LocalizedText;
use krait_common::security::{DetectionLayer, EvidenceItem};

const SCRIPT_EXTENSIONS: &[&str] = &[
    "ps1",
    "bat",
    "cmd",
    "vbs",
    "vbe",
    "js",
    "jse",
    "sh",
    "bash",
    "zsh",
    "py",
    "applescript",
    "scpt",
];

const MAX_SCRIPT_ANALYZE_BYTES: usize = 4 * 1024 * 1024;
const MAX_DECODED_B64_BYTES: usize = 256 * 1024;
const MAX_ENCODED_B64_CHARS: usize = (MAX_DECODED_B64_BYTES * 4) / 3 + 4;
const MIN_SHORT_E_B64_CHARS: usize = 16;

const DEFENDER_CMDS: &[&str] = &["add-mppreference", "set-mppreference"];
const DEFENDER_ARGS: &[&str] = &[
    "-exclusionpath",
    "-exclusionprocess",
    "-exclusionextension",
    "-exclusionipaddress",
    "-disablerealtimemonitoring",
    "-disablebehaviormonitoring",
    "-disableioavprotection",
    "-disablescriptscanning",
    "-disableintrusionpreventionsystem",
    "mapsreporting",
];

const STRATUM_SCHEMES: &[&str] = &[
    "stratum+tcp://",
    "stratum+ssl://",
    "stratum2+tcp://",
    "stratum2+ssl://",
];

const MINER_LONG_FLAGS: &[&str] = &["--pool", "--donate-level", "--algo", "--user", "--url"];

const SUSPICIOUS_DECODED_TOKENS: &[&str] = &[
    "add-mppreference",
    "set-mppreference",
    "invoke-expression",
    "downloadstring",
    "downloadfile",
    "net.webclient",
    "frombase64string",
    "start-process",
    "stratum+tcp://",
    "stratum+ssl://",
    "/dev/tcp/",
];

#[derive(Default)]
struct AnalysisFlags {
    defender_tampering: bool,
    miner_flags: bool,
    dropper_pipe: bool,
    hidden_encoded: bool,
    suspicious_encoded: bool,
}

/// Returns `true` if `path` has a script extension inspected by Layer 4.
#[must_use]
pub fn is_script_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            SCRIPT_EXTENSIONS
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
        })
}

/// Analyzes script text or a process command line for high-signal abuse patterns.
#[must_use]
pub fn analyze_script_or_cmdline(label: &str, text: &str) -> Vec<EvidenceItem> {
    let bounded = truncate_utf8(text, MAX_SCRIPT_ANALYZE_BYTES);
    let mut flags = AnalysisFlags::default();
    let mut evidence = Vec::new();
    let mut details = Vec::new();

    scan_plain_indicators(bounded, &mut flags);

    let encoded_tokens = extract_encoded_command_tokens(bounded);
    let has_hidden = has_hidden_window_flag(bounded);
    if has_hidden && !encoded_tokens.is_empty() && !flags.hidden_encoded {
        flags.hidden_encoded = true;
        evidence.push(EvidenceItem {
            layer: DetectionLayer::ScriptCmdline,
            weight: 30,
            summary: LocalizedText::new("evidence.script_hidden_window"),
            technical_detail: format!("source={label}; hidden_window_with_encoded_command=true"),
        });
    }

    for token in encoded_tokens {
        if token.len() > MAX_ENCODED_B64_CHARS {
            continue;
        }
        let Some(decoded) = decode_ps_base64_bounded(token) else {
            continue;
        };
        let prev_defender = flags.defender_tampering;
        let prev_miner = flags.miner_flags;
        let prev_dropper = flags.dropper_pipe;
        scan_plain_indicators(&decoded, &mut flags);

        let decoded_suspicious = flags.defender_tampering && !prev_defender
            || flags.miner_flags && !prev_miner
            || flags.dropper_pipe && !prev_dropper
            || contains_suspicious_decoded_marker(&decoded);

        if decoded_suspicious && !flags.suspicious_encoded {
            flags.suspicious_encoded = true;
            let preview: String = decoded.chars().take(120).collect();
            details.push(format!("decoded_preview={preview}"));
        }
    }

    if flags.suspicious_encoded {
        evidence.push(EvidenceItem {
            layer: DetectionLayer::ScriptCmdline,
            weight: 35,
            summary: LocalizedText::new("evidence.script_encoded_command"),
            technical_detail: format!("source={label}; {}", details.join("; ")),
        });
    }

    if flags.defender_tampering {
        evidence.push(EvidenceItem {
            layer: DetectionLayer::ScriptCmdline,
            weight: 60,
            summary: LocalizedText::new("evidence.script_defender_exclusion"),
            technical_detail: format!("source={label}; pattern=defender_preference_tampering"),
        });
    }

    if flags.miner_flags {
        evidence.push(EvidenceItem {
            layer: DetectionLayer::ScriptCmdline,
            weight: 60,
            summary: LocalizedText::new("evidence.script_miner_flags"),
            technical_detail: format!("source={label}; pattern=stratum_miner_cli"),
        });
    }

    if flags.dropper_pipe {
        evidence.push(EvidenceItem {
            layer: DetectionLayer::ScriptCmdline,
            weight: 45,
            summary: LocalizedText::new("evidence.script_download_exec"),
            technical_detail: format!("source={label}; pattern=obfuscated_remote_dropper"),
        });
    }

    evidence
}

fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut idx = max_bytes;
    while idx > 0 && !text.is_char_boundary(idx) {
        idx -= 1;
    }
    text.get(..idx).unwrap_or("")
}

fn scan_plain_indicators(text: &str, flags: &mut AnalysisFlags) {
    let lower = text.to_ascii_lowercase();

    if !flags.defender_tampering
        && DEFENDER_CMDS.iter().any(|cmd| lower.contains(cmd))
        && DEFENDER_ARGS.iter().any(|arg| lower.contains(arg))
    {
        flags.defender_tampering = true;
    }

    if !flags.miner_flags
        && STRATUM_SCHEMES.iter().any(|scheme| lower.contains(scheme))
        && (MINER_LONG_FLAGS.iter().any(|flag| lower.contains(flag))
            || has_short_flag(&lower, "-o")
            || has_short_flag(&lower, "-u"))
    {
        flags.miner_flags = true;
    }

    if !flags.dropper_pipe && lower.lines().any(is_obfuscated_dropper_line) {
        flags.dropper_pipe = true;
    }
}

fn contains_suspicious_decoded_marker(decoded: &str) -> bool {
    let lower = decoded.to_ascii_lowercase();
    if SUSPICIOUS_DECODED_TOKENS
        .iter()
        .any(|token| lower.contains(token))
    {
        return true;
    }
    contains_word_token(&lower, "iex")
}

fn has_hidden_window_flag(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    for pair in tokens.windows(2) {
        let (Some(&first), Some(&second)) = (pair.first(), pair.get(1)) else {
            continue;
        };
        let second_clean = second.trim_matches(|c| c == '\'' || c == '"' || c == ';');
        if (first == "-windowstyle" || first == "-w" || first == "-window")
            && second_clean == "hidden"
        {
            return true;
        }
    }
    false
}

fn extract_encoded_command_tokens(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let raw_tokens: Vec<&str> = text.split_whitespace().collect();
    let mut idx = 0;

    while let Some(&tok) = raw_tokens.get(idx) {
        let lower = tok.to_ascii_lowercase();
        let (is_flag, is_short_e, inline_val) = if let Some(val) = lower
            .strip_prefix("-encodedcommand:")
            .or_else(|| lower.strip_prefix("-encodedcommand="))
        {
            (true, false, tok.get((tok.len() - val.len())..))
        } else if let Some(val) = lower
            .strip_prefix("-enc:")
            .or_else(|| lower.strip_prefix("-enc="))
        {
            (true, false, tok.get((tok.len() - val.len())..))
        } else if lower == "-encodedcommand" || lower == "-enc" {
            (true, false, None)
        } else if lower == "-e" {
            (true, true, None)
        } else {
            (false, false, None)
        };

        if is_flag {
            let candidate = inline_val.or_else(|| raw_tokens.get(idx + 1).copied());
            if let Some(raw_val) = candidate {
                let cleaned = raw_val.trim_matches(|c| {
                    c == '"' || c == '\'' || c == ';' || c == ')' || c == '(' || c == ','
                });
                let min_len = if is_short_e { MIN_SHORT_E_B64_CHARS } else { 4 };
                if cleaned.len() >= min_len && looks_like_base64(cleaned) {
                    out.push(cleaned);
                }
            }
            if inline_val.is_none() {
                idx += 2;
                continue;
            }
        }
        idx += 1;
    }

    out
}

fn looks_like_base64(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

fn decode_ps_base64_bounded(token: &str) -> Option<String> {
    if token.len() > MAX_ENCODED_B64_CHARS {
        return None;
    }
    let decoded = STANDARD
        .decode(token.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(token.as_bytes()))
        .ok()?;
    if decoded.is_empty() || decoded.len() > MAX_DECODED_B64_BYTES {
        return None;
    }

    // Prefer UTF-16LE (native PowerShell -EncodedCommand encoding).
    if decoded.len() >= 4 && decoded.len().is_multiple_of(2) {
        let mut units = Vec::with_capacity(decoded.len() / 2);
        let mut zero_high_bytes = 0_usize;
        for &[lo, hi] in decoded.as_chunks::<2>().0 {
            if hi == 0 {
                zero_high_bytes += 1;
            }
            units.push(u16::from_le_bytes([lo, hi]));
        }
        if zero_high_bytes.saturating_mul(4) >= units.len()
            && let Ok(text) = String::from_utf16(&units)
        {
            return Some(text);
        }
    }

    String::from_utf8(decoded).ok()
}

fn has_short_flag(lower: &str, flag: &str) -> bool {
    for (idx, _) in lower.match_indices(flag) {
        let before_ok = idx == 0
            || lower
                .as_bytes()
                .get(idx - 1)
                .is_some_and(u8::is_ascii_whitespace);
        let after_ok = lower
            .as_bytes()
            .get(idx + flag.len())
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'=');
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn contains_word_token(lower: &str, word: &str) -> bool {
    for (idx, _) in lower.match_indices(word) {
        let before_ok = idx == 0
            || lower
                .as_bytes()
                .get(idx - 1)
                .is_some_and(|b| !b.is_ascii_alphanumeric() && *b != b'_');
        let after_ok = lower
            .as_bytes()
            .get(idx + word.len())
            .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn is_obfuscated_dropper_line(line: &str) -> bool {
    let has_fetcher = contains_word_token(line, "curl") || contains_word_token(line, "wget");
    if !has_fetcher || !line.contains('|') {
        return false;
    }

    let pipes_to_shell = line.split('|').skip(1).any(|stage| {
        let first = stage.split_whitespace().next().unwrap_or("");
        matches!(
            first,
            "sh" | "bash"
                | "zsh"
                | "dash"
                | "/bin/sh"
                | "/bin/bash"
                | "/usr/bin/sh"
                | "/usr/bin/bash"
                | "iex"
                | "invoke-expression"
        )
    });
    if !pipes_to_shell {
        return false;
    }

    let has_base64_decode = line.contains("base64 -d") || line.contains("base64 --decode");
    let has_raw_ip_url = contains_raw_ipv4_url(line);
    let has_dev_tcp = line.contains("/dev/tcp/");
    let has_tmp_insecure = line.contains("chmod +x /tmp/")
        && (line.contains("--insecure") || has_short_flag(line, "-k"));

    has_base64_decode || has_raw_ip_url || has_dev_tcp || has_tmp_insecure
}

fn contains_raw_ipv4_url(lower: &str) -> bool {
    for scheme in ["http://", "https://"] {
        let mut remainder = lower;
        while let Some(pos) = remainder.find(scheme) {
            let after_scheme = remainder.get(pos + scheme.len()..).unwrap_or("");
            let host_end = after_scheme
                .find(['/', ':', ' ', '\t', ';', '|', '"', '\''])
                .unwrap_or(after_scheme.len());
            let host = after_scheme.get(..host_end).unwrap_or("");
            if is_ipv4_literal(host) {
                return true;
            }
            remainder = after_scheme;
        }
    }
    false
}

fn is_ipv4_literal(host: &str) -> bool {
    let mut parts = host.split('.');
    let mut count = 0_usize;
    for part in &mut parts {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}
