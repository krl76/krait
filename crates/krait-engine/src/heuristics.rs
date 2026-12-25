//! Static binary heuristics (`goblin`) for PE, ELF, and Mach-O artifacts.

use std::collections::HashSet;
use std::path::Path;

use goblin::Object;
use goblin::elf::section_header::SHT_NOBITS;
use goblin::mach::Mach;
use krait_common::i18n::LocalizedText;
use krait_common::security::{DetectionLayer, EvidenceItem};

const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
const MIN_ENTROPY_SECTION_BYTES: usize = 512;
const PE_LARGE_OVERLAY_BYTES: u64 = 1_048_576; // 1 MiB
const MAX_FAT_ARCHES: usize = 4;

const MASQUERADED_NON_EXEC_EXTS: &[&str] = &[
    "pdf", "jpg", "jpeg", "png", "gif", "bmp", "webp", "txt", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx", "rtf", "csv", "mp3", "wav", "flac", "mp4", "avi", "mkv", "mov", "svg",
];

const EXEC_EXTS: &[&str] = &[
    "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "vbe", "js", "jse", "ps1", "msi", "hta",
    "cpl", "dll",
];

const DOUBLE_EXT_DOC_EXTS: &[&str] = &[
    "pdf", "jpg", "jpeg", "png", "gif", "txt", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf",
    "mp3", "mp4", "wav", "zip", "rar", "csv",
];

const PACKER_SECTION_PREFIXES: &[&str] = &[".vmp", ".themida", ".enigma", ".aspack", ".mpress"];

/// Computes the Shannon entropy (in bits per byte, `0.0..=8.0`) of `bytes`.
#[must_use]
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }

    let mut counts = [0_u64; 256];
    for &byte in bytes {
        if let Some(slot) = counts.get_mut(usize::from(byte)) {
            *slot = slot.saturating_add(1);
        }
    }

    let len = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for &count in &counts {
        if count == 0 {
            continue;
        }
        let p = (count as f64) / len;
        entropy -= p * p.log2();
    }

    entropy.clamp(0.0, 8.0)
}

/// Inspects binary bytes and filename heuristics without panicking on malformed or truncated data.
#[must_use]
pub fn analyze_binary_bytes(path: &Path, bytes: &[u8]) -> Vec<EvidenceItem> {
    let mut evidence = Vec::new();

    if let Some(item) = check_extension_masquerading(path, bytes) {
        evidence.push(item);
    }

    if let Ok(object) = Object::parse(bytes) {
        match object {
            Object::PE(pe) => analyze_pe(&pe, bytes, &mut evidence),
            Object::Elf(elf) => analyze_elf(&elf, bytes, &mut evidence),
            Object::Mach(mach) => analyze_mach(&mach, bytes, &mut evidence),
            _ => {}
        }
    }

    evidence
}

fn detect_binary_magic(path: &Path, bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"MZ") {
        return Some("PE");
    }
    if bytes.starts_with(b"\x7fELF") {
        return Some("ELF");
    }
    if bytes.len() >= 4 {
        let magic = bytes.get(0..4)?;
        if matches!(
            magic,
            b"\xfe\xed\xfa\xce" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xcf\xfa\xed\xfe"
        ) {
            return Some("Mach-O");
        }
        // Distinguish fat Mach-O binaries from Java `.class` files (which share 0xCAFEBABE).
        if magic == b"\xca\xfe\xba\xbe" {
            let ext_is_class = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("class"));
            if !ext_is_class && let Some(arch_bytes) = bytes.get(4..8) {
                let nfat_arch = u32::from_be_bytes([
                    *arch_bytes.first()?,
                    *arch_bytes.get(1)?,
                    *arch_bytes.get(2)?,
                    *arch_bytes.get(3)?,
                ]);
                if (1..=20).contains(&nfat_arch) {
                    return Some("Mach-O");
                }
            }
        }
    }
    None
}

fn check_extension_masquerading(path: &Path, bytes: &[u8]) -> Option<EvidenceItem> {
    let detected = detect_binary_magic(path, bytes);
    let file_name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let parts: Vec<&str> = file_name.split('.').collect();

    if let Some(last_ext) = parts.last().copied()
        && parts.len() >= 2
    {
        if let Some(magic_kind) = detected
            && MASQUERADED_NON_EXEC_EXTS.contains(&last_ext)
        {
            return Some(EvidenceItem {
                layer: DetectionLayer::StaticHeuristics,
                weight: 40,
                summary: LocalizedText::new("evidence.extension_mismatch")
                    .with_param("extension", format!(".{last_ext}"))
                    .with_param("detected", magic_kind),
                technical_detail: format!(
                    "filename={file_name}; extension=.{last_ext}; magic={magic_kind}"
                ),
            });
        }

        if parts.len() >= 3
            && let Some(prev_ext) = parts.get(parts.len().saturating_sub(2)).copied()
            && EXEC_EXTS.contains(&last_ext)
            && DOUBLE_EXT_DOC_EXTS.contains(&prev_ext)
        {
            let detected_label = detected.unwrap_or("executable");
            let ext_pair = format!(".{prev_ext}.{last_ext}");
            return Some(EvidenceItem {
                layer: DetectionLayer::StaticHeuristics,
                weight: 40,
                summary: LocalizedText::new("evidence.extension_mismatch")
                    .with_param("extension", &ext_pair)
                    .with_param("detected", detected_label),
                technical_detail: format!(
                    "filename={file_name}; double_extension={ext_pair}; detected={detected_label}"
                ),
            });
        }
    }

    None
}

fn is_packer_section_name(name: &str) -> bool {
    let lower = name.trim_matches('\0').trim().to_ascii_lowercase();
    lower.contains("upx")
        || PACKER_SECTION_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

fn record_section_findings(
    highest_entropy: &mut Option<(String, f64)>,
    packer_hit: &mut Option<String>,
    name: &str,
    section_bytes: Option<&[u8]>,
) {
    let clean_name = name.trim_matches('\0').trim();
    if packer_hit.is_none() && is_packer_section_name(clean_name) {
        *packer_hit = Some(clean_name.to_owned());
    }

    if let Some(slice) = section_bytes
        && slice.len() >= MIN_ENTROPY_SECTION_BYTES
    {
        let entropy = shannon_entropy(slice);
        if entropy > HIGH_ENTROPY_THRESHOLD {
            let replace = highest_entropy
                .as_ref()
                .is_none_or(|(_, prev)| entropy > *prev);
            if replace {
                *highest_entropy = Some((clean_name.to_owned(), entropy));
            }
        }
    }
}

fn flush_section_evidence(
    evidence: &mut Vec<EvidenceItem>,
    highest_entropy: Option<(String, f64)>,
    packer_hit: Option<String>,
) {
    if let Some((section, entropy)) = highest_entropy {
        let formatted = format!("{entropy:.2}");
        evidence.push(EvidenceItem {
            layer: DetectionLayer::StaticHeuristics,
            weight: 20,
            summary: LocalizedText::new("evidence.high_entropy")
                .with_param("section", &section)
                .with_param("entropy", &formatted),
            technical_detail: format!("section={section}; shannon_entropy={formatted}"),
        });
    }

    if let Some(packer) = packer_hit {
        evidence.push(EvidenceItem {
            layer: DetectionLayer::StaticHeuristics,
            weight: 25,
            summary: LocalizedText::new("evidence.known_packer").with_param("packer", &packer),
            technical_detail: format!("packer_section={packer}"),
        });
    }
}

fn analyze_pe(pe: &goblin::pe::PE<'_>, bytes: &[u8], evidence: &mut Vec<EvidenceItem>) {
    let mut highest_entropy = None;
    let mut packer_hit = None;
    let mut max_section_end: u64 = 0;

    for section in &pe.sections {
        let name = section.name().unwrap_or("<invalid>");
        let raw_ptr = u64::from(section.pointer_to_raw_data);
        let raw_size = u64::from(section.size_of_raw_data);
        let end_u64 = raw_ptr.saturating_add(raw_size);
        if raw_size > 0 && end_u64 > max_section_end {
            max_section_end = end_u64;
        }

        let section_slice = usize::try_from(raw_ptr)
            .ok()
            .zip(usize::try_from(raw_size).ok())
            .and_then(|(start, len)| start.checked_add(len).map(|end| (start, end)))
            .and_then(|(start, end)| bytes.get(start..end));

        record_section_findings(&mut highest_entropy, &mut packer_hit, name, section_slice);
    }

    flush_section_evidence(evidence, highest_entropy, packer_hit);

    let imports_lower: HashSet<String> = pe
        .imports
        .iter()
        .map(|imp| imp.name.to_ascii_lowercase())
        .collect();
    let mut matched_apis = Vec::new();
    let has_alloc = imports_lower.contains("virtualallocex");
    let has_write = imports_lower.contains("writeprocessmemory")
        || imports_lower.contains("ntwritevirtualmemory");
    let has_thread = imports_lower.contains("createremotethread");
    if has_alloc && has_write && has_thread {
        matched_apis.push("VirtualAllocEx");
        if imports_lower.contains("writeprocessmemory") {
            matched_apis.push("WriteProcessMemory");
        } else {
            matched_apis.push("NtWriteVirtualMemory");
        }
        matched_apis.push("CreateRemoteThread");
    }
    if imports_lower.contains("getlastinputinfo")
        && imports_lower.contains("createtoolhelp32snapshot")
    {
        matched_apis.push("GetLastInputInfo");
        matched_apis.push("CreateToolhelp32Snapshot");
    }
    if !matched_apis.is_empty() {
        let joined = matched_apis.join(", ");
        evidence.push(EvidenceItem {
            layer: DetectionLayer::StaticHeuristics,
            weight: 35,
            summary: LocalizedText::new("evidence.suspicious_imports")
                .with_param("imports", &joined),
            technical_detail: format!("pe_imports={joined}"),
        });
    }

    let file_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if !pe.sections.is_empty()
        && max_section_end > 0
        && let Some(overlay_bytes) = file_len.checked_sub(max_section_end)
        && overlay_bytes > PE_LARGE_OVERLAY_BYTES
    {
        evidence.push(EvidenceItem {
            layer: DetectionLayer::StaticHeuristics,
            weight: 15,
            summary: LocalizedText::new("evidence.large_unsigned_overlay")
                .with_param("bytes", overlay_bytes.to_string()),
            technical_detail: format!(
                "max_section_end={max_section_end}; file_len={file_len}; overlay_bytes={overlay_bytes}"
            ),
        });
    }
}

fn analyze_elf(elf: &goblin::elf::Elf<'_>, bytes: &[u8], evidence: &mut Vec<EvidenceItem>) {
    let mut highest_entropy = None;
    let mut packer_hit = None;

    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
        let section_slice = if sh.sh_type == SHT_NOBITS {
            None
        } else {
            usize::try_from(sh.sh_offset)
                .ok()
                .zip(usize::try_from(sh.sh_size).ok())
                .and_then(|(start, len)| start.checked_add(len).map(|end| (start, end)))
                .and_then(|(start, end)| bytes.get(start..end))
        };

        record_section_findings(&mut highest_entropy, &mut packer_hit, name, section_slice);
    }

    flush_section_evidence(evidence, highest_entropy, packer_hit);

    let syms_lower: HashSet<String> = elf
        .dynsyms
        .iter()
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name))
        .map(str::to_ascii_lowercase)
        .collect();
    let mut matched_apis = Vec::new();
    if syms_lower.contains("ptrace")
        && syms_lower.contains("mmap")
        && syms_lower.contains("mprotect")
    {
        matched_apis.extend(["ptrace", "mmap", "mprotect"]);
    }
    if syms_lower.contains("dlopen")
        && syms_lower.contains("memfd_create")
        && syms_lower.contains("execve")
    {
        matched_apis.extend(["dlopen", "memfd_create", "execve"]);
    }
    if !matched_apis.is_empty() {
        let joined = matched_apis.join(", ");
        evidence.push(EvidenceItem {
            layer: DetectionLayer::StaticHeuristics,
            weight: 35,
            summary: LocalizedText::new("evidence.suspicious_imports")
                .with_param("imports", &joined),
            technical_detail: format!("elf_dynsyms={joined}"),
        });
    }
}

fn analyze_mach(mach: &Mach<'_>, bytes: &[u8], evidence: &mut Vec<EvidenceItem>) {
    let mut highest_entropy = None;
    let mut packer_hit = None;
    let mut matched_apis: Vec<&'static str> = Vec::new();

    match mach {
        Mach::Binary(macho) => {
            inspect_macho_slice(
                macho,
                bytes,
                &mut highest_entropy,
                &mut packer_hit,
                &mut matched_apis,
            );
        }
        Mach::Fat(fat) => {
            for (idx, arch) in fat.into_iter().enumerate() {
                if idx >= MAX_FAT_ARCHES {
                    break;
                }
                if let Ok(goblin::mach::SingleArch::MachO(macho)) = arch {
                    inspect_macho_slice(
                        &macho,
                        bytes,
                        &mut highest_entropy,
                        &mut packer_hit,
                        &mut matched_apis,
                    );
                }
            }
        }
    }

    flush_section_evidence(evidence, highest_entropy, packer_hit);

    if !matched_apis.is_empty() {
        let joined = matched_apis.join(", ");
        evidence.push(EvidenceItem {
            layer: DetectionLayer::StaticHeuristics,
            weight: 35,
            summary: LocalizedText::new("evidence.suspicious_imports")
                .with_param("imports", &joined),
            technical_detail: format!("macho_imports={joined}"),
        });
    }
}

fn inspect_macho_slice(
    macho: &goblin::mach::MachO<'_>,
    bytes: &[u8],
    highest_entropy: &mut Option<(String, f64)>,
    packer_hit: &mut Option<String>,
    matched_apis: &mut Vec<&'static str>,
) {
    for seg in &macho.segments {
        let Ok(sections) = seg.sections() else {
            continue;
        };
        for (sec, _data) in sections {
            let name = sec.name().unwrap_or("");
            let is_zerofill = (sec.flags & 0xFF) == 1 || sec.offset == 0;
            let section_slice = if is_zerofill {
                None
            } else {
                usize::try_from(sec.offset)
                    .ok()
                    .zip(usize::try_from(sec.size).ok())
                    .and_then(|(start, len)| start.checked_add(len).map(|end| (start, end)))
                    .and_then(|(start, end)| bytes.get(start..end))
            };
            record_section_findings(highest_entropy, packer_hit, name, section_slice);
        }
    }

    if let Ok(imports) = macho.imports() {
        let imports_lower: HashSet<String> = imports
            .into_iter()
            .map(|imp| imp.name.trim_start_matches('_').to_ascii_lowercase())
            .collect();
        if imports_lower.contains("mach_vm_allocate")
            && imports_lower.contains("mach_vm_write")
            && imports_lower.contains("thread_create_running")
        {
            for api in ["mach_vm_allocate", "mach_vm_write", "thread_create_running"] {
                if !matched_apis.contains(&api) {
                    matched_apis.push(api);
                }
            }
        }
        if imports_lower.contains("task_for_pid") && imports_lower.contains("mach_vm_write") {
            for api in ["task_for_pid", "mach_vm_write"] {
                if !matched_apis.contains(&api) {
                    matched_apis.push(api);
                }
            }
        }
    }
}
