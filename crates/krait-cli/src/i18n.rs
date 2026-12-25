//! Embedded 4-language locale bundle loader and formatter for `krait-cli`.

use std::collections::BTreeMap;

use anyhow::Context;
use krait_common::i18n::{LocaleCode, LocalizedText};

const EN_JSON: &str = include_str!("../../../locales/en/common.json");
const RU_JSON: &str = include_str!("../../../locales/ru/common.json");
const ES_JSON: &str = include_str!("../../../locales/es/common.json");
const ZH_CN_JSON: &str = include_str!("../../../locales/zh-CN/common.json");

/// Loaded localization bundle embedded directly into the standalone CLI binary.
#[derive(Debug, Clone)]
pub struct Bundle {
    strings: BTreeMap<String, String>,
}

impl Bundle {
    /// Loads the embedded JSON bundle for `locale`.
    pub fn load(locale: LocaleCode) -> anyhow::Result<Self> {
        let raw = match locale {
            LocaleCode::En => EN_JSON,
            LocaleCode::Ru => RU_JSON,
            LocaleCode::Es => ES_JSON,
            LocaleCode::ZhCn => ZH_CN_JSON,
        };
        let strings: BTreeMap<String, String> = serde_json::from_str(raw)
            .with_context(|| format!("failed to parse embedded locale bundle for {locale}"))?;
        Ok(Self { strings })
    }

    /// Returns the localized template string for `key`, falling back to `key` if absent.
    #[must_use]
    pub fn t<'a>(&'a self, key: &'a str) -> &'a str {
        self.strings.get(key).map_or(key, String::as_str)
    }

    /// Renders a [`LocalizedText`] key and interpolates `{{name}}` placeholders.
    #[must_use]
    pub fn render(&self, text: &LocalizedText) -> String {
        let mut out = self.t(&text.key).to_string();
        for (name, value) in &text.params {
            let needle = format!("{{{{{name}}}}}");
            out = out.replace(&needle, value);
        }
        out
    }

    /// Renders `key` with ad-hoc named `{{name}}` substitutions.
    #[must_use]
    pub fn format(&self, key: &str, params: &[(&str, &str)]) -> String {
        let mut out = self.t(key).to_string();
        for &(name, value) in params {
            let needle = format!("{{{{{name}}}}}");
            out = out.replace(&needle, value);
        }
        out
    }
}

/// Formats a byte count into a compact human-readable binary unit string.
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let value = bytes as f64;
    if value >= TIB {
        format!("{:.2} TiB", value / TIB)
    } else if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.2} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}
