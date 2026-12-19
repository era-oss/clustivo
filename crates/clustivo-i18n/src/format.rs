//! Locale-aware formatters for bytes, CPU millicores, durations/ages, and integers.

use clustivo_types::{CpuMillicores, Language, MemoryBytes};

/// Formats a byte count using Kubernetes binary SI units (`B`, `Ki`, `Mi`, `Gi`, `Ti`).
#[must_use]
pub fn format_bytes(_lang: Language, bytes: u64) -> String {
    MemoryBytes(bytes).format_binary()
}

/// Formats CPU millicores (`250m`, `1.5`, `4`).
#[must_use]
pub fn format_millicores(_lang: Language, millicores: u64) -> String {
    CpuMillicores(millicores).format_human()
}

/// Formats a relative resource age from `created_at_epoch_ms` and `now_epoch_ms` (e.g. `12s`, `5m`, `3h`, `14d`).
#[must_use]
pub fn format_age(_lang: Language, created_at_epoch_ms: i64, now_epoch_ms: i64) -> String {
    let secs = now_epoch_ms.saturating_sub(created_at_epoch_ms).max(0) as u64 / 1000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

/// Formats an unsigned integer with locale-appropriate thousands separators.
#[must_use]
pub fn format_number(lang: Language, value: u64) -> String {
    let sep = match lang {
        Language::En => ',',
        Language::Vi => '.',
    };
    let digits = value.to_string();
    let len = digits.len();
    if len <= 3 {
        return digits;
    }
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(ch);
    }
    out
}
