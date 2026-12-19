//! Layer 2.5 zero-UI-dependency localization catalog (`EN` / `VI`) and locale formatters.

pub mod format;
pub mod tables;

pub use clustivo_types::Language;
pub use format::{format_age, format_bytes, format_millicores, format_number};

const fn unknown_sentinel(lang: Language) -> &'static str {
    match lang {
        Language::En => "Unknown",
        Language::Vi => "Không rõ",
    }
}

/// Looks up a localized string for `(lang, key)`, falling back to English if empty.
#[must_use]
pub fn tr(lang: Language, key: &str) -> &'static str {
    match tables::lookup(lang, key) {
        Some(s) if !s.trim().is_empty() => s,
        _ => tables::lookup(Language::En, key)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(unknown_sentinel(lang)),
    }
}

/// Returns `true` if `key` is registered in the i18n catalog.
#[must_use]
pub fn has_key(key: &str) -> bool {
    tables::lookup(Language::En, key).is_some()
}

/// Looks up a localized template via [`tr`] and substitutes `{name}` named placeholders.
#[must_use]
pub fn tr_fmt(lang: Language, key: &str, args: &[(&str, &str)]) -> String {
    let tmpl = tr(lang, key);
    if args.is_empty() || !tmpl.contains('{') {
        return tmpl.to_owned();
    }
    let mut out = String::with_capacity(tmpl.len() + 16);
    let mut rest = tmpl;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 1..];
        if let Some(end) = after_open.find('}') {
            let name = &after_open[..end];
            if let Some((_, val)) = args.iter().find(|(k, _)| *k == name) {
                out.push_str(val);
                rest = &after_open[end + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after_open;
    }
    out.push_str(rest);
    out
}

/// Simple pluralization helper choosing singular (`count == 1`) vs plural templates.
#[must_use]
pub fn tr_plural(lang: Language, singular_key: &str, plural_key: &str, count: usize) -> String {
    let count_str = format_number(lang, count as u64);
    let key = if count == 1 { singular_key } else { plural_key };
    tr_fmt(lang, key, &[("count", &count_str)])
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn all_keys_are_unique_and_non_empty_in_every_locale() {
        let mut seen = HashSet::new();
        for &(key, en, vi) in tables::ENTRIES {
            assert!(seen.insert(key), "duplicate i18n key: {key}");
            assert!(!en.trim().is_empty(), "empty EN translation for {key}");
            assert!(!vi.trim().is_empty(), "empty VI translation for {key}");
            assert!(has_key(key));
            assert_eq!(tr(Language::En, key), en);
            assert_eq!(tr(Language::Vi, key), vi);
        }
        assert!(seen.len() >= 80);
    }

    #[test]
    fn tr_fmt_substitutes_named_placeholders() {
        let msg = tr_fmt(
            Language::En,
            "logs.streams_capped",
            &[("active", "20"), ("total", "47")],
        );
        assert_eq!(msg, "20 of 47 pods streaming");

        let vi = tr_fmt(
            Language::Vi,
            "safety.confirm_prod_delete",
            &[("name", "payments-api")],
        );
        assert!(vi.contains("payments-api"));
    }

    #[test]
    fn locale_formatters_work() {
        assert_eq!(format_bytes(Language::En, 256 * 1024 * 1024), "256Mi");
        assert_eq!(format_millicores(Language::En, 1500), "1.5");
        assert_eq!(
            format_age(Language::En, 1_000_000, 1_000_000 + 7_200_000),
            "2h"
        );
        assert_eq!(format_number(Language::En, 12_345_678), "12,345,678");
        assert_eq!(format_number(Language::Vi, 12_345_678), "12.345.678");
    }
}
