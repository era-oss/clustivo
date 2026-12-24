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
pub fn format_number(lang: Language, mut value: u64) -> String {
    let sep = match lang {
        Language::En => ',',
        Language::Vi => '.',
    };
    if value == 0 {
        return "0".to_owned();
    }
    // `u64::MAX` has 20 decimal digits; format on the stack to avoid an intermediate String.
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while value > 0 {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    let digits = &buf[pos..];
    let len = digits.len();
    let mut out = String::with_capacity(len + (len - 1) / 3);
    for (idx, &b) in digits.iter().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(b as char);
    }
    out
}

/// Pure-integer UTC civil date/time breakdown (`(year, month, day, hour, minute, second)`)
/// using Howard Hinnant's proleptic Gregorian algorithm (negative timestamps clamp to Unix epoch).
const fn epoch_ms_to_utc_parts(epoch_ms: i64) -> (i64, u32, u32, u32, u32, u32) {
    let total_secs = if epoch_ms <= 0 {
        0_u64
    } else {
        (epoch_ms as u64) / 1000
    };
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = (total_secs % 86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day, hour, minute, second)
}

/// Formats `epoch_ms` as `YYYY-MM-DD HH:MM:SS UTC` using pure integer Gregorian math.
/// Negative timestamps clamp cleanly to `1970-01-01 00:00:00 UTC`.
#[must_use]
pub fn format_utc_datetime_secs(epoch_ms: i64) -> String {
    let (year, month, day, hour, minute, second) = epoch_ms_to_utc_parts(epoch_ms);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Formats `epoch_ms` as `HH:MM:SS` (UTC) using pure integer math.
/// Negative timestamps clamp cleanly to `00:00:00`.
#[must_use]
pub fn format_utc_time_hms(epoch_ms: i64) -> String {
    let (_, _, _, hour, minute, second) = epoch_ms_to_utc_parts(epoch_ms);
    format!("{hour:02}:{minute:02}:{second:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_formatters_handle_epoch_zero_negative_and_leap_year() {
        assert_eq!(format_utc_datetime_secs(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc_time_hms(0), "00:00:00");
        assert_eq!(format_utc_datetime_secs(-5_000), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc_time_hms(-5_000), "00:00:00");

        // 2024-02-29 23:59:59 UTC (leap day!) = 1_709_251_199_000 ms
        assert_eq!(
            format_utc_datetime_secs(1_709_251_199_999),
            "2024-02-29 23:59:59 UTC"
        );
        assert_eq!(format_utc_time_hms(1_709_251_199_999), "23:59:59");

        // 2024-03-01 00:00:00 UTC = 1_709_251_200_000 ms
        assert_eq!(
            format_utc_datetime_secs(1_709_251_200_000),
            "2024-03-01 00:00:00 UTC"
        );

        // 2000-02-29 12:34:56 UTC (century leap year) = 951_827_696_000 ms
        assert_eq!(
            format_utc_datetime_secs(951_827_696_000),
            "2000-02-29 12:34:56 UTC"
        );
        assert_eq!(format_utc_time_hms(951_827_696_000), "12:34:56");
    }
}
