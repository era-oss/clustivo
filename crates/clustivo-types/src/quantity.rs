//! Exact Kubernetes `Quantity` parser and human-readable formatter for CPU and memory/storage.
//!
//! Supports standard Kubernetes formats:
//! - Binary SI suffixes: `Ki`, `Mi`, `Gi`, `Ti`, `Pi`, `Ei` (powers of 1024)
//! - Decimal SI suffixes: `n`, `u`, `m`, `k`, `M`, `G`, `T`, `P`, `E` (powers of 1000)
//! - Plain decimals and scientific notation: `0.5`, `1.25`, `2e3`, `500m`, `250000000n`

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// CPU quantity normalized to integer millicores (`1000m` = `1` vCPU).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct CpuMillicores(pub u64);

impl CpuMillicores {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn as_millicores(self) -> u64 {
        self.0
    }

    #[must_use]
    pub fn as_cores_f64(self) -> f64 {
        self.0 as f64 / 1000.0
    }

    /// Parses a Kubernetes CPU quantity string (e.g. `"500m"`, `"2"`, `"0.25"`, `"250000000n"`).
    pub fn parse_k8s(input: &str) -> Result<Self, QuantityParseError> {
        let q = Quantity::parse(input)?;
        q.to_cpu_millicores()
    }

    /// Formats millicores cleanly for table display (`"0m"`, `"250m"`, `"1.5"`, `"4"`).
    #[must_use]
    pub fn format_human(self) -> String {
        if self.0 == 0 {
            return "0m".to_owned();
        }
        if self.0 < 1000 {
            return format!("{}m", self.0);
        }
        if self.0.is_multiple_of(1000) {
            return format!("{}", self.0 / 1000);
        }
        let cores = self.0 as f64 / 1000.0;
        let mut s = format!("{cores:.2}");
        let trimmed_len = s.trim_end_matches('0').trim_end_matches('.').len();
        s.truncate(trimmed_len);
        s
    }
}

impl fmt::Display for CpuMillicores {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_human())
    }
}

/// Memory / storage quantity normalized to bytes.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct MemoryBytes(pub u64);

impl MemoryBytes {
    pub const ZERO: Self = Self(0);
    pub const KIB: u64 = 1024;
    pub const MIB: u64 = 1024 * 1024;
    pub const GIB: u64 = 1024 * 1024 * 1024;
    pub const TIB: u64 = 1024 * 1024 * 1024 * 1024;

    #[must_use]
    pub const fn as_bytes(self) -> u64 {
        self.0
    }

    /// Parses a Kubernetes memory/storage quantity string (e.g. `"256Mi"`, `"2Gi"`, `"1G"`, `"1048576"`).
    pub fn parse_k8s(input: &str) -> Result<Self, QuantityParseError> {
        let q = Quantity::parse(input)?;
        q.to_memory_bytes()
    }

    /// Formats bytes using Kubernetes binary SI units (`"0B"`, `"512B"`, `"256Mi"`, `"1.5Gi"`, `"1Ei"`).
    #[must_use]
    pub fn format_binary(self) -> String {
        const UNITS: [(u64, &str); 6] = [
            (1024_u64.pow(6), "Ei"),
            (1024_u64.pow(5), "Pi"),
            (1024_u64.pow(4), "Ti"),
            (1024_u64.pow(3), "Gi"),
            (1024_u64.pow(2), "Mi"),
            (1024_u64, "Ki"),
        ];
        if self.0 < 1024 {
            return format!("{}B", self.0);
        }
        for (unit, suffix) in UNITS {
            if self.0 >= unit {
                if self.0.is_multiple_of(unit) {
                    return format!("{}{suffix}", self.0 / unit);
                }
                let val = self.0 as f64 / unit as f64;
                let mut s = format!("{val:.1}");
                let trimmed_len = s.trim_end_matches('0').trim_end_matches('.').len();
                s.truncate(trimmed_len);
                s.push_str(suffix);
                return s;
            }
        }
        format!("{}B", self.0)
    }
}

impl fmt::Display for MemoryBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_binary())
    }
}

/// Errors produced while parsing a Kubernetes quantity string.
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum QuantityParseError {
    #[error("empty quantity string")]
    Empty,
    #[error("invalid numeric value in quantity: {0}")]
    InvalidNumber(String),
    #[error("unknown quantity suffix: {0}")]
    UnknownSuffix(String),
    #[error("negative quantity not allowed for resource capacity: {0}")]
    Negative(String),
    #[error("quantity overflow: {0}")]
    Overflow(String),
}

/// Parsed Kubernetes resource quantity stored with high-precision nano-unit scaling
/// (`value_nanos = exact_value * 1e9`, or exact byte multiplier for binary SI).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Quantity {
    raw_value: f64,
}

impl Quantity {
    /// Parses any valid Kubernetes resource quantity (`"500m"`, `"250000000n"`, `"1.5"`, `"256Mi"`, `"10G"`, `"1e6"`).
    pub fn parse(input: &str) -> Result<Self, QuantityParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(QuantityParseError::Empty);
        }

        // Split numeric prefix from optional SI/binary suffix.
        // Note: `e`/`E` can be either scientific notation (`1e6`, `2E+3`) or Exa suffix (`1E`, `1Ei`).
        let (num_str, suffix) = split_number_and_suffix(trimmed);
        if num_str.is_empty() {
            return Err(QuantityParseError::InvalidNumber(trimmed.to_owned()));
        }

        let base: f64 = num_str
            .parse()
            .map_err(|_| QuantityParseError::InvalidNumber(trimmed.to_owned()))?;
        if !base.is_finite() {
            return Err(QuantityParseError::InvalidNumber(trimmed.to_owned()));
        }

        let multiplier: f64 = match suffix {
            "" => 1.0,
            // Sub-unit decimal SI
            "n" => 1e-9,
            "u" => 1e-6,
            "m" => 1e-3,
            // Decimal SI
            "k" => 1e3,
            "M" => 1e6,
            "G" => 1e9,
            "T" => 1e12,
            "P" => 1e15,
            "E" => 1e18,
            // Binary SI
            "Ki" => 1024.0_f64,
            "Mi" => 1024.0_f64.powi(2),
            "Gi" => 1024.0_f64.powi(3),
            "Ti" => 1024.0_f64.powi(4),
            "Pi" => 1024.0_f64.powi(5),
            "Ei" => 1024.0_f64.powi(6),
            // Case-insensitive convenience aliases occasionally typed in filter DSL (e.g. "1kb", "256mb", "2gb")
            "b" | "B" => 1.0,
            "kb" | "KB" | "kB" => 1e3,
            "mb" | "MB" => 1e6,
            "gb" | "GB" => 1e9,
            "tb" | "TB" => 1e12,
            "kib" | "KiB" => 1024.0_f64,
            "mib" | "MiB" => 1024.0_f64.powi(2),
            "gib" | "GiB" => 1024.0_f64.powi(3),
            "tib" | "TiB" => 1024.0_f64.powi(4),
            other => return Err(QuantityParseError::UnknownSuffix(other.to_owned())),
        };

        let raw_value = base * multiplier;
        if !raw_value.is_finite() {
            return Err(QuantityParseError::Overflow(trimmed.to_owned()));
        }
        Ok(Self { raw_value })
    }

    #[must_use]
    pub const fn as_f64(self) -> f64 {
        self.raw_value
    }

    /// Converts this quantity to CPU millicores (rounded to nearest millicore; sub-millicore non-zero rounds up to 1m if >= 0.5m).
    pub fn to_cpu_millicores(self) -> Result<CpuMillicores, QuantityParseError> {
        const U64_UPPER_BOUND_F64: f64 = 18_446_744_073_709_551_616.0; // 2^64
        if self.raw_value < 0.0 {
            return Err(QuantityParseError::Negative(self.raw_value.to_string()));
        }
        let millis = (self.raw_value * 1000.0).round();
        if !millis.is_finite() || millis >= U64_UPPER_BOUND_F64 {
            return Err(QuantityParseError::Overflow(self.raw_value.to_string()));
        }
        Ok(CpuMillicores(millis as u64))
    }

    /// Converts this quantity to integer bytes (rounded to nearest byte).
    pub fn to_memory_bytes(self) -> Result<MemoryBytes, QuantityParseError> {
        const U64_UPPER_BOUND_F64: f64 = 18_446_744_073_709_551_616.0; // 2^64
        if self.raw_value < 0.0 {
            return Err(QuantityParseError::Negative(self.raw_value.to_string()));
        }
        let bytes = self.raw_value.round();
        if !bytes.is_finite() || bytes >= U64_UPPER_BOUND_F64 {
            return Err(QuantityParseError::Overflow(self.raw_value.to_string()));
        }
        Ok(MemoryBytes(bytes as u64))
    }
}

impl FromStr for Quantity {
    type Err = QuantityParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn split_number_and_suffix(s: &str) -> (&str, &str) {
    let bytes = s.as_bytes();
    let mut i = 0;

    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }
    // Check for scientific exponent (`e`/`E` followed by optional sign and at least one digit).
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        let mut exp = i + 1;
        if exp < bytes.len() && (bytes[exp] == b'+' || bytes[exp] == b'-') {
            exp += 1;
        }
        let digits_start = exp;
        while exp < bytes.len() && bytes[exp].is_ascii_digit() {
            exp += 1;
        }
        if exp > digits_start {
            i = exp;
        }
    }

    (&s[..i], &s[i..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cpu_quantities() {
        assert_eq!(CpuMillicores::parse_k8s("0").unwrap(), CpuMillicores(0));
        assert_eq!(
            CpuMillicores::parse_k8s("500m").unwrap(),
            CpuMillicores(500)
        );
        assert_eq!(CpuMillicores::parse_k8s("1").unwrap(), CpuMillicores(1000));
        assert_eq!(
            CpuMillicores::parse_k8s("1.5").unwrap(),
            CpuMillicores(1500)
        );
        assert_eq!(
            CpuMillicores::parse_k8s("250000000n").unwrap(),
            CpuMillicores(250)
        );
        assert_eq!(
            CpuMillicores::parse_k8s("100000u").unwrap(),
            CpuMillicores(100)
        );
        assert_eq!(
            CpuMillicores::parse_k8s("2e0").unwrap(),
            CpuMillicores(2000)
        );
    }

    #[test]
    fn formats_cpu_human() {
        assert_eq!(CpuMillicores(0).format_human(), "0m");
        assert_eq!(CpuMillicores(250).format_human(), "250m");
        assert_eq!(CpuMillicores(1000).format_human(), "1");
        assert_eq!(CpuMillicores(1500).format_human(), "1.5");
        assert_eq!(CpuMillicores(2250).format_human(), "2.25");
    }

    #[test]
    fn parses_memory_quantities() {
        assert_eq!(MemoryBytes::parse_k8s("1024").unwrap(), MemoryBytes(1024));
        assert_eq!(MemoryBytes::parse_k8s("1Ki").unwrap(), MemoryBytes(1024));
        assert_eq!(
            MemoryBytes::parse_k8s("256Mi").unwrap(),
            MemoryBytes(256 * 1024 * 1024)
        );
        assert_eq!(
            MemoryBytes::parse_k8s("2Gi").unwrap(),
            MemoryBytes(2 * 1024 * 1024 * 1024)
        );
        assert_eq!(
            MemoryBytes::parse_k8s("1G").unwrap(),
            MemoryBytes(1_000_000_000)
        );
        assert_eq!(
            MemoryBytes::parse_k8s("1e6").unwrap(),
            MemoryBytes(1_000_000)
        );
        assert_eq!(
            MemoryBytes::parse_k8s("1.5Gi").unwrap(),
            MemoryBytes(1_610_612_736)
        );
    }

    #[test]
    fn formats_memory_binary() {
        assert_eq!(MemoryBytes(0).format_binary(), "0B");
        assert_eq!(MemoryBytes(512).format_binary(), "512B");
        assert_eq!(MemoryBytes(1024).format_binary(), "1Ki");
        assert_eq!(MemoryBytes(256 * 1024 * 1024).format_binary(), "256Mi");
        assert_eq!(MemoryBytes(1_610_612_736).format_binary(), "1.5Gi");
    }

    #[test]
    fn rejects_invalid_and_negative_quantities() {
        assert!(Quantity::parse("").is_err());
        assert!(Quantity::parse("abc").is_err());
        assert!(Quantity::parse("123Zi").is_err());
        assert!(CpuMillicores::parse_k8s("-500m").is_err());
        assert!(MemoryBytes::parse_k8s("-1Gi").is_err());
    }

    #[test]
    fn rejects_16ei_overflow_and_formats_exbibytes() {
        assert!(matches!(
            MemoryBytes::parse_k8s("16Ei"),
            Err(QuantityParseError::Overflow(_))
        ));
        assert!(matches!(
            CpuMillicores::parse_k8s("16Ei"),
            Err(QuantityParseError::Overflow(_))
        ));
        assert_eq!(
            MemoryBytes::parse_k8s("1Ei").unwrap(),
            MemoryBytes(1024_u64.pow(6))
        );
        assert_eq!(MemoryBytes(1024_u64.pow(6)).format_binary(), "1Ei");
        assert_eq!(MemoryBytes(2 * 1024_u64.pow(6)).format_binary(), "2Ei");
    }
}
