//! Resource limits of an app (`docker run --memory` and `--cpus`). The parsers return the
//! normalized text that goes into the command, so nothing but digits, one unit letter and
//! a dot can ever reach it. Empty means no limit. Errors are i18n keys.

pub const ERROR_KEYS: &[&str] = &["apps.invalid.memory", "apps.invalid.cpus"];

/// Docker refuses less than 6 MiB.
const MIN_MEMORY_BYTES: u64 = 6 * 1024 * 1024;
/// 1 PiB: far above any server, low enough that the arithmetic cannot overflow.
const MAX_MEMORY_BYTES: u64 = 1 << 50;
const MAX_CPUS_MILLI: u64 = 1024 * 1000;

/// Largest git webhook body that is parsed. The same as the web framework's default limit,
/// stated here so the parsers do not depend on it.
pub const MAX_HOOK_BODY: usize = 2 * 1024 * 1024;

/// The data, only when it is at most `max` bytes long. Data from outside passes here right
/// before it is parsed, so its size bounds what the parser can allocate
/// (`.github/codeql/extensions/qalaa-barriers` names it as an unsafe-deserialization barrier).
pub fn within_size(data: &[u8], max: usize) -> Option<&[u8]> {
    (data.len() <= max).then_some(data)
}

/// A number with a unit `k`, `m` or `g` (any case), for example `512m` or `1g`.
/// Returns the lowercase form. Empty input means no limit and gives an empty string.
pub fn parse_memory(s: &str) -> Result<String, &'static str> {
    const BAD: &str = "apps.invalid.memory";
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Ok(s);
    }
    let unit = s.chars().last().ok_or(BAD)?;
    let digits = &s[..s.len() - 1];
    let mult: u64 = match unit {
        'k' => 1 << 10,
        'm' => 1 << 20,
        'g' => 1 << 30,
        _ => return Err(BAD),
    };
    if digits.is_empty() || digits.len() > 12 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    let n: u64 = digits.parse().map_err(|_| BAD)?;
    let bytes = n.checked_mul(mult).ok_or(BAD)?;
    if (MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&bytes) {
        Ok(format!("{n}{unit}"))
    } else {
        Err(BAD)
    }
}

/// A positive decimal with at most three decimals, such as `0.5` or `2`. Empty means no
/// limit. Leading zeros are dropped so the stored text is canonical.
pub fn parse_cpus(s: &str) -> Result<String, &'static str> {
    const BAD: &str = "apps.invalid.cpus";
    let s = s.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    let digits_ok = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
    if int.is_empty()
        || int.len() > 4
        || frac.len() > 3
        || (s.contains('.') && frac.is_empty())
        || !digits_ok(int)
        || !digits_ok(frac)
    {
        return Err(BAD);
    }
    let int_n: u64 = int.parse().map_err(|_| BAD)?;
    let frac_n: u64 = format!("{frac:0<3}").parse().map_err(|_| BAD)?;
    let milli = int_n * 1000 + frac_n;
    if milli == 0 || milli > MAX_CPUS_MILLI {
        return Err(BAD);
    }
    Ok(if frac_n == 0 {
        int_n.to_string()
    } else {
        format!("{int_n}.{}", format!("{frac_n:03}").trim_end_matches('0'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    #[test]
    fn within_size_passes_the_limit_and_refuses_one_byte_more() {
        assert_eq!(within_size(b"", 0), Some(&b""[..]));
        assert_eq!(within_size(b"abc", 3), Some(&b"abc"[..]));
        assert_eq!(within_size(b"abcd", 3), None);
    }

    #[test]
    fn memory_takes_a_number_and_a_unit() {
        assert_eq!(parse_memory(""), Ok(String::new()));
        assert_eq!(parse_memory("  "), Ok(String::new()));
        assert_eq!(parse_memory("512M").as_deref(), Ok("512m"));
        assert_eq!(parse_memory(" 1g ").as_deref(), Ok("1g"));
        assert_eq!(parse_memory("6144k").as_deref(), Ok("6144k"));
        for bad in [
            "512",
            "m",
            "1.5g",
            "-1g",
            "+1g",
            "1gb",
            "1 g",
            "0m",
            "5m",
            "1t",
            "1g;id",
            "$(id)",
            "1\ng",
            "０５１２m",
            "99999999999999g",
            "1e3m",
        ] {
            assert_eq!(parse_memory(bad), Err("apps.invalid.memory"), "{bad:?}");
        }
    }

    #[test]
    fn cpus_is_a_positive_decimal() {
        assert_eq!(parse_cpus(""), Ok(String::new()));
        assert_eq!(parse_cpus("2").as_deref(), Ok("2"));
        assert_eq!(parse_cpus("0.5").as_deref(), Ok("0.5"));
        assert_eq!(parse_cpus("1.250").as_deref(), Ok("1.25"));
        assert_eq!(parse_cpus("01.0").as_deref(), Ok("1"));
        assert_eq!(parse_cpus("0.001").as_deref(), Ok("0.001"));
        for bad in [
            "0", "0.0", "-1", ".5", "1.", "1.2345", "abc", "1e2", "1,5", "1 2", "2000", "1;id",
            "∞", "NaN",
        ] {
            assert_eq!(parse_cpus(bad), Err("apps.invalid.cpus"), "{bad:?}");
        }
    }

    #[test]
    fn every_error_key_is_translated() {
        let ar = parse(AR_JSON).unwrap();
        let en = parse(EN_JSON).unwrap();
        for k in ERROR_KEYS {
            assert!(ar.contains_key(*k) && en.contains_key(*k), "{k}");
        }
    }
}
