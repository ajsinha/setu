//! Calendar dates as days since 1970-01-01 (B.3). No time zones, no clock.

use crate::error::IngestError;

/// Days since 1970-01-01 of a proleptic Gregorian date.
#[must_use]
pub fn days_from_civil(y: i32, m: u32, d: u32) -> i32 {
    let y = i64::from(if m <= 2 { y - 1 } else { y });
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    i32::try_from(era * 146_097 + doe - 719_468).unwrap_or(i32::MAX)
}

/// Inverse of [`days_from_civil`].
#[must_use]
pub fn civil_from_days(z: i32) -> (i32, u32, u32) {
    let z = i64::from(z) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let y = i32::try_from(yoe + era * 400 + i64::from(m <= 2)).unwrap_or(0);
    (y, m, d)
}

/// `YYYY-MM-DD` text of a day number.
#[must_use]
pub fn format_iso(days: i32) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Parses `text` with a format made of the tokens `YYYY`, `MM`, `DD` and
/// literal separators. Text after the date (a time of day) is ignored when it
/// starts with a space or `T`. A day that does not exist is an error.
///
/// # Errors
/// [`IngestError::BadDate`].
pub fn parse_with(text: &str, format: &str) -> Result<i32, IngestError> {
    let bad = || IngestError::BadDate {
        value: text.to_owned(),
        format: format.to_owned(),
    };
    let (mut y, mut m, mut d) = (None, None, None);
    let (t, f) = (text.trim().as_bytes(), format.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    let num = |i: &mut usize, n: usize| -> Option<u32> {
        let s = t.get(*i..*i + n)?;
        if !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        *i += n;
        std::str::from_utf8(s).ok()?.parse().ok()
    };
    while j < f.len() {
        if f[j..].starts_with(b"YYYY") {
            y = Some(num(&mut i, 4).ok_or_else(bad)?);
            j += 4;
        } else if f[j..].starts_with(b"MM") {
            m = Some(num(&mut i, 2).ok_or_else(bad)?);
            j += 2;
        } else if f[j..].starts_with(b"DD") {
            d = Some(num(&mut i, 2).ok_or_else(bad)?);
            j += 2;
        } else {
            if t.get(i) != Some(&f[j]) {
                return Err(bad());
            }
            i += 1;
            j += 1;
        }
    }
    if i < t.len() && !matches!(t[i], b' ' | b'T') {
        return Err(bad());
    }
    let (Some(y), Some(m), Some(d)) = (y, m, d) else {
        return Err(bad());
    };
    let y = i32::try_from(y).map_err(|_| bad())?;
    let days = days_from_civil(y, m, d);
    if !(1..=12).contains(&m) || d == 0 || civil_from_days(days) != (y, m, d) {
        return Err(bad());
    }
    Ok(days)
}

/// Parses an ISO `YYYY-MM-DD` date.
///
/// # Errors
/// [`IngestError::BadDate`].
pub fn parse_iso(text: &str) -> Result<i32, IngestError> {
    parse_with(text, "YYYY-MM-DD")
}
