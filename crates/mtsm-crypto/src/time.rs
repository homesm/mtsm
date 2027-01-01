//! Certificate times: Matter epoch seconds (since 2000-01-01T00:00:00Z) and the ASN.1
//! UTCTime/GeneralizedTime forms of X.509 (RFC 5280 4.1.2.5).

use crate::der;
use crate::{Error, Result};

/// Unix time of the Matter epoch, 2000-01-01T00:00:00Z.
pub const MATTER_EPOCH_UNIX: i64 = 946_684_800;
/// 9999-12-31T23:59:59Z, X.509's "no well-defined expiration"; Matter TLV writes it as 0.
pub const NO_EXPIRY_UNIX: i64 = 253_402_300_799;

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(y) => 29,
        _ => 28,
    }
}

/// Unix seconds of a Matter certificate time (0 means no expiry).
pub fn matter_to_unix(t: u32) -> i64 {
    if t == 0 {
        NO_EXPIRY_UNIX
    } else {
        i64::from(t) + MATTER_EPOCH_UNIX
    }
}

/// Matter certificate time of unix seconds; `None` before 2000 or after 2136.
pub fn unix_to_matter(t: i64) -> Option<u32> {
    if t == NO_EXPIRY_UNIX {
        return Some(0);
    }
    t.checked_sub(MATTER_EPOCH_UNIX)
        .and_then(|v| u32::try_from(v).ok())
}

/// Writes a validity time as RFC 5280 requires: UTCTime through 2049, GeneralizedTime after.
pub fn write_asn1_time(w: &mut der::Writer, unix: i64) {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (secs / 3600, (secs / 60) % 60, secs % 60);
    if (1950..2050).contains(&y) {
        let s = format!("{:02}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z", y % 100);
        w.string(der::UTC_TIME, &s);
    } else {
        let s = format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z");
        w.string(der::GENERALIZED_TIME, &s);
    }
}

fn digits(s: &[u8]) -> Option<u32> {
    let mut v = 0u32;
    for c in s {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(c - b'0');
    }
    Some(v)
}

/// Unix seconds of a DER UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`).
pub fn parse_asn1_time(tag: u8, content: &[u8]) -> Result<i64> {
    let bad = Error::Der("time");
    let (y, rest) = match tag {
        der::UTC_TIME if content.len() == 13 => {
            let yy = i64::from(digits(&content[..2]).ok_or(bad.clone())?);
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &content[2..])
        }
        der::GENERALIZED_TIME if content.len() == 15 => (
            i64::from(digits(&content[..4]).ok_or(bad.clone())?),
            &content[4..],
        ),
        _ => return Err(bad),
    };
    if rest[10] != b'Z' {
        return Err(bad);
    }
    let field = |i: usize| digits(&rest[i..i + 2]).ok_or(Error::Der("time"));
    let (m, d, hh, mm, ss) = (field(0)?, field(2)?, field(4)?, field(6)?, field(8)?);
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) || hh > 23 || mm > 59 || ss > 59 {
        return Err(bad);
    }
    Ok(days_from_civil(y, m, d) * 86_400 + i64::from(hh * 3600 + mm * 60 + ss))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(unix: i64) -> String {
        let mut w = der::Writer::new();
        write_asn1_time(&mut w, unix);
        let e = der::parse_one(w.as_bytes()).unwrap();
        assert_eq!(parse_asn1_time(e.tag, e.value).unwrap(), unix);
        format!("{:02x}:{}", e.tag, String::from_utf8(e.value.to_vec()).unwrap())
    }

    #[test]
    fn conversions() {
        assert_eq!(enc(MATTER_EPOCH_UNIX), "17:000101000000Z");
        assert_eq!(enc(0), "17:700101000000Z");
        assert_eq!(enc(NO_EXPIRY_UNIX), "18:99991231235959Z");
        // 2049-12-31T23:59:59Z is the last UTCTime, 2050-01-01 the first GeneralizedTime.
        assert_eq!(enc(2_524_607_999), "17:491231235959Z");
        assert_eq!(enc(2_524_608_000), "18:20500101000000Z");
        assert_eq!(enc(951_782_400), "17:000229000000Z"); // leap day 2000
        assert_eq!(matter_to_unix(0), NO_EXPIRY_UNIX);
        assert_eq!(unix_to_matter(NO_EXPIRY_UNIX), Some(0));
        assert_eq!(unix_to_matter(MATTER_EPOCH_UNIX - 1), None);
        assert_eq!(unix_to_matter(i64::MIN), None);
        // matter.js General Test Certificates: notBefore 0x28541280 is 2021-06-10.
        assert_eq!(enc(matter_to_unix(0x2854_1280)), "17:210610000000Z");
    }

    #[test]
    fn rejects_bad_times() {
        assert!(parse_asn1_time(der::UTC_TIME, b"210230000000Z").is_err());
        assert!(parse_asn1_time(der::UTC_TIME, b"2102280000000").is_err());
        assert!(parse_asn1_time(der::UTC_TIME, b"21022800000Z").is_err());
        assert!(parse_asn1_time(der::GENERALIZED_TIME, b"20210228246000Z").is_err());
        assert!(parse_asn1_time(der::OCTET_STRING, b"210228000000Z").is_err());
        assert_eq!(
            parse_asn1_time(der::UTC_TIME, b"500101000000Z").unwrap(),
            -631_152_000
        );
    }
}
