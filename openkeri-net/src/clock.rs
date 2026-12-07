use std::time::{SystemTime, UNIX_EPOCH};

/// The time now, in UTC, as KERI writes a date and time: ISO 8601 with microseconds and the
/// offset `+00:00`.
pub fn now() -> String {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    at(since.as_secs(), since.subsec_micros())
}

/// The time that was `span` before now, written as [`now`] writes it. A span longer than the
/// time since 1970 gives 1970.
pub fn ago(span: std::time::Duration) -> String {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_sub(span);
    at(since.as_secs(), since.subsec_micros())
}

/// The date and time of a count of seconds since 1970, by the proleptic Gregorian calendar.
pub(crate) fn at(seconds: u64, micros: u32) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Days since 1 March of year 0, in eras of 400 years.
    let z = days + 719_468;
    let (era, day_of_era) = (z / 146_097, z % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{micros:06}+00:00",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::at;

    #[test]
    fn a_count_of_seconds_is_written_as_a_date() {
        assert_eq!(at(0, 0), "1970-01-01T00:00:00.000000+00:00");
        assert_eq!(at(951_782_400, 5), "2000-02-29T00:00:00.000005+00:00");
        assert_eq!(at(1_796_637_600, 0), "2026-12-07T10:00:00.000000+00:00");
        assert_eq!(
            at(4_107_542_399, 999_999),
            "2100-02-28T23:59:59.999999+00:00"
        );
        assert!(openkeri::cesr::datetime(&super::now()).is_ok());
    }
}
