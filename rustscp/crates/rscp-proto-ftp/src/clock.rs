//! Time zone of `LIST` output, which FTP servers do not announce.

use chrono::{DateTime, Local, NaiveDateTime, NaiveTime, TimeDelta, TimeZone, Timelike, Utc};
use std::time::SystemTime;

pub use rscp_core::TimePrecision as Precision;

/// Modification time as listed: local time of the server, whatever its zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedTime {
    pub time: NaiveDateTime,
    pub precision: Precision,
}

/// How listed times relate to UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerClock {
    /// The server uses the zone of this computer. The original assumes this too until it knows
    /// better.
    Client,
    /// Seconds to add to a listed time to get UTC.
    Fixed(i64),
}

fn local_to_utc(time: NaiveDateTime) -> Option<DateTime<Utc>> {
    let resolve = |time| Local.from_local_datetime(&time).earliest();
    // The second attempt is for times skipped by the change to daylight saving time.
    let local = resolve(time).or_else(|| resolve(time + TimeDelta::hours(1)))?;
    Some(local.into())
}

impl ServerClock {
    pub fn resolve(self, listed: ListedTime) -> Option<SystemTime> {
        let utc = match (listed.precision, self) {
            // Without a time of day a shift makes no sense: keep the listed day.
            (Precision::Day, _) => local_to_utc(listed.time.date().and_time(NaiveTime::MIN))?,
            (_, Self::Client) => local_to_utc(listed.time)?,
            (_, Self::Fixed(shift)) => (listed.time + TimeDelta::seconds(shift)).and_utc(),
        };
        Some(utc.into())
    }

    /// Compares a listed time with the UTC time of the same file from `MDTM`. `None` when the file
    /// is not suitable for the comparison.
    pub fn detect(listed: ListedTime, utc: NaiveDateTime, now: NaiveDateTime) -> Option<Self> {
        if listed.precision == Precision::Day || utc > now {
            return None;
        }
        let utc = match listed.precision {
            Precision::Second => utc,
            _ => utc.with_second(0)?,
        };
        let shift = (utc - listed.time).num_seconds();
        if shift.abs() >= 48 * 3600 {
            // Some servers answer MDTM with nonsense such as year 1.
            return Some(Self::Client);
        }
        if shift % 900 != 0 {
            // No zone is like that; the file has changed since it was listed.
            return None;
        }
        // Prefer UTC, the default of most servers, over the zone of this computer; that one is
        // preferred over a fixed shift because it includes daylight saving time.
        if shift != 0 && local_to_utc(listed.time) == Some(utc.and_utc()) {
            Some(Self::Client)
        } else {
            Some(Self::Fixed(shift))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn time(text: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S").unwrap()
    }

    fn listed(text: &str, precision: Precision) -> ListedTime {
        ListedTime {
            time: time(text),
            precision,
        }
    }

    #[test]
    fn offset_is_detected_from_one_file() {
        let now = time("2026-01-10 00:00:00");
        let file = listed("2025-12-25 05:30:00", Precision::Minute);
        let detect = |utc: &str| ServerClock::detect(file, time(utc), now);

        assert_eq!(detect("2025-12-25 05:30:41"), Some(ServerClock::Fixed(0)));
        // A server at +03:30
        let clock = detect("2025-12-25 02:00:59").unwrap();
        let expected = UNIX_EPOCH + Duration::from_secs(1_766_628_000);
        assert_eq!(clock.resolve(file), Some(expected));

        // Changed meanwhile, from the future, nonsense, only the day known
        assert_eq!(detect("2025-12-25 02:07:00"), None);
        assert_eq!(detect("2026-02-01 00:00:00"), None);
        assert_eq!(detect("0001-01-01 00:00:00"), Some(ServerClock::Client));
        let day = listed("2025-12-25 00:00:00", Precision::Day);
        assert_eq!(ServerClock::detect(day, time("2025-12-25 02:00:00"), now), None);
    }

    #[test]
    fn listed_day_is_kept_whatever_the_zone() {
        let day = listed("2024-12-25 00:00:00", Precision::Day);
        for clock in [ServerClock::Client, ServerClock::Fixed(-5 * 3600)] {
            let shown = DateTime::<Local>::from(clock.resolve(day).unwrap());
            assert_eq!(shown.naive_local(), day.time);
        }
    }
}
