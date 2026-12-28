//! Parser of `ls -la` output, after `TRemoteFile::SetListingStr` of the original.

use chrono::{DateTime, Datelike, FixedOffset, Local, NaiveDate, NaiveDateTime, Offset, TimeDelta};
use chrono::{TimeZone, Utc};
use rscp_core::{
    join_remote_path, CoreError, CoreResult, EntryKind, FilePermissions, RemoteEntry,
    TimePrecision,
};
use std::time::SystemTime;

/// Time zone of listed times that do not carry their own offset.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ServerZone {
    /// The zone of this computer.
    Client,
    /// The server does not tell it, so the one of this computer is assumed as in the original.
    Unknown,
    Offset(FixedOffset),
}

impl ServerZone {
    /// `date_output` is the output of `date +%z` on the server, if it knows that format.
    pub(crate) fn detect(date_output: &str) -> Self {
        let Some(offset) = parse_offset(date_output.trim()) else {
            return Self::Unknown;
        };
        // The same offset now most likely means the same zone, whose rules also give the right
        // offset for files from the other half of the year. UTC servers have no such rules.
        if offset.local_minus_utc() != 0 && offset == Local::now().offset().fix() {
            Self::Client
        } else {
            Self::Offset(offset)
        }
    }

    fn to_system_time(self, time: NaiveDateTime) -> Option<SystemTime> {
        let time: DateTime<Utc> = match self {
            Self::Offset(offset) => offset.from_local_datetime(&time).single()?.into(),
            Self::Client | Self::Unknown => Local
                .from_local_datetime(&time)
                .earliest()
                // Skipped by the change to daylight saving time.
                .or_else(|| {
                    Local
                        .from_local_datetime(&(time + TimeDelta::hours(1)))
                        .earliest()
                })?
                .into(),
        };
        Some(time.into())
    }
}

/// `+0700`, `-0330`.
fn parse_offset(text: &str) -> Option<FixedOffset> {
    let (sign, digits) = match text.split_at_checked(1)? {
        ("+", digits) => (1, digits),
        ("-", digits) => (-1, digits),
        _ => return None,
    };
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits: i32 = digits.parse().ok()?;
    FixedOffset::east_opt(sign * (digits / 100 * 3600 + digits % 100 * 60))
}

/// `true` when the listed times carry their offset, so that the zone of the server is not needed.
pub(crate) fn has_offsets(listing: &str) -> bool {
    listing
        .lines()
        .any(|line| line.split(' ').any(|column| parse_offset(column).is_some()))
}

fn parse_month(text: &str) -> Option<u32> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let index = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(text))?;
    Some(index as u32 + 1)
}

/// Rest of a listing line, consumed column by column.
struct Columns<'a>(&'a str);

impl<'a> Columns<'a> {
    /// Next column; only the one space that separates it is consumed, so that spaces at the start
    /// of a file name survive.
    fn next_exact(&mut self) -> Option<&'a str> {
        if self.0.is_empty() {
            return None;
        }
        let (column, rest) = self.0.split_once(' ').unwrap_or((self.0, ""));
        self.0 = rest;
        Some(column)
    }

    /// Next column of a padded table.
    fn next(&mut self) -> Option<&'a str> {
        let column = self.next_exact()?;
        self.0 = self.0.trim_start_matches(' ');
        Some(column)
    }

    /// `hh:mm` or a year padded to five characters, with the separating space.
    fn next_time_or_year(&mut self) -> Option<&'a str> {
        let (column, rest) = self.0.split_at_checked(6)?;
        self.0 = rest;
        Some(column.trim())
    }
}

/// `09:05`, `09:05:30` or `09:05:30.123456789`.
fn parse_clock(date: NaiveDate, text: &str) -> Option<NaiveDateTime> {
    let mut parts = text.split('.').next()?.split(':');
    let hour = parts.next()?.parse().ok()?;
    let minute = parts.next()?.parse().ok()?;
    let second = parts.next().map_or(Some(0), |s| s.parse().ok())?;
    date.and_hms_opt(hour, minute, second)
}

fn clock_precision(text: &str) -> TimePrecision {
    if text.matches(':').count() >= 2 {
        TimePrecision::Second
    } else {
        TimePrecision::Minute
    }
}

/// Date columns; leaves `columns` at the file name.
fn parse_modified(columns: &mut Columns<'_>, zone: ServerZone) -> Option<(SystemTime, TimePrecision)> {
    let first = columns.next()?;

    // `--full-time`: 2025-12-25 09:05:30.000000000 +0700
    if let Ok(date) = NaiveDate::parse_from_str(first, "%Y-%m-%d") {
        let clock = columns.next_exact()?;
        let time = parse_clock(date, clock)?;
        let following = columns.0.split(' ').next().unwrap_or("");
        let time = match parse_offset(following) {
            Some(offset) => {
                columns.next_exact();
                ServerZone::Offset(offset).to_system_time(time)
            }
            None => zone.to_system_time(time),
        }?;
        return Some((time, clock_precision(clock)));
    }

    // `25 Dec`, `Dec 25` or, in another full format, `Thu Dec 25 09:05:30 2025`
    let day_first = first.parse::<u32>().ok();
    let mut month = if day_first.is_some() {
        parse_month(columns.next()?)
    } else {
        parse_month(first)
    };
    let with_weekday = month.is_none() && day_first.is_none();
    if with_weekday {
        month = parse_month(columns.next()?);
    }
    let month = month?;
    let day = match day_first {
        Some(day) => day,
        None => columns.next_exact()?.parse().ok()?,
    };

    if with_weekday {
        let clock = columns.next()?;
        let year = columns.next_exact()?.parse().ok()?;
        let date = NaiveDate::from_ymd_opt(year, month, day)?;
        let time = zone.to_system_time(parse_clock(date, clock)?)?;
        return Some((time, clock_precision(clock)));
    }

    let time_or_year = if day_first.is_some() {
        columns.next()?
    } else {
        columns.next_time_or_year()?
    };
    if time_or_year.contains(':') {
        // Listed without a year: the last such date. The server may be a day ahead of us.
        let now = Local::now().naive_local();
        let in_year = |year| {
            NaiveDate::from_ymd_opt(year, month, day).and_then(|d| parse_clock(d, time_or_year))
        };
        let time = in_year(now.year())
            .filter(|time| *time <= now + TimeDelta::days(1))
            .or_else(|| in_year(now.year() - 1))?;
        Some((zone.to_system_time(time)?, clock_precision(time_or_year)))
    } else {
        // Only the day is known; like the original, show that very day whatever the zone.
        let date = NaiveDate::from_ymd_opt(time_or_year.parse().ok()?, month, day)?;
        let time = ServerZone::Client.to_system_time(date.and_hms_opt(0, 0, 0)?)?;
        Some((time, TimePrecision::Day))
    }
}

/// Parses one line of `ls -l` output. `None` when it does not describe a file.
pub(crate) fn parse_ls_line(line: &str, parent_dir: &str, zone: ServerZone) -> Option<RemoteEntry> {
    let line = line.trim_end_matches('\r').replace('\t', " ");
    let (mode, rest) = line.split_at_checked(10)?;
    let (file_type, rights) = mode.split_at_checked(1)?;
    let kind = match file_type {
        "d" => EntryKind::Directory,
        "-" => EntryKind::File,
        "l" => EntryKind::Symlink,
        "b" | "c" | "p" | "s" | "D" | "w" | "?" => EntryKind::Other,
        _ => return None,
    };
    if !rights.bytes().all(|b| b"rwxsStTlL-?".contains(&b)) {
        return None;
    }
    // Marks of extended attributes and access lists.
    let rest = rest.trim_start_matches(['+', '@', '.']).trim_start();
    let mut columns = Columns(rest);

    let mut entry = RemoteEntry {
        name: String::new(),
        full_path: String::new(),
        kind,
        size: 0,
        modified: None,
        permissions: None,
        owner: None,
        group: None,
        symlink_target: None,
        time_precision: Default::default(),
    };
    if rights.contains('?') {
        // Present, but its attributes cannot be read: `d????????? ? ? ? ?      ? name`
        for _ in 0..5 {
            columns.next()?;
        }
    } else {
        entry.permissions = FilePermissions::parse_rwx(rights);
        let first = columns.next()?;
        // Android does not list the number of links.
        entry.owner = Some(if first.parse::<u64>().is_ok() {
            columns.next()?.to_string()
        } else {
            first.to_string()
        });
        // Group names can contain spaces: everything up to the size belongs to the name.
        let mut group = columns.next()?.to_string();
        entry.size = loop {
            let column = columns.next()?;
            if let Ok(size) = column.parse() {
                break size;
            }
            if let Some((major, minor)) = column.split_once(',') {
                // Device numbers `8, 1` or `8,1` in place of the size.
                if major.parse::<u32>().is_ok() {
                    if minor.is_empty() {
                        columns.next()?;
                    }
                    break 0;
                }
            }
            group.push(' ');
            group.push_str(column);
        };
        entry.group = Some(group);
        let (modified, precision) = parse_modified(&mut columns, zone)?;
        entry.modified = Some(modified);
        entry.time_precision = precision;
    }

    let mut name = columns.0;
    if kind == EntryKind::Symlink {
        if let Some((link, target)) = name.split_once(" -> ") {
            name = link;
            entry.symlink_target = Some(target.to_string());
        }
    }
    if name.is_empty() {
        return None;
    }
    entry.name = name.to_string();
    entry.full_path = join_remote_path(parent_dir, name);
    Some(entry)
}

/// Parses the listing of a directory. A line that cannot be understood is an error: a file missing
/// from the result would look deleted to a synchronization.
pub(crate) fn parse_ls_listing(
    output: &str,
    dir: &str,
    zone: ServerZone,
) -> CoreResult<Vec<RemoteEntry>> {
    let mut entries = Vec::new();
    let mut listed_any = false;
    for (index, line) in output.lines().enumerate() {
        match parse_ls_line(line, dir, zone) {
            Some(entry) => {
                listed_any = true;
                if entry.name != "." && entry.name != ".." {
                    entries.push(entry);
                }
            }
            None if line.trim().is_empty() => {}
            // `total 12`, in the language of the server
            None if index == 0 && line.split_whitespace().count() <= 2 => {}
            None => {
                return Err(CoreError::Protocol(format!(
                    "Unexpected directory listing line: {line}"
                )));
            }
        }
    }
    if !listed_any {
        // Even an empty directory lists "." and "..".
        return Err(CoreError::Protocol(format!(
            "The server returned no listing of {dir}"
        )));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    const UTC: ServerZone = ServerZone::Offset(match FixedOffset::east_opt(0) {
        Some(offset) => offset,
        None => panic!(),
    });

    fn at(secs: u64) -> Option<SystemTime> {
        Some(UNIX_EPOCH + Duration::from_secs(secs))
    }

    fn parse(line: &str) -> RemoteEntry {
        parse_ls_line(line, "/srv", UTC).unwrap_or_else(|| panic!("not parsed: {line}"))
    }

    #[test]
    fn full_time_uses_the_listed_offset() {
        // 2025-12-25 02:00:00 UTC
        let entry = parse(
            "-rw-r--r-- 1 deploy staff 128 2025-12-25 09:00:00.000000000 +0700 my  spaced  file",
        );
        assert_eq!(entry.modified, at(1_766_628_000));
        assert_eq!(entry.name, "my  spaced  file");
        assert_eq!(entry.full_path, "/srv/my  spaced  file");
        assert_eq!(entry.size, 128);
        assert_eq!(entry.permissions.unwrap().to_octal_string(), "0644");

        // Without an offset, and with an offset west of Greenwich.
        assert_eq!(parse("-rw-r--r-- 1 a b 1 2025-12-25 02:00:00 f").modified, at(1_766_628_000));
        assert_eq!(
            parse("-rw-r--r-- 1 a b 1 2025-12-24 22:30:00 -0330 f").modified,
            at(1_766_628_000)
        );
        assert_eq!(
            parse("-rw-r--r-- 1 a b 1 Thu Dec 25 02:00:00 2025 f").modified,
            at(1_766_628_000)
        );
    }

    #[test]
    fn listed_times_without_offset_follow_the_server_zone() {
        let line = "-rw-r--r-- 1 a b 1 2025-12-25 09:00 f";
        let zone = ServerZone::detect("+0700\n");
        let entry = parse_ls_line(line, "/", zone).unwrap();
        if zone == ServerZone::Client {
            // This computer is in that zone itself.
            assert_eq!(Local::now().offset().local_minus_utc(), 7 * 3600);
        }
        assert_eq!(entry.modified, at(1_766_628_000));
        assert_eq!(ServerZone::detect("%z"), ServerZone::Unknown);
        assert_eq!(ServerZone::detect("+0000"), UTC);

        // Without a year the date is the last one that has passed.
        let now = SystemTime::now();
        let entry = parse("-rw-r--r-- 1 a b 1 Dec 31 23:59 f").modified.unwrap();
        assert!(entry <= now + Duration::from_secs(2 * 86_400));
        assert!(entry >= now - Duration::from_secs(367 * 86_400));

        // Only the day is known: it is that day here, whatever the zone of the server.
        let day = parse("-rw-r--r-- 1 a b 1 Dec 25  2024 f").modified.unwrap();
        let day = DateTime::<Local>::from(day).naive_local();
        assert_eq!(day.to_string(), "2024-12-25 00:00:00");
    }

    #[test]
    fn unusual_columns() {
        let entry = parse("-rw-r--r--+ 1 bob domain users 42 2025-12-25 02:00:00 +0000  lead");
        assert_eq!(entry.group.as_deref(), Some("domain users"));
        assert_eq!((entry.size, entry.name.as_str()), (42, " lead"));

        let device = parse("brw-rw---- 1 root disk 8, 1 2025-12-25 02:00:00 +0000 sda1");
        assert_eq!((device.kind, device.name.as_str()), (EntryKind::Other, "sda1"));

        let android = parse("drwxrwx--x root sdcard_rw 4096 2025-12-25 02:00 DCIM");
        assert_eq!(android.owner.as_deref(), Some("root"));
        assert_eq!(android.name, "DCIM");

        let unreadable = parse("d????????? ? ? ? ?            ? secret");
        assert_eq!((unreadable.kind, unreadable.name.as_str()), (EntryKind::Directory, "secret"));
        assert!(unreadable.permissions.is_none() && unreadable.modified.is_none());

        let link = parse("lrwxrwxrwx 1 a b 4 Dec 25  2024 link -> ../real dir");
        assert_eq!(link.name, "link");
        assert_eq!(link.symlink_target.as_deref(), Some("../real dir"));

        let day_first = parse("-rw-r--r-- 1 a b 7 25 Dec 2024 f");
        assert_eq!((day_first.size, day_first.name.as_str()), (7, "f"));
    }

    #[test]
    fn incomplete_listings_are_errors() {
        let list = |text: &str| parse_ls_listing(text, "/srv", UTC);
        let dots = "drwxr-xr-x 2 a b 40 2025-12-25 02:00:00 +0000 .\n\
                    drwxr-xr-x 9 a b 40 2025-12-25 02:00:00 +0000 ..\n";
        assert!(list(&format!("total 0\n{dots}")).unwrap().is_empty());
        assert!(list(&format!("insgesamt 0\n{dots}")).unwrap().is_empty());
        assert!(list("").is_err());
        assert!(list("total 0\n").is_err());
        assert!(list(&format!("{dots}second line of a file name\n")).is_err());
    }
}
