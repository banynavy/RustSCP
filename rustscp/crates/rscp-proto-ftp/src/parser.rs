use crate::clock::{ListedTime, Precision};
use chrono::{Datelike, NaiveDate, NaiveDateTime, TimeDelta};
use rscp_core::{join_remote_path, normalize_remote_path, EntryKind, FilePermissions, RemoteEntry};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A listed file. The times of `LIST` still have to be converted to UTC; `entry.modified` holds
/// only those of `MLSD`.
#[derive(Debug)]
pub struct Listed {
    pub entry: RemoteEntry,
    pub time: Option<ListedTime>,
}

/// Meaning of one line of a directory listing.
#[derive(Debug)]
pub enum ListingLine {
    File(Box<Listed>),
    /// The directory itself or its parent.
    Dot,
    /// Not about a file, such as `total 12`.
    Note,
}

impl ListingLine {
    fn file(entry: RemoteEntry, time: Option<ListedTime>) -> Self {
        if entry.name == "." || entry.name == ".." {
            Self::Dot
        } else {
            Self::File(Box::new(Listed { entry, time }))
        }
    }
}

/// Parse MLSD/MLST fact string into `(kind, size, modified, permissions, symlink_target, is_dot_dir)`.
fn parse_mlsx_facts(
    facts_str: &str,
) -> (
    EntryKind,
    u64,
    Option<SystemTime>,
    Option<FilePermissions>,
    Option<String>,
    bool,
) {
    let mut kind = EntryKind::File;
    let mut size = 0u64;
    let mut modified: Option<SystemTime> = None;
    let mut permissions: Option<FilePermissions> = None;
    let mut symlink_target: Option<String> = None;
    let mut is_dot_dir = false;

    for fact in facts_str.split(';').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = fact.split_once('=') {
            match k.to_ascii_lowercase().as_str() {
                "type" => {
                    let v_lower = v.to_ascii_lowercase();
                    if v_lower == "dir" {
                        kind = EntryKind::Directory;
                    } else if v_lower == "cdir" || v_lower == "pdir" {
                        kind = EntryKind::Directory;
                        is_dot_dir = true;
                    } else if v_lower == "file" {
                        kind = EntryKind::File;
                    } else if v_lower == "os.unix=symlink"
                        || v_lower == "symlink"
                        || v_lower == "os.unix=slink"
                    {
                        kind = EntryKind::Symlink;
                    } else if let Some(rest) = v.get(..14).filter(|p| p.eq_ignore_ascii_case("os.unix=slink:")) {
                        let _ = rest;
                        kind = EntryKind::Symlink;
                        let target = &v[14..];
                        if !target.is_empty() {
                            symlink_target = Some(target.to_string());
                        }
                    } else {
                        kind = EntryKind::Other;
                    }
                }
                "size" | "sizd" => {
                    size = v.parse::<u64>().unwrap_or(0);
                }
                "modify" => {
                    modified = parse_mlsd_timestamp(v);
                }
                "unix.mode" => {
                    permissions = FilePermissions::parse_octal(v);
                }
                _ => {}
            }
        }
    }

    (kind, size, modified, permissions, symlink_target, is_dot_dir)
}

/// Parse an RFC 3659 `MLSD` line (e.g. `type=file;size=1234;modify=20250101120000; filename.txt`).
/// Preserves leading/trailing/internal spaces in filenames. `None` when the line is something else.
pub fn parse_mlsd_line(line: &str, parent_dir: &str) -> Option<ListingLine> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let (facts_str, name) = trimmed.split_once(' ')?;
    let is_facts = |facts: &str| {
        facts
            .split(';')
            .all(|fact| fact.is_empty() || fact.contains('='))
    };
    if name.is_empty() || !is_facts(facts_str) {
        return None;
    }

    let (kind, size, modified, permissions, symlink_target, is_dot_dir) = parse_mlsx_facts(facts_str);
    if is_dot_dir {
        return Some(ListingLine::Dot);
    }

    let entry = RemoteEntry {
        name: name.to_string(),
        full_path: join_remote_path(parent_dir, name),
        kind,
        size: if kind == EntryKind::Directory { 0 } else { size },
        modified,
        permissions,
        owner: None,
        group: None,
        symlink_target,
        time_precision: Default::default(),
    };
    Some(ListingLine::file(entry, None))
}

/// Parse an RFC 3659 `MLST` single-entry fact line (accepting `type=cdir`/`pdir`/`dir`/`file`/`OS.unix=slink`).
/// Extracts basename cleanly without `.trim()`ing spaces in the filename.
pub fn parse_mlst_line(line: &str, requested_path: &str) -> Option<RemoteEntry> {
    let stripped = line.trim_end_matches(['\r', '\n']);
    // RFC 3659 MLST fact lines begin with a single leading space before facts; trim only leading space before facts.
    let stripped = stripped.strip_prefix(' ').unwrap_or(stripped);
    let (facts_str, raw_name) = stripped.split_once(' ')?;
    if raw_name.is_empty() {
        return None;
    }

    let (kind, size, modified, permissions, symlink_target, _is_dot_dir) =
        parse_mlsx_facts(facts_str);

    let (name, full_path) = if raw_name == "/" {
        ("/".to_string(), "/".to_string())
    } else if raw_name.starts_with('/') {
        let without_trailing = raw_name.trim_end_matches('/');
        let base = without_trailing
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/");
        (base.to_string(), normalize_remote_path(raw_name))
    } else {
        let base = raw_name
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(raw_name);
        let fp = if requested_path.is_empty() {
            format!("/{base}")
        } else {
            normalize_remote_path(requested_path)
        };
        (base.to_string(), fp)
    };

    Some(RemoteEntry {
        name,
        full_path,
        kind,
        size: if kind == EntryKind::Directory { 0 } else { size },
        modified,
        permissions,
        owner: None,
        group: None,
        symlink_target,
        time_precision: Default::default(),
    })
}

fn parse_mlsd_timestamp(s: &str) -> Option<SystemTime> {
    let base = s.split('.').next()?;
    if base.len() < 14 {
        return None;
    }
    let dt = NaiveDateTime::parse_from_str(&base[..14], "%Y%m%d%H%M%S").ok()?;
    let secs = dt.and_utc().timestamp();
    if secs >= 0 {
        Some(UNIX_EPOCH + Duration::from_secs(secs as u64))
    } else {
        None
    }
}

fn parse_month_abbrev(s: &str) -> Option<u32> {
    match s.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// `09:05`, `09:05:30`, `09:05AM`
fn parse_clock(date: NaiveDate, text: &str) -> Option<ListedTime> {
    let upper = text.to_ascii_uppercase();
    let (clock, half) = match upper.strip_suffix("AM") {
        Some(clock) => (clock, Some(0)),
        None => match upper.strip_suffix("PM") {
            Some(clock) => (clock, Some(12)),
            None => (upper.as_str(), None),
        },
    };
    let mut parts = clock.split(':');
    let mut hour: u32 = parts.next()?.parse().ok()?;
    let minute = parts.next()?.parse().ok()?;
    let second = parts.next().map(|s| s.split('.').next().unwrap_or(s).parse());
    if let Some(offset) = half {
        hour = hour % 12 + offset;
    }
    let precision = if second.is_some() {
        Precision::Second
    } else {
        Precision::Minute
    };
    let second = second.unwrap_or(Ok(0)).ok()?;
    Some(ListedTime {
        time: date.and_hms_opt(hour, minute, second)?,
        precision,
    })
}

/// Date of a Unix listing at the start of `tokens`, and the number of tokens it takes.
/// `now` completes dates listed without a year.
fn parse_unix_date(tokens: &[&str], now: NaiveDateTime) -> Option<(ListedTime, usize)> {
    let first = *tokens.first()?;
    if let Ok(date) = NaiveDate::parse_from_str(first, "%Y-%m-%d") {
        return Some((parse_clock(date, tokens.get(1)?)?, 2));
    }

    let (second, third) = (*tokens.get(1)?, *tokens.get(2)?);
    let (month, day) = match parse_month_abbrev(first) {
        Some(month) => (month, second),
        None => (parse_month_abbrev(second)?, first),
    };
    let day = day.parse().ok()?;
    let listed = if third.contains(':') {
        let in_year = |year| parse_clock(NaiveDate::from_ymd_opt(year, month, day)?, third);
        // The last such date. The server may be a day ahead of us.
        in_year(now.year())
            .filter(|listed| listed.time <= now + TimeDelta::days(1))
            .or_else(|| in_year(now.year() - 1))?
    } else {
        let year = third.parse().ok().filter(|_| third.len() == 4)?;
        ListedTime {
            time: NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(0, 0, 0)?,
            precision: Precision::Day,
        }
    };
    Some((listed, 3))
}

/// `12-25-26`, `12-25-2026` or `2026-12-25`
fn parse_dos_date(text: &str) -> Option<NaiveDate> {
    if let Ok(date) = NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return Some(date);
    }
    let mut parts = text.split('-');
    let month = parts.next()?.parse().ok()?;
    let day = parts.next()?.parse().ok()?;
    let year: i32 = parts.next()?.parse().ok()?;
    let year = match year {
        0..=69 => 2000 + year,
        70..=99 => 1900 + year,
        _ => year,
    };
    NaiveDate::from_ymd_opt(year, month, day)
}

fn token_spans(line: &str, max_tokens: usize) -> Vec<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut spans = Vec::with_capacity(max_tokens);
    let mut i = 0;
    while i < bytes.len() && spans.len() < max_tokens {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        spans.push((start, i));
    }
    spans
}

fn parse_unix_list_line(raw: &str, parent_dir: &str, now: NaiveDateTime) -> Option<ListingLine> {
    let spans = token_spans(raw, 16);
    let tokens: Vec<&str> = spans.iter().map(|(start, end)| &raw[*start..*end]).collect();
    let mode = *tokens.first()?;
    let kind = match mode.chars().next()? {
        'd' => EntryKind::Directory,
        '-' => EntryKind::File,
        'l' => EntryKind::Symlink,
        'b' | 'c' | 'p' | 's' => EntryKind::Other,
        _ => return None,
    };

    // Servers differ in the columns between the mode and the size: some leave out the number of
    // links or the group, and names of groups can contain spaces. So look for the date that
    // follows a size. The third column comes last, as an owner can be called "may".
    let (date_at, (time, date_len)) = (4..tokens.len()).chain([3]).find_map(|at| {
        tokens.get(at - 1)?.parse::<u64>().ok()?;
        Some((at, parse_unix_date(tokens.get(at..)?, now)?))
    })?;
    let is_device = tokens[date_at - 2].ends_with(',');
    let size = if is_device {
        0
    } else {
        tokens[date_at - 1].parse().ok()?
    };
    let mut account = &tokens[1..date_at - 1 - usize::from(is_device)];
    if account.len() > 1 && account[0].parse::<u64>().is_ok() {
        account = &account[1..];
    }

    // The name begins after the single space that follows the date, so that its own spaces survive.
    let name_start = spans[date_at + date_len - 1].1 + 1;
    let raw_name = raw.get(name_start..).filter(|name| !name.is_empty())?;
    let (name, symlink_target) = match raw_name.split_once(" -> ") {
        Some((name, target)) if kind == EntryKind::Symlink => (name, Some(target.to_string())),
        _ => (raw_name, None),
    };
    let entry = RemoteEntry {
        full_path: join_remote_path(parent_dir, name),
        name: name.to_string(),
        kind,
        size: if kind == EntryKind::Directory { 0 } else { size },
        modified: None,
        permissions: mode.get(..10).and_then(FilePermissions::parse_rwx),
        owner: account.first().map(|owner| owner.to_string()),
        group: account
            .get(1..)
            .filter(|group| !group.is_empty())
            .map(|group| group.join(" ")),
        symlink_target,
        time_precision: Default::default(),
    };
    Some(ListingLine::file(entry, Some(time)))
}

fn parse_dos_list_line(raw: &str, parent_dir: &str) -> Option<ListingLine> {
    let spans = token_spans(raw, 3);
    let [date, time, size] = spans[..] else {
        return None;
    };
    let date = parse_dos_date(&raw[date.0..date.1])?;
    let time = parse_clock(date, &raw[time.0..time.1])?;
    // Skip column-padding whitespace after size/<DIR>, preserving all internal & trailing spaces in filename.
    let mut name = raw[size.1..].trim_start_matches([' ', '\t']);
    if name.is_empty() {
        return None;
    }

    let mut symlink_target = None;
    let size_or_type = &raw[size.0..size.1];
    let (kind, size) = match size_or_type.to_ascii_uppercase().as_str() {
        "<DIR>" => (EntryKind::Directory, 0),
        "<JUNCTION>" | "<SYMLINKD>" | "<SYMLINK>" => {
            // `name [target]`
            if let Some((link, target)) = name.strip_suffix(']').and_then(|n| n.split_once(" [")) {
                name = link;
                symlink_target = Some(target.to_string());
            }
            (EntryKind::Symlink, 0)
        }
        size => (EntryKind::File, size.replace(',', "").parse().ok()?),
    };
    let entry = RemoteEntry {
        full_path: join_remote_path(parent_dir, name),
        name: name.to_string(),
        kind,
        size,
        modified: None,
        permissions: None,
        owner: None,
        group: None,
        symlink_target,
        time_precision: Default::default(),
    };
    Some(ListingLine::file(entry, Some(time)))
}

/// `total 12`, on the first line also in the language of the server (`insgesamt 12`).
fn is_total_line(line: &str, is_first: bool) -> bool {
    let mut words = line.split_whitespace();
    let (Some(word), Some(number), None) = (words.next(), words.next(), words.next()) else {
        return false;
    };
    number.starts_with(|c: char| c.is_ascii_digit())
        && (is_first || word.eq_ignore_ascii_case("total"))
}

/// Parses a line of a Unix or Windows `LIST`. `None` when the line is not understood; it must not
/// be ignored then, because a file missing from a listing looks deleted.
pub fn parse_list_line(
    line: &str,
    parent_dir: &str,
    now: NaiveDateTime,
    is_first: bool,
) -> Option<ListingLine> {
    let raw = line.trim_end_matches(['\r', '\n']);
    if raw.trim().is_empty() || is_total_line(raw, is_first) {
        return Some(ListingLine::Note);
    }
    parse_unix_list_line(raw, parent_dir, now)
        .or_else(|| parse_dos_list_line(raw, parent_dir))
        .or_else(|| {
            // Like the original, take a single word for a name without further information.
            let name = raw.trim_end();
            (!name.contains([' ', '\t'])).then(|| {
                let entry = RemoteEntry {
                    full_path: join_remote_path(parent_dir, name),
                    name: name.to_string(),
                    kind: EntryKind::File,
                    size: 0,
                    modified: None,
                    permissions: None,
                    owner: None,
                    group: None,
                    symlink_target: None,
                    time_precision: Default::default(),
                };
                ListingLine::file(entry, None)
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> NaiveDateTime {
        "2026-12-26T12:00:00".parse().unwrap()
    }

    fn file(line: Option<ListingLine>) -> Listed {
        match line {
            Some(ListingLine::File(listed)) => *listed,
            other => panic!("not a file: {other:?}"),
        }
    }

    fn list(line: &str) -> Listed {
        file(parse_list_line(line, "/pub", now(), false))
    }

    fn time(listed: &Listed) -> String {
        listed.time.unwrap().time.to_string()
    }

    #[test]
    fn parses_mlsd_unix_and_dos() {
        let m = file(parse_mlsd_line(
            "type=file;size=2048;modify=20250615103000;unix.mode=0644; report.pdf",
            "/pub",
        ))
        .entry;
        assert_eq!(m.name, "report.pdf");
        assert_eq!(m.size, 2048);
        assert_eq!(m.full_path, "/pub/report.pdf");
        assert!(m.modified.is_some());

        let u = list("drwxr-xr-x 2 root root 4096 Dec 25 10:00 backups");
        assert!(u.entry.is_dir());
        assert_eq!(u.entry.name, "backups");
        assert_eq!(time(&u), "2026-12-25 10:00:00");
        // Later than now, so of the last year
        let u = list("drwxr-xr-x 2 root root 4096 Dec 28 10:00 backups");
        assert_eq!(time(&u), "2025-12-28 10:00:00");

        let d = list("12-25-26  09:15PM       <DIR>          wwwroot");
        assert!(d.entry.is_dir());
        assert_eq!(d.entry.name, "wwwroot");
        assert_eq!(time(&d), "2026-12-25 21:15:00");

        let df = list("12-25-2026  12:15AM       51,200 index.html");
        assert!(df.entry.is_file());
        assert_eq!(df.entry.size, 51200);
        assert_eq!(time(&df), "2026-12-25 00:15:00");

        let junction = list("12-25-26  09:15AM  <JUNCTION>  data [D:\\data]").entry;
        assert_eq!(junction.kind, EntryKind::Symlink);
        assert_eq!(junction.name, "data");
        assert_eq!(junction.symlink_target.as_deref(), Some("D:\\data"));
    }

    #[test]
    fn parses_unix_8_column_and_preserves_consecutive_spaces() {
        // 8-column Unix LIST (missing group column) with consecutive spaces in filename
        let listed = list("-rw-r--r-- 1 ftp 12345 Jan 15  2024 my  double  space.txt");
        assert_eq!(time(&listed), "2024-01-15 00:00:00");
        assert_eq!(listed.time.unwrap().precision, Precision::Day);
        let e = listed.entry;
        assert!(e.is_file());
        assert_eq!(e.owner.as_deref(), Some("ftp"));
        assert_eq!(e.group, None);
        assert_eq!(e.size, 12345);
        assert_eq!(e.name, "my  double  space.txt");
        assert_eq!(e.full_path, "/pub/my  double  space.txt");

        // DOS LIST preserving consecutive spaces
        let de = list("01-15-24  03:45PM       9999 my  spaced  doc.pdf").entry;
        assert_eq!(de.name, "my  spaced  doc.pdf");
        assert_eq!(de.size, 9999);
    }

    #[test]
    fn unusual_unix_columns() {
        let e = list("-rw-r--r-- 1 bob domain users 42 Jan 15 10:00 a file").entry;
        assert_eq!(e.owner.as_deref(), Some("bob"));
        assert_eq!(e.group.as_deref(), Some("domain users"));
        assert_eq!((e.size, e.name.as_str()), (42, "a file"));

        let e = list("-rw-r--r-- 1 may 12 2024 Jan 15 10:00 Report 5 May 12 2024").entry;
        assert_eq!((e.owner.as_deref(), e.group.as_deref()), (Some("may"), Some("12")));
        assert_eq!((e.size, e.name.as_str()), (2024, "Report 5 May 12 2024"));

        let e = list("d [RWCEAFMS] supervisor 512 Jan 16 18:53 login").entry;
        assert_eq!((e.kind, e.name.as_str()), (EntryKind::Directory, "login"));

        let e = list("brw-rw---- 1 root disk 8, 1 Jan 16 18:53 sda1").entry;
        assert_eq!((e.kind, e.size), (EntryKind::Other, 0));
        assert_eq!(e.group.as_deref(), Some("disk"));

        let e = list("-rw-r--r-- 1 a b 7 25 Dec 2024 f").entry;
        assert_eq!((e.size, e.name.as_str()), (7, "f"));
        let iso = list("-rw-r--r-- 1 a b 7 2024-12-25 09:05 f");
        assert_eq!(time(&iso), "2024-12-25 09:05:00");

        let link = list("lrwxrwxrwx 1 a b 4 Dec 25  2024 link -> /real dir").entry;
        assert_eq!(link.kind, EntryKind::Symlink);
        assert_eq!(link.symlink_target.as_deref(), Some("/real dir"));
        assert_eq!(list("name-only.txt").entry.name, "name-only.txt");
    }

    #[test]
    fn only_known_lines_are_not_about_files() {
        let parse = |line, is_first| parse_list_line(line, "/", now(), is_first);
        assert!(matches!(parse("total 12", false), Some(ListingLine::Note)));
        assert!(matches!(parse("insgesamt 12", true), Some(ListingLine::Note)));
        assert!(matches!(parse("  \r\n", false), Some(ListingLine::Note)));
        let dot = "drwxr-xr-x 2 root root 4096 Dec 25 10:00 .";
        assert!(matches!(parse(dot, false), Some(ListingLine::Dot)));

        for unknown in [
            "insgesamt 12",
            "+i8388621.48594,m825718503,r,s280,\tdjb.html",
            "-rw-r--r-- 1 a b many Dec 25 10:00 f",
            "Volume Unit    Referred Ext Used Recfm",
        ] {
            assert!(parse(unknown, false).is_none(), "{unknown}");
        }
        assert!(parse_mlsd_line("total 12", "/").is_none());
    }

    #[test]
    fn parses_mlst_cdir_slink_and_preserves_spaces() {
        let cdir = parse_mlst_line(
            " type=cdir;modify=20250615103000; /pub/my  folder",
            "/pub/my  folder",
        )
        .unwrap();
        assert!(cdir.is_dir());
        assert_eq!(cdir.name, "my  folder");
        assert_eq!(cdir.full_path, "/pub/my  folder");
        assert!(cdir.modified.is_some());
        let own = parse_mlsd_line("type=cdir;modify=20250615103000; /pub", "/pub");
        assert!(matches!(own, Some(ListingLine::Dot)));

        let slink = parse_mlst_line(
            "type=OS.unix=slink:/target; /pub/link_dir",
            "/pub/link_dir",
        )
        .unwrap();
        assert_eq!(slink.kind, EntryKind::Symlink);
        assert_eq!(slink.name, "link_dir");
        assert_eq!(slink.symlink_target.as_deref(), Some("/target"));

        // Trailing space preserved in MLST filename
        let spaced = parse_mlst_line("type=file;size=42; spaced name ", "/pub/spaced name ").unwrap();
        assert_eq!(spaced.name, "spaced name ");
        assert_eq!(spaced.size, 42);
    }
}
