use crate::error::{CoreError, CoreResult};
use chrono::{Datelike, Local, Months, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Timelike};
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

/// WinSCP file mask: include masks, optionally followed by `|` and exclude masks.
///
/// Masks are separated by `;` or `,`. A mask is a name (`*.log`) or a path (`*/tmp/*.log`), a
/// trailing `/` makes it a directory mask, and it can be followed by size (`>1M`, `<=100K`) and
/// time (`<2026-01-31`, `>=7DS`, `>today`) conditions. `*`, `?` and `[a-z]`/`[!a-z]` are
/// wildcards; `[*]` stands for the character itself, and so does a doubled `;`, `,`, `|`, `<` or `>`.
///
/// Example: `*.rs; *.toml>1K | target/; *.log; node_modules/`
///
/// A mask that cannot be parsed matches nothing; use [`FileMask::validate`] to report it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "FileMaskText", into = "FileMaskText")]
pub struct FileMask {
    pub raw: String,
    include_files: Vec<Mask>,
    exclude_files: Vec<Mask>,
    include_dirs: Vec<Mask>,
    exclude_dirs: Vec<Mask>,
    /// Full paths of the operation root, for masks with absolute paths.
    roots: Vec<String>,
    error: Option<String>,
}

/// Only the text is stored; the other fields of configurations saved by older versions are ignored.
#[derive(Serialize, Deserialize)]
struct FileMaskText {
    #[serde(default)]
    raw: String,
}

impl From<FileMaskText> for FileMask {
    fn from(text: FileMaskText) -> Self {
        Self::parse(&text.raw)
    }
}

impl From<FileMask> for FileMaskText {
    fn from(mask: FileMask) -> Self {
        Self { raw: mask.raw }
    }
}

impl PartialEq for FileMask {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for FileMask {}

impl FileMask {
    pub fn parse(spec: &str) -> Self {
        Self::try_parse(spec).unwrap_or_else(|error| Self {
            raw: spec.to_string(),
            error: Some(error),
            ..Default::default()
        })
    }

    /// Checks the syntax of a mask. The error is a message for the user.
    pub fn validate(spec: &str) -> Result<(), String> {
        Self::try_parse(spec).map(|_| ())
    }

    /// Fails when the mask could not be parsed, so that an operation does not run without its filter.
    pub(crate) fn ensure_valid(&self) -> CoreResult<()> {
        match &self.error {
            Some(error) => Err(CoreError::InvalidConfig(format!(
                "File mask '{}': {error}",
                self.raw
            ))),
            None => Ok(()),
        }
    }

    /// The same mask for an operation on the given root directories, so that masks with absolute
    /// paths (`/var/www/logs/`) can match relative paths.
    pub(crate) fn rooted_at(&self, roots: &[&str]) -> Self {
        let mut mask = self.clone();
        mask.roots = roots
            .iter()
            .map(|root| {
                let unix = root.replace('\\', "/");
                let unix = unix.strip_prefix("//?/").unwrap_or(&unix);
                unix.trim_end_matches('/').to_lowercase()
            })
            .collect();
        mask
    }

    fn try_parse(spec: &str) -> Result<Self, String> {
        let mut mask = Self {
            raw: spec.to_string(),
            ..Default::default()
        };
        let mut include = true;
        for (delimiter, part) in split_delimited(spec, ";,|") {
            if delimiter == Some('|') {
                if !include {
                    return Err("The '|' separator can be used only once".into());
                }
                include = false;
            }
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (directory, parsed) = Mask::parse(part)?;
            let list = match (directory, include) {
                (false, true) => &mut mask.include_files,
                (false, false) => &mut mask.exclude_files,
                (true, true) => &mut mask.include_dirs,
                (true, false) => &mut mask.exclude_dirs,
            };
            list.push(parsed);
        }
        Ok(mask)
    }

    pub fn is_empty(&self) -> bool {
        self.error.is_none()
            && self.include_files.is_empty()
            && self.exclude_files.is_empty()
            && self.include_dirs.is_empty()
            && self.exclude_dirs.is_empty()
    }

    /// Tests a bare name. Path masks and masks with size or time conditions do not match it.
    pub fn matches(&self, name: &str, is_dir: bool) -> bool {
        self.matches_components(&[name], is_dir, None, None)
    }

    /// Full WinSCP mask test: name, path relative to the operation root, size and time conditions.
    /// As in WinSCP, a mask with a size or time condition does not match a file whose size or time
    /// is unknown. Directory masks have no conditions, so `size` and `modified` are ignored for them.
    pub fn matches_entry(
        &self,
        rel_path: &str,
        is_dir: bool,
        size: Option<u64>,
        modified: Option<SystemTime>,
    ) -> bool {
        self.matches_components(&path_components(rel_path), is_dir, size, modified)
    }

    /// Ancestor-aware relative path matching.
    ///
    /// - Rejects any path if an ancestor directory (or the directory itself) matches `exclude_dirs`.
    /// - If `include_dirs` is non-empty, allows subdirectories when any ancestor directory matches
    ///   `include_dirs` (e.g., `src/` allows `src/utils/` unless excluded).
    pub fn matches_rel_path(&self, rel_path: &str, is_dir: bool) -> bool {
        self.matches_entry(rel_path, is_dir, None, None)
    }

    fn matches_components(
        &self,
        components: &[&str],
        is_dir: bool,
        size: Option<u64>,
        modified: Option<SystemTime>,
    ) -> bool {
        if self.error.is_some() {
            return false;
        }
        let Some((name, ancestors)) = components.split_last() else {
            return is_dir;
        };
        let dirs = if is_dir { components } else { ancestors };
        if self.dir_or_ancestor_matches(&self.exclude_dirs, dirs) {
            return false;
        }
        if !dirs.is_empty()
            && !self.include_dirs.is_empty()
            && !self.dir_or_ancestor_matches(&self.include_dirs, dirs)
        {
            return false;
        }
        if is_dir {
            return true;
        }
        let parent = ancestors.join("/");
        let any = |masks: &[Mask]| {
            masks.iter().any(|mask| {
                mask.matches_path(&parent, name, &self.roots)
                    && mask.matches_conditions(size, modified)
            })
        };
        !any(&self.exclude_files) && (self.include_files.is_empty() || any(&self.include_files))
    }

    fn dir_or_ancestor_matches(&self, masks: &[Mask], components: &[&str]) -> bool {
        !masks.is_empty()
            && (0..components.len()).any(|idx| {
                let parent = components[..idx].join("/");
                masks
                    .iter()
                    .any(|mask| mask.matches_path(&parent, components[idx], &self.roots))
            })
    }

    /// Returns whether directory traversal should descend into `rel_dir`.
    pub fn should_descend_dir(&self, rel_dir: &str) -> bool {
        if self.error.is_some() {
            return false;
        }
        let components = path_components(rel_dir);
        if components.is_empty() {
            return true;
        }
        if self.dir_or_ancestor_matches(&self.exclude_dirs, &components) {
            return false;
        }
        self.include_dirs.is_empty()
            || self.dir_or_ancestor_matches(&self.include_dirs, &components)
            // An ancestor of a directory included by its path (e.g. `a` for `a/b/`).
            || self.include_dirs.iter().any(|mask| {
                mask.dir
                    .as_ref()
                    .is_some_and(|dir| dir.may_match_below(&components, &self.roots))
            })
    }

    /// Default WinSCP automatic text-mode extensions.
    pub fn default_text_extensions() -> Self {
        Self::parse(
            "*.html; *.htm; *.txt; *.php; *.php3; *.cgi; *.c; *.cpp; *.h; *.rs; *.toml; *.json; *.yaml; *.yml; *.xml; *.css; *.js; *.ts; *.md; *.sh; *.bat; *.ini; *.conf; *.cfg; *.py; *.sql; *.csv",
        )
    }
}

fn path_components(path: &str) -> Vec<&str> {
    path.split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect()
}

/// Splits `text` at any of `delimiters`, where a doubled delimiter stands for the character itself.
/// Returns each part with the delimiter that precedes it.
fn split_delimited(text: &str, delimiters: &str) -> Vec<(Option<char>, String)> {
    let mut parts = Vec::new();
    let mut preceding = None;
    let mut part = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if !delimiters.contains(c) {
            part.push(c);
        } else if chars.peek() == Some(&c) {
            chars.next();
            part.push(c);
        } else {
            parts.push((preceding, std::mem::take(&mut part)));
            preceding = Some(c);
        }
    }
    parts.push((preceding, part));
    parts
}

fn invalid_near(text: &str) -> String {
    format!("Mask is invalid near '{text}'")
}

#[derive(Debug, Clone)]
struct Mask {
    dir: Option<DirMask>,
    name: NameMask,
    size_above: Option<Limit<u64>>,
    size_below: Option<Limit<u64>>,
    modified_after: Option<Limit<TimeSpec>>,
    modified_before: Option<Limit<TimeSpec>>,
}

#[derive(Debug, Clone)]
struct Limit<T> {
    value: T,
    inclusive: bool,
}

impl Mask {
    /// Returns the mask and whether it is a directory mask.
    fn parse(spec: &str) -> Result<(bool, Self), String> {
        let mut directory = false;
        let mut mask = Self {
            dir: None,
            name: NameMask::Any,
            size_above: None,
            size_below: None,
            modified_after: None,
            modified_before: None,
        };
        for (delimiter, part) in split_delimited(spec, "<>") {
            let part = part.trim();
            let Some(delimiter) = delimiter else {
                let path = part.replace('\\', "/");
                let trimmed = path.trim_end_matches('/');
                directory = trimmed.len() < path.len();
                let (dir, name) = match trimmed.rfind('/') {
                    Some(idx) => (Some(&trimmed[..idx]), &trimmed[idx + 1..]),
                    None => (None, trimmed),
                };
                mask.dir = dir.map(DirMask::parse).transpose()?;
                mask.name = NameMask::parse(name)?;
                continue;
            };

            let condition = format!("{delimiter}{part}");
            if directory {
                return Err(invalid_near(&condition));
            }
            let (inclusive, value) = match part.strip_prefix('=') {
                Some(rest) => (true, rest.trim()),
                None => (false, part),
            };
            let duplicate = if let Some(value) = TimeSpec::parse(value) {
                let slot = if delimiter == '>' {
                    &mut mask.modified_after
                } else {
                    &mut mask.modified_before
                };
                slot.replace(Limit { value, inclusive }).is_some()
            } else if let Some(value) = parse_size(value) {
                let slot = if delimiter == '>' {
                    &mut mask.size_above
                } else {
                    &mut mask.size_below
                };
                slot.replace(Limit { value, inclusive }).is_some()
            } else {
                true
            };
            if duplicate {
                return Err(invalid_near(&condition));
            }
        }
        Ok((directory, mask))
    }

    fn matches_path(&self, parent: &str, name: &str, roots: &[String]) -> bool {
        self.name.matches(name)
            && self
                .dir
                .as_ref()
                .is_none_or(|dir| dir.matches(parent, roots))
    }

    fn matches_conditions(&self, size: Option<u64>, modified: Option<SystemTime>) -> bool {
        fn holds<T: PartialOrd>(actual: Option<T>, bound: Option<T>, inclusive: bool, above: bool) -> bool {
            let (Some(actual), Some(bound)) = (actual, bound) else {
                return false;
            };
            (inclusive && actual == bound) || if above { actual > bound } else { actual < bound }
        }
        let size_ok = |limit: &Option<Limit<u64>>, above| {
            limit
                .as_ref()
                .is_none_or(|l| holds(size, Some(l.value), l.inclusive, above))
        };
        let time_ok = |limit: &Option<Limit<TimeSpec>>, above| {
            limit
                .as_ref()
                .is_none_or(|l| holds(modified, l.value.resolve(), l.inclusive, above))
        };
        size_ok(&self.size_above, true)
            && size_ok(&self.size_below, false)
            && time_ok(&self.modified_after, true)
            && time_ok(&self.modified_before, false)
    }
}

#[derive(Debug, Clone)]
enum NameMask {
    /// `*` and `*.*`, also for names without a dot.
    Any,
    /// `*.`: names without an extension.
    NoExtension(Glob),
    Glob(Glob),
}

impl NameMask {
    fn parse(text: &str) -> Result<Self, String> {
        Ok(match text {
            "" | "*" | "*.*" => Self::Any,
            "*." => Self::NoExtension(Glob::parse(text)?),
            _ => Self::Glob(Glob::parse(text)?),
        })
    }

    fn matches(&self, name: &str) -> bool {
        match self {
            Self::Any => true,
            Self::NoExtension(glob) => !name.contains('.') || glob.matches(name),
            Self::Glob(glob) => glob.matches(name),
        }
    }
}

/// Directory part of a path mask, compared with the whole path of the parent directory.
#[derive(Debug, Clone)]
struct DirMask {
    text: String,
    glob: Glob,
    /// Starts with `./`: only relative to the operation root.
    relative_only: bool,
}

impl DirMask {
    fn parse(text: &str) -> Result<Self, String> {
        let (text, relative_only) = if text == "." {
            ("", true)
        } else if let Some(rest) = text.strip_prefix("./") {
            (rest, true)
        } else if text.is_empty() {
            ("/", false)
        } else {
            (text, false)
        };
        Ok(Self {
            text: text.to_lowercase(),
            glob: Glob::parse(text)?,
            relative_only,
        })
    }

    fn matches(&self, parent: &str, roots: &[String]) -> bool {
        if self.glob.matches(parent) {
            return true;
        }
        if self.relative_only {
            return false;
        }
        // The operation root has some path as well, so `*/tmp` matches also `tmp` in the root.
        self.glob.matches(&format!("/{parent}"))
            || roots.iter().any(|root| {
                if parent.is_empty() {
                    self.glob.matches(root)
                } else {
                    self.glob.matches(&format!("{root}/{parent}"))
                }
            })
    }

    /// Whether a directory with this path can exist in `components` or below.
    fn may_match_below(&self, components: &[&str], roots: &[String]) -> bool {
        let mut variants = vec![self.text.trim_start_matches('/')];
        if !self.relative_only {
            variants.extend(roots.iter().filter_map(|root| {
                self.text
                    .strip_prefix(root.as_str())
                    .and_then(|rest| rest.strip_prefix('/'))
            }));
        }
        variants.into_iter().any(|variant| {
            let mut segments = variant.split('/');
            for component in components {
                match segments.next() {
                    // An asterisk can cover any number of directories.
                    Some(segment) if segment.contains('*') => return true,
                    Some(segment) if glob_match(segment, component) => {}
                    _ => return false,
                }
            }
            true
        })
    }
}

/// Size with an optional unit: `100`, `100K`, `1 M`, `2G`.
fn parse_size(text: &str) -> Option<u64> {
    let digits = text.len() - text.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let (number, unit) = text.split_at(digits);
    let multiplier: u64 = match unit.trim().to_ascii_uppercase().as_str() {
        "" => 1,
        "K" => 1 << 10,
        "M" => 1 << 20,
        "G" => 1 << 30,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(multiplier)
}

#[derive(Debug, Clone, Copy)]
enum TimeUnit {
    Second,
    Minute,
    Hour,
    Day,
    Year,
}

#[derive(Debug, Clone, Copy)]
enum TimeSpec {
    /// Local date and time.
    Absolute(NaiveDateTime),
    /// This long ago, optionally moved to the start of that second, minute, hour, day or year.
    /// Evaluated when matching, as a mask can be kept for a long time.
    Ago {
        amount: u32,
        unit: TimeUnit,
        from_start: bool,
    },
}

impl TimeSpec {
    /// `2026-01-31`, `2026-01-31 14:30`, `2026-01-31 14:30:15`, `today`, `yesterday`, or a number
    /// with `S`, `N` (minutes), `H`, `D` or `Y`, where another `S` means the start of the period.
    fn parse(text: &str) -> Option<Self> {
        let spec = Self::parse_absolute(text).or_else(|| Self::parse_relative(text))?;
        spec.resolve().map(|_| spec)
    }

    fn parse_absolute(text: &str) -> Option<Self> {
        let (date, time) = match text.split_once(' ') {
            Some((date, time)) => (date, time.trim()),
            None => (text, "0:00"),
        };
        if date.split('-').next()?.len() != 4 {
            return None;
        }
        let date = NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
        let time = NaiveTime::parse_from_str(time, "%H:%M:%S")
            .or_else(|_| NaiveTime::parse_from_str(time, "%H:%M"))
            .ok()?;
        Some(Self::Absolute(date.and_time(time)))
    }

    fn parse_relative(text: &str) -> Option<Self> {
        let upper = text.to_ascii_uppercase();
        let upper = match upper.as_str() {
            "TODAY" => "0DS",
            "YESTERDAY" => "1DS",
            other => other,
        };
        let digits = upper.len() - upper.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let (number, unit) = upper.split_at(digits);
        let unit = unit.trim();
        let (unit, from_start) = match unit.strip_suffix('S') {
            Some(rest) if rest.len() == 1 => (rest, true),
            _ => (unit, false),
        };
        Some(Self::Ago {
            amount: number.parse::<u32>().ok()?,
            unit: match unit {
                "S" => TimeUnit::Second,
                "N" => TimeUnit::Minute,
                "H" => TimeUnit::Hour,
                "D" => TimeUnit::Day,
                "Y" => TimeUnit::Year,
                _ => return None,
            },
            from_start,
        })
    }

    fn resolve(self) -> Option<SystemTime> {
        let local = match self {
            Self::Absolute(time) => time,
            Self::Ago {
                amount,
                unit,
                from_start,
            } => {
                let now = Local::now().naive_local();
                let n = i64::from(amount);
                let time = match unit {
                    TimeUnit::Second => now.checked_sub_signed(chrono::Duration::seconds(n)),
                    TimeUnit::Minute => now.checked_sub_signed(chrono::Duration::minutes(n)),
                    TimeUnit::Hour => now.checked_sub_signed(chrono::Duration::hours(n)),
                    TimeUnit::Day => now.checked_sub_signed(chrono::Duration::days(n)),
                    TimeUnit::Year => {
                        now.checked_sub_months(Months::new(amount.checked_mul(12)?))
                    }
                }?;
                if from_start {
                    let (date, clock) = (time.date(), time.time());
                    match unit {
                        TimeUnit::Second => {
                            date.and_hms_opt(clock.hour(), clock.minute(), clock.second())
                        }
                        TimeUnit::Minute => date.and_hms_opt(clock.hour(), clock.minute(), 0),
                        TimeUnit::Hour => date.and_hms_opt(clock.hour(), 0, 0),
                        TimeUnit::Day => date.and_hms_opt(0, 0, 0),
                        TimeUnit::Year => {
                            NaiveDate::from_ymd_opt(date.year(), 1, 1)?.and_hms_opt(0, 0, 0)
                        }
                    }?
                } else {
                    time
                }
            }
        };
        Local
            .from_local_datetime(&local)
            .earliest()
            // The hour skipped when daylight saving time starts.
            .or_else(|| {
                Local
                    .from_local_datetime(&(local + chrono::Duration::hours(1)))
                    .earliest()
            })
            .map(SystemTime::from)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobToken {
    Literal(char),
    AnyChar,
    AnyRun,
    Set {
        negate: bool,
        ranges: Vec<(char, char)>,
    },
}

/// Case-insensitive pattern with `*`, `?`, `[abc]`, `[a-z]` and `[!a-z]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Glob(Vec<GlobToken>);

impl Glob {
    fn parse(pattern: &str) -> Result<Self, String> {
        let mut tokens = Vec::new();
        let lower = pattern.to_lowercase();
        let mut chars = lower.chars().peekable();
        while let Some(c) = chars.next() {
            tokens.push(match c {
                '*' => GlobToken::AnyRun,
                '?' => GlobToken::AnyChar,
                '[' => {
                    let negate = chars.next_if_eq(&'!').is_some();
                    let mut ranges: Vec<(char, char)> = Vec::new();
                    loop {
                        match chars.next() {
                            Some(']') => break,
                            Some('-') => match (ranges.last_mut(), chars.next()) {
                                (Some(range), Some(end)) => range.1 = end,
                                _ => return Err(invalid_near(pattern)),
                            },
                            Some(c) => ranges.push((c, c)),
                            None => return Err(invalid_near(pattern)),
                        }
                    }
                    if ranges.is_empty() {
                        return Err(invalid_near(pattern));
                    }
                    GlobToken::Set { negate, ranges }
                }
                c => GlobToken::Literal(c),
            });
        }
        Ok(Self(tokens))
    }

    fn matches(&self, text: &str) -> bool {
        let p = &self.0;
        let t: Vec<char> = text.to_lowercase().chars().collect();
        let (mut pi, mut ti) = (0usize, 0usize);
        let (mut star_idx, mut match_idx) = (None, 0usize);

        while ti < t.len() {
            let single = match p.get(pi) {
                Some(GlobToken::Literal(c)) => *c == t[ti],
                Some(GlobToken::AnyChar) => true,
                Some(GlobToken::Set { negate, ranges }) => {
                    ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&t[ti])) != *negate
                }
                Some(GlobToken::AnyRun) | None => false,
            };
            if single {
                pi += 1;
                ti += 1;
            } else if p.get(pi) == Some(&GlobToken::AnyRun) {
                star_idx = Some(pi);
                match_idx = ti;
                pi += 1;
            } else if let Some(si) = star_idx {
                pi = si + 1;
                match_idx += 1;
                ti = match_idx;
            } else {
                return false;
            }
        }
        p[pi..].iter().all(|token| *token == GlobToken::AnyRun)
    }
}

/// Case-insensitive glob matching supporting `*`, `?` and `[...]` sets.
/// In a pattern with an unfinished set, `[` stands for itself.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    Glob::parse(pattern)
        .or_else(|_| Glob::parse(&pattern.replace('[', "[[]")))
        .is_ok_and(|glob| glob.matches(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn winscp_masks_include_exclude() {
        let mask = FileMask::parse("*.rs; *.toml | target/; *.log; node_modules/");
        assert!(mask.matches("main.rs", false));
        assert!(mask.matches("Cargo.toml", false));
        assert!(!mask.matches("debug.log", false));
        assert!(!mask.matches("readme.md", false));
        assert!(mask.matches("src", true));
        assert!(!mask.matches("target", true));
        assert!(!mask.matches("node_modules", true));
    }

    #[test]
    fn exclude_only_mask() {
        let mask = FileMask::parse("| .git/; *.tmp");
        assert!(mask.matches("hello.txt", false));
        assert!(!mask.matches("a.tmp", false));
        assert!(!mask.matches(".git", true));
        assert!(mask.matches("docs", true));
    }

    #[test]
    fn ancestor_aware_rel_path_and_descend() {
        let mask = FileMask::parse("*.rs; src/ | target/; .git/; *.log");
        assert!(mask.should_descend_dir("src"));
        assert!(mask.should_descend_dir("src/utils"));
        assert!(mask.matches_rel_path("src/utils", true));
        assert!(mask.matches_rel_path("src/utils/helper.rs", false));
        assert!(!mask.matches_rel_path("src/utils/debug.log", false));
        assert!(!mask.should_descend_dir("src/target"));
        assert!(!mask.matches_rel_path("src/target/gen.rs", false));
        assert!(!mask.should_descend_dir("docs"));
        assert!(!mask.matches_rel_path("docs/lib.rs", false));
        assert!(mask.matches_rel_path("build.rs", false));

        let excl = FileMask::parse("| .git/; node_modules/");
        assert!(!excl.matches_rel_path(".git/HEAD", false));
        assert!(!excl.matches_rel_path("web/node_modules/pkg/index.js", false));
        assert!(excl.matches_rel_path("web/src/index.js", false));
    }

    fn matches_size(mask: &str, size: u64) -> bool {
        FileMask::parse(mask).matches_entry("dir/a.bin", false, Some(size), None)
    }

    #[test]
    fn size_conditions() {
        const M: u64 = 1024 * 1024;
        assert!(matches_size(">1M", M + 1));
        assert!(!matches_size(">1M", M));
        assert!(matches_size(">=1M", M));
        assert!(matches_size("<100K", 100 * 1024 - 1));
        assert!(!matches_size("<100K", 100 * 1024));
        assert!(matches_size("<=100k", 100 * 1024));
        assert!(matches_size("*.bin > 1K < 1M", 5000));
        assert!(!matches_size("*.bin>1K<1M", 2 * M));
        assert!(!matches_size("*.txt>1K", 5000));
        assert!(!matches_size("| *.bin>1M", 2 * M));
        assert!(matches_size("| *.bin>1M", 10));
        // An unknown size does not meet a condition.
        assert!(!FileMask::parse(">1M").matches("a.bin", false));
    }

    #[test]
    fn time_conditions() {
        let at = |mask: &str, time: SystemTime| {
            FileMask::parse(mask).matches_entry("a.txt", false, Some(1), Some(time))
        };
        let local = |y, m, d, h| {
            SystemTime::from(Local.with_ymd_and_hms(y, m, d, h, 0, 0).earliest().unwrap())
        };
        assert!(at(">2025-06-15", local(2025, 6, 15, 1)));
        assert!(!at(">2025-06-15", local(2025, 6, 14, 23)));
        assert!(at("<2025-06-15 14:30", local(2025, 6, 15, 14)));
        assert!(!at("<2025-06-15 14:30:00", local(2025, 6, 15, 15)));
        assert!(at("*.txt>=2025-01-01<2026-01-01", local(2025, 6, 15, 1)));

        let now = SystemTime::now();
        let days = |n: u64| now - Duration::from_secs(n * 24 * 3600);
        assert!(at("<7DS", days(9)));
        assert!(!at("<7DS", days(5)));
        assert!(at(">7D", days(5)));
        assert!(!at(">1H", days(1)));
        assert!(at("<yesterday", days(3)));
        assert!(at(">=yesterday", now));
        assert!(!at(">today", days(2)));
        assert!(at(">=today", now));
        // An unknown time does not meet a condition.
        assert!(!FileMask::parse("<today").matches_entry("a.txt", false, Some(1), None));
    }

    #[test]
    fn path_masks_apply_to_files() {
        let mask = FileMask::parse("| config/local.php; */tmp/*.log; ./root.txt; /abs/*.key");
        assert!(!mask.matches_rel_path("config/local.php", false));
        assert!(!mask.matches_rel_path("Config/LOCAL.php", false));
        assert!(mask.matches_rel_path("local.php", false));
        assert!(mask.matches_rel_path("web/config/local.php", false));
        assert!(!mask.matches_rel_path("tmp/a.log", false));
        assert!(!mask.matches_rel_path("web/cache/tmp/a.log", false));
        assert!(mask.matches_rel_path("web/tmp2/a.log", false));
        assert!(!mask.matches_rel_path("root.txt", false));
        assert!(mask.matches_rel_path("sub/root.txt", false));

        let absolute = FileMask::parse("| /var/www/logs/; C:\\site\\*.key");
        assert!(absolute.matches_rel_path("logs/a.txt", false));
        let rooted = absolute.rooted_at(&["C:\\Site", "/var/www/"]);
        assert!(!rooted.matches_rel_path("logs/a.txt", false));
        assert!(!rooted.should_descend_dir("logs"));
        assert!(!rooted.matches_rel_path("server.key", false));
        assert!(rooted.matches_rel_path("sub/server.key", false));

        let below = FileMask::parse("a/b/; */deep/");
        assert!(below.should_descend_dir("a"));
        assert!(!below.matches_rel_path("a", true));
        assert!(below.matches_rel_path("a/b/c.txt", false));
        assert!(below.matches_rel_path("x/y/deep/c.txt", false));
        assert!(below.should_descend_dir("x/y"));
        assert!(!below.matches_rel_path("a/c.txt", false));
    }

    #[test]
    fn any_mask_escapes_and_sets() {
        assert!(FileMask::parse("*.*").matches("Makefile", false));
        assert!(!FileMask::parse("| *.*").matches("Makefile", false));
        assert!(FileMask::parse("*.").matches("Makefile", false));
        assert!(!FileMask::parse("*.").matches("a.txt", false));
        assert!(FileMask::parse("READ??.TXT").matches("readme.txt", false));

        assert!(FileMask::parse("a<<b;;c").matches("a<b;c", false));
        assert!(FileMask::parse("a||b,,c").matches("a|b,c", false));
        assert!(FileMask::parse("log[0-9a].txt").matches("LOG7.txt", false));
        assert!(!FileMask::parse("log[!0-9].txt").matches("log7.txt", false));
        assert!(FileMask::parse("what[?].txt").matches("what?.txt", false));
        assert!(!FileMask::parse("what[?].txt").matches("whats.txt", false));
        assert!(glob_match("a[1", "A[1"));
    }

    #[test]
    fn invalid_masks_are_reported_and_match_nothing() {
        for spec in [
            "*.txt>", "<", ">5X", "*.txt>1M>2M", "src/>1M", "a|b|c", "[abc", "[]", "[-a]",
            "<2025-13-01", ">", "a<>b", ">99999999999999999999",
        ] {
            assert!(FileMask::validate(spec).is_err(), "{spec}");
            let mask = FileMask::parse(spec);
            assert!(!mask.is_empty(), "{spec}");
            assert!(!mask.matches("a.txt", false), "{spec}");
            assert!(!mask.matches("dir", true), "{spec}");
            assert!(!mask.matches_entry("a.txt", false, Some(1), Some(SystemTime::now())));
            assert!(!mask.should_descend_dir("dir"), "{spec}");
            assert!(mask.ensure_valid().is_err(), "{spec}");
        }
        for spec in ["", "*", "*.txt; ; *.rs |", "| *.log", "*.txt>1M<=2G", "/", "*/"] {
            assert!(FileMask::validate(spec).is_ok(), "{spec}");
        }
    }
}
