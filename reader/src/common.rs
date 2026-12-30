//! What every reader needs: the row for the database, JSON text, times, addresses, and user names.
//!
//! Everything here gives exactly what the Python readers give.  Where that is not
//! certain, a function returns `Err(Unsure)`, and Python reads that line instead.

use fancy_regex::Regex as Fancy;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Unsure;
pub type Sure<T> = Result<T, Unsure>;

/// One event, in the order of the columns in the database.
#[derive(Default)]
pub struct Row {
    pub timestamp: Option<String>,
    pub platform: Option<&'static str>,
    pub other_platform: Option<String>,
    pub source: Option<String>,
    pub event_type: Option<String>,
    pub event_id: Option<String>,
    pub severity: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub username: Option<String>,
    pub hostname: Option<String>,
    pub message: Option<String>,
    pub raw: String,
    pub specific: String,
    pub record_offset: Option<i64>,
    pub line_number: Option<i64>,
    /// Kept as plain text, because it does not have the form of the other lines
    pub is_plain: bool,
}

/// What became of one line or record.
pub enum Out {
    Row(Box<Row>),
    /// Python has to read this one.
    Raw(i64, String),
    /// A problem to tell the user about.
    Note(String),
    Nothing,
}

macro_rules! regex {
    ($name:ident, $pattern:expr) => {
        static $name: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new($pattern).expect("a valid pattern"));
    };
}
pub(crate) use regex;

// ---------------------------------------------------------------- JSON text

/// Write a string the way Python's `json.dumps` does.
pub fn quote(text: &str, out: &mut String) {
    out.push('"');
    let mut plain = 0;
    for (at, c) in text.char_indices() {
        if (' '..='~').contains(&c) && c != '"' && c != '\\' {
            continue;
        }
        out.push_str(&text[plain..at]);
        plain = at + c.len_utf8();
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            _ => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push_str(&text[plain..]);
    out.push('"');
}

/// Builds a JSON object of texts, numbers, and nulls.
pub struct Object {
    pub text: String,
}

impl Object {
    pub fn new() -> Self {
        Object {
            text: String::from("{"),
        }
    }

    pub fn key(&mut self, name: &str) {
        if self.text.len() > 1 {
            self.text.push_str(", ");
        }
        quote(name, &mut self.text);
        self.text.push_str(": ");
    }

    pub fn add(&mut self, name: &str, value: Option<&str>) {
        self.key(name);
        match value {
            Some(value) => quote(value, &mut self.text),
            None => self.text.push_str("null"),
        }
    }

    pub fn number(&mut self, name: &str, value: i64) {
        self.key(name);
        self.text.push_str(&value.to_string());
    }

    pub fn end(mut self) -> String {
        self.text.push('}');
        self.text
    }
}

/// Text fields in the order they were first set, like a Python dictionary.
#[derive(Default)]
pub struct Fields(pub Vec<(String, String)>);

impl Fields {
    pub fn set(&mut self, name: String, value: String) {
        match self.0.iter_mut().find(|(known, _)| *known == name) {
            Some(slot) => slot.1 = value,
            None => self.0.push((name, value)),
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| value.as_str())
    }

    /// The first of these that is there and not empty.
    pub fn first(&self, names: &[&str]) -> Option<&str> {
        names
            .iter()
            .find_map(|name| self.get(name).filter(|value| !value.is_empty()))
    }

    pub fn json(&self) -> String {
        let mut object = Object::new();
        for (name, value) in &self.0 {
            object.add(name, Some(value));
        }
        object.end()
    }
}

// ---------------------------------------------------------------- Letters

// Python and Rust do not agree on whether these belong to a word, or are digits.
regex!(
    ODD,
    r"[[\p{M}\p{N}\p{Pc}\p{Join_Control}[\p{Alphabetic}--\p{L}]]--[\x00-\x7f]]"
);

pub fn check(line: &str) -> Sure<()> {
    if !line.is_ascii() && ODD.is_match(line) {
        Err(Unsure)
    } else {
        Ok(())
    }
}

/// Python counts four control characters as space, and Rust does not.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

pub fn strip(text: &str) -> &str {
    text.trim_matches(is_space)
}

pub fn filled(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_string())
}

// ---------------------------------------------------------------- Times

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

pub fn month(name: &str) -> Option<u32> {
    MONTHS
        .iter()
        .position(|m| name.eq_ignore_ascii_case(m))
        .map(|n| n as u32 + 1)
}

fn days_before(year: i64, month: u32, day: u32) -> i64 {
    // Days since 1970, for the Gregorian calendar
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month as i64 + 9) % 12) + 2) / 5 + day as i64 - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

fn date_of(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let part = (5 * of_year + 2) / 153;
    let month = if part < 10 { part + 3 } else { part - 9 } as u32;
    (
        year + era * 400 + i64::from(month <= 2),
        month,
        (of_year - (153 * part + 2) / 5 + 1) as u32,
    )
}

/// The time as ISO 8601, or None for one that does not exist.
pub fn iso(year: i64, month: u32, day: u32, clock: &str, offset: &str) -> Option<String> {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let longest = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > longest[month as usize - 1]
    {
        return None;
    }
    let part = |at: usize| clock.get(at..at + 2)?.parse::<u32>().ok();
    if clock.len() != 8 || part(0)? > 23 || part(3)? > 59 || part(6)? > 59 {
        return None;
    }
    Some(format!("{year:04}-{month:02}-{day:02}T{clock}{offset}"))
}

/// Turn `Z`, `+0100`, or `+01:00` into the form that Python writes.
fn offset(text: &str) -> Option<String> {
    if text.is_empty() || text == "Z" {
        return Some("+00:00".into());
    }
    let digits: String = text[1..].chars().filter(|c| *c != ':').collect();
    let (hours, minutes) = (
        digits.get(..2)?.parse::<u32>().ok()?,
        digits.get(2..4)?.parse::<u32>().ok()?,
    );
    if hours > 23 || minutes > 59 {
        return None;
    }
    let sign = if hours + minutes == 0 {
        "+"
    } else {
        &text[..1]
    };
    Some(format!("{sign}{hours:02}:{minutes:02}"))
}

/// Seconds since 1970, or milli-, micro-, or nanoseconds, as ISO 8601.
pub fn epoch(mut seconds: f64) -> Option<String> {
    if !seconds.is_finite() {
        return None; // an absurd number, which would never get smaller
    }
    while seconds > 1e11 {
        seconds /= 1000.0;
    }
    if !(seconds > 0.0 && seconds < 32e9) {
        return None;
    }
    let whole = seconds as i64;
    let (year, month, day) = date_of(whole.div_euclid(86_400));
    let rest = whole.rem_euclid(86_400);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}+00:00",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    ))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Date a syslog time, which has no year, in the latest year that is not in the future.
fn recent_year(name: &str, day: &str, clock: &str) -> Sure<String> {
    let (month, day) = (month(name).ok_or(Unsure)?, day.parse().map_err(|_| Unsure)?);
    let today = now();
    let this_year = date_of(today.div_euclid(86_400)).0;
    for year in (this_year - 4..=this_year).rev() {
        let Some(text) = iso(year, month, day, clock, "+00:00") else {
            continue;
        };
        let part = |at: usize| clock[at..at + 2].parse::<i64>().unwrap_or(0);
        let when = days_before(year, month, day) * 86_400 + part(0) * 3600 + part(3) * 60 + part(6);
        if when <= today + 86_400 {
            return Ok(text);
        }
    }
    Err(Unsure)
}

regex!(
    NUMBER,
    r"^(?:[0-9]{9,10}(?:\.[0-9]+)?|[0-9]{13}|[0-9]{16}|[0-9]{19})$"
);
regex!(
    ISO,
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}:[0-9]{2}:[0-9]{2})(Z|[+-][0-9]{2}:?[0-9]{2})?$"
);
regex!(FRACTION, r"(:[0-9]{2})\.[0-9]+");
regex!(
    NO_YEAR,
    r"^([A-Za-z]{3})[\s\x1c-\x1f]+([0-9]{1,2})[\s\x1c-\x1f]+([0-9]{2}:[0-9]{2}:[0-9]{2})$"
);

/// The same as `parse_timestamp` in Python, for the usual forms.
pub fn timestamp(value: &str) -> Sure<Option<String>> {
    let value = strip(value);
    if value.is_empty() {
        return Ok(None);
    }
    if NUMBER.is_match(value) {
        return Ok(epoch(value.parse().map_err(|_| Unsure)?));
    }
    let value = if value.contains('.') {
        FRACTION.replace_all(value, "$1")
    } else {
        value.into()
    };
    if let Some(m) = ISO.captures(&value) {
        let offset = offset(m.get(5).map_or("", |o| o.as_str())).ok_or(Unsure)?;
        let part = |n: usize| m[n].parse::<u32>().unwrap_or(0);
        return iso(part(1).into(), part(2), part(3), &m[4], &offset)
            .map(Some)
            .ok_or(Unsure);
    }
    if let Some(m) = NO_YEAR.captures(&value) {
        return recent_year(&m[1], &m[2], &m[3]).map(Some);
    }
    Err(Unsure)
}

regex!(
    ACCESS,
    r"\[([0-9]{2})/(\w{3})/([0-9]{4}):([0-9]{2}:[0-9]{2}:[0-9]{2}) ([+-][0-9]{4})\]"
);
regex!(
    ANY_ISO,
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?"
);
regex!(
    SLASH,
    r"^([0-9]{4})/([0-9]{2})/([0-9]{2}) ([0-9]{2}:[0-9]{2}:[0-9]{2})\b"
);
regex!(
    APACHE,
    r"^\[\w{3} (\w{3}) ([0-9]{2}) ([0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]+)? ([0-9]{4})\]"
);
regex!(
    SYSLOG,
    r"^(?:<[0-9]+>)?(\w{3}[\s\x1c-\x1f]+[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2})\b"
);

/// Find an ISO, web server, or syslog time in a line of text.  The line has passed `check`.
pub fn find_timestamp(line: &str) -> Sure<Option<String>> {
    let end = line
        .char_indices()
        .nth(300)
        .map_or(line.len(), |(at, _)| at);
    let head = &line[..end];
    let number = |text: &str| text.parse::<u32>().unwrap_or(0);
    if head.contains('[') {
        if let Some(m) = ACCESS.captures(head) {
            return Ok(offset(&m[5]).zip(month(&m[2])).and_then(|(o, month)| {
                iso(number(&m[3]).into(), month, number(&m[1]), &m[4], &o)
            }));
        }
    }
    if let Some(m) = ANY_ISO.find(head) {
        return timestamp(m.as_str());
    }
    if let Some(m) = SLASH.captures(head) {
        return iso(
            number(&m[1]).into(),
            number(&m[2]),
            number(&m[3]),
            &m[4],
            "+00:00",
        )
        .map(Some)
        .ok_or(Unsure);
    }
    if let Some(m) = APACHE.captures(head) {
        return Ok(month(&m[1])
            .and_then(|month| iso(number(&m[4]).into(), month, number(&m[2]), &m[3], "+00:00")));
    }
    if let Some(m) = SYSLOG.captures(head) {
        return timestamp(&m[1]);
    }
    Ok(None)
}

// ---------------------------------------------------------------- Addresses and names

static ADDRESS: LazyLock<Fancy> = LazyLock::new(|| {
    Fancy::new(r"(?<![\w.:])(?:(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\.\d)|[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:.]*)(?![\w])").expect("a valid pattern")
});
regex!(
    MAYBE_ADDRESS,
    r"[0-9]\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]|:[0-9a-fA-F]*:"
);

pub fn is_address(text: &str) -> bool {
    text.parse::<Ipv4Addr>().is_ok() || text.parse::<Ipv6Addr>().is_ok()
}

/// The first two different addresses in a text that has passed `check`.
pub fn addresses(text: &str) -> Sure<(Option<String>, Option<String>)> {
    let mut first: Option<String> = None;
    if !MAYBE_ADDRESS.is_match(text) {
        return Ok((None, None));
    }
    for found in ADDRESS.find_iter(text) {
        let found = found.map_err(|_| Unsure)?.as_str();
        let candidate = if found.ends_with("::") {
            found
        } else {
            found.trim_end_matches(['.', ':'])
        };
        if !is_address(candidate) {
            continue;
        }
        match &first {
            None => first = Some(candidate.into()),
            Some(known) if known != candidate => return Ok((first, Some(candidate.into()))),
            Some(_) => {}
        }
    }
    Ok((first, None))
}

static USER: LazyLock<Fancy> = LazyLock::new(|| {
    Fancy::new(r"\b(?:for (?:invalid user )?|user[= ])(?!unknown\b|user\b)([\w.@$-]+)")
        .expect("a valid pattern")
});

/// Fill in the addresses and the user name that a message of the system log mentions.
pub fn message_fields(message: &str, row: &mut Row) -> Sure<()> {
    (row.source_ip, row.destination_ip) = addresses(message)?;
    if message.contains("for ") || message.contains("user=") || message.contains("user ") {
        let found = USER.captures(message).map_err(|_| Unsure)?;
        row.username = found.and_then(|m| m.get(1).map(|user| user.as_str().to_string()));
    }
    Ok(())
}
