//! Logs with one event per line: system logs, the audit log, logs with named columns, and plain text.

use crate::common::*;
use rayon::prelude::*;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

/// Read one item, and leave it to Python if anything unexpected happens.
pub fn guarded(number: i64, text: &str, read: impl FnOnce() -> Sure<Out>) -> Out {
    match catch_unwind(AssertUnwindSafe(read)) {
        Ok(Ok(out)) => out,
        _ => Out::Raw(number, text.to_string()),
    }
}

pub fn each_line(text: &str, first: i64, read: impl Fn(&str, i64) -> Sure<Out> + Sync) -> Vec<Out> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    lines
        .par_iter()
        .with_min_len(64)
        .enumerate()
        .map(|(n, line)| guarded(first + n as i64, line, || read(line, first + n as i64)))
        .collect()
}

fn no_end(line: &str) -> &str {
    line.trim_end_matches(['\n', '\r'])
}

pub fn plain(line: &str, number: i64) -> Sure<Out> {
    let line = no_end(line);
    if strip(line).is_empty() {
        return Ok(Out::Nothing);
    }
    check(line)?;
    let (source_ip, destination_ip) = addresses(line)?;
    let (mut raw, mut specific) = (Object::new(), Object::new());
    raw.add("line", Some(line));
    specific.add("raw_line", Some(line));
    Ok(Out::Row(Box::new(Row {
        timestamp: find_timestamp(line)?,
        message: Some(line.into()),
        source_ip,
        destination_ip,
        raw: raw.end(),
        specific: specific.end(),
        line_number: Some(number),
        ..Row::default()
    })))
}

/// A line that no pattern fits is kept as plain text, unless it is a comment.
fn other(line: &str, number: i64) -> Sure<Out> {
    if line.starts_with('#') {
        return Ok(Out::Nothing);
    }
    let mut out = plain(line, number)?;
    if let Out::Row(row) = &mut out {
        row.is_plain = true;
    }
    Ok(out)
}

regex!(
    RFC5424,
    r"^<(\d+)>(\d+)[\s\x1c-\x1f]+([^\s\x1c-\x1f]+)[\s\x1c-\x1f]+([^\s\x1c-\x1f]+)[\s\x1c-\x1f]+([^\s\x1c-\x1f]+)[\s\x1c-\x1f]+([^\s\x1c-\x1f]+)[\s\x1c-\x1f]+([^\s\x1c-\x1f]+)[\s\x1c-\x1f]+(.*)$"
);
regex!(
    RFC3164,
    concat!(
        r"^(?:<(?P<pri>\d+)>)?(?:(?P<month>[A-Z][a-z]{2})[\s\x1c-\x1f]+(?P<day>\d{1,2})[\s\x1c-\x1f]+(?:(?P<year>\d{4})[\s\x1c-\x1f]+)?(?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?",
        r"|(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\s\x1c-\x1f]*))[\s\x1c-\x1f]+",
        r"(?P<hostname>[^\s\x1c-\x1f]+)[\s\x1c-\x1f]+(?P<tag>[^\s\x1c-\x1f]+?)(?:\[(?P<pid>\d+)\])?:[\s\x1c-\x1f]*(?P<message>.*)$"
    )
);

fn known(text: &str) -> Option<String> {
    (text != "-").then(|| text.to_string())
}

pub fn syslog(line: &str, number: i64) -> Sure<Out> {
    let text = no_end(line);
    check(text)?;
    if let Some(m) = RFC5424.captures(text) {
        let mut raw = Object::new();
        for (n, name) in [
            "pri",
            "version",
            "timestamp",
            "hostname",
            "appname",
            "procid",
            "msgid",
            "rest",
        ]
        .iter()
        .enumerate()
        {
            raw.add(name, Some(&m[n + 1]));
        }
        let mut specific = Object::new();
        for (n, name) in [
            (1, "priority"),
            (2, "version"),
            (5, "appname"),
            (6, "procid"),
            (7, "msgid"),
        ] {
            specific.add(name, Some(&m[n]));
        }
        let rest = &m[8];
        let mut message = rest;
        if let Some(end) = rest.find(']').filter(|_| rest.starts_with('[')) {
            specific.add("structured_data", Some(&rest[1..end]));
            message = rest[end + 1..].trim_start_matches(is_space);
        }
        let mut row = Row {
            timestamp: timestamp(&m[3])?,
            hostname: known(&m[4]),
            source: known(&m[5]),
            event_id: known(&m[7]),
            message: filled(message),
            raw: raw.end(),
            specific: specific.end(),
            line_number: Some(number),
            ..Row::default()
        };
        message_fields(message, &mut row)?;
        return Ok(Out::Row(Box::new(row)));
    }
    let Some(m) = RFC3164.captures(text) else {
        return other(line, number);
    };
    let part = |name: &str| m.name(name).map(|found| found.as_str());
    let when = match (part("iso"), part("year")) {
        (Some(iso), _) => timestamp(iso)?,
        (None, Some(year)) => {
            let day = m["day"].parse().map_err(|_| Unsure)?;
            month(&m["month"])
                .and_then(|month| iso(year.parse().unwrap_or(0), month, day, &m["time"], "+00:00"))
        }
        _ => timestamp(&format!("{} {} {}", &m["month"], &m["day"], &m["time"]))?,
    };
    let mut raw = Object::new();
    for name in [
        "pri", "month", "day", "year", "time", "iso", "hostname", "tag", "pid", "message",
    ] {
        raw.add(name, part(name));
    }
    let mut specific = Object::new();
    specific.add("priority", part("pri"));
    specific.add("tag", part("tag"));
    if let Some(pid) = part("pid") {
        specific.add("pid", Some(pid));
    }
    let mut row = Row {
        timestamp: when,
        hostname: known(&m["hostname"]),
        source: Some(m["tag"].into()),
        message: filled(&m["message"]),
        raw: raw.end(),
        specific: specific.end(),
        line_number: Some(number),
        ..Row::default()
    };
    message_fields(&m["message"], &mut row)?;
    Ok(Out::Row(Box::new(row)))
}

regex!(
    AUDIT,
    r"^(?:node=([^\s\x1c-\x1f]+) )?type=([^\s\x1c-\x1f]+) msg=audit\((\d+\.\d+):(\d+)\):[\s\x1c-\x1f]*(.*)$"
);
regex!(
    AUDIT_FIELD,
    r#"([\w-]+)=("[^"]*"|'[^']*'|[^\s\x1c-\x1f'"]+)"#
);
regex!(ARGUMENT, r"^a([0-9]+)(\[[0-9]+\])?$");

/// Undo the hexadecimal form that audit uses for text with spaces.
fn decode(value: &str) -> String {
    let hex = value.len() >= 2
        && value.len() % 2 == 0
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    if !hex {
        return value.into();
    }
    let bytes: Vec<u8> = (0..value.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&value[n..n + 2], 16).unwrap_or(0))
        .map(|b| if b == 0 { b' ' } else { b })
        .collect();
    strip(&String::from_utf8_lossy(&bytes)).to_string()
}

fn audit_fields(text: &str, found: &mut Fields, depth: usize) -> Sure<()> {
    if depth > 8 {
        return Err(Unsure);
    }
    for m in AUDIT_FIELD.captures_iter(text) {
        let (key, value) = (&m[1], &m[2]);
        if let Some(inner) = value.strip_prefix('\'') {
            audit_fields(&inner[..inner.len() - 1], found, depth + 1)?;
        } else if let Some(inner) = value.strip_prefix('"') {
            found.set(key.into(), inner[..inner.len() - 1].into());
        } else if matches!(
            key,
            "proctitle" | "acct" | "exe" | "comm" | "cwd" | "name" | "cmd"
        ) || ARGUMENT.is_match(key)
        {
            found.set(key.into(), decode(value));
        } else {
            found.set(key.into(), value.into());
        }
    }
    Ok(())
}

pub fn audit(line: &str, number: i64) -> Sure<Out> {
    let text = strip(line);
    check(text)?;
    let Some(m) = AUDIT.captures(text) else {
        return other(line, number);
    };
    let (kind, rest) = (&m[2], m[5].replace('\u{1d}', " "));
    let mut fields = Fields::default();
    audit_fields(&rest, &mut fields, 0)?;
    let user = ["acct", "AUID", "UID"].iter().find_map(|name| {
        fields
            .get(name)
            .filter(|user| !matches!(*user, "" | "?" | "unset" | "4294967295" | "(null)"))
    });
    let place = fields.get("addr").unwrap_or("");
    check(place)?;
    let address = addresses(place)?.0;
    let exe = fields.get("exe").unwrap_or("");
    let message = match (kind, fields.get("res"), &address, user) {
        ("EXECVE", ..) => {
            let mut arguments: Vec<(u64, &str)> = Vec::new();
            for (key, value) in &fields.0 {
                if let Some(m) = ARGUMENT.captures(key).filter(|m| m.get(2).is_none()) {
                    arguments.push((m[1].parse().map_err(|_| Unsure)?, value));
                }
            }
            arguments.sort();
            arguments
                .iter()
                .map(|(_, value)| *value)
                .collect::<Vec<_>>()
                .join(" ")
        }
        ("PROCTITLE", ..) => fields.get("proctitle").unwrap_or(&rest).to_string(),
        ("USER_AUTH", Some("failed"), Some(address), Some(user)) => {
            format!("Failed login for {user} from {address} ({exe})")
        }
        ("USER_LOGIN", Some("success"), Some(address), Some(user)) => {
            format!("Accepted login for {user} from {address} ({exe})")
        }
        _ => rest.clone(),
    };
    let (mut raw, mut specific) = (Object::new(), Object::new());
    raw.add("line", Some(text));
    specific.add("audit_type", Some(kind));
    for name in [
        "exe", "comm", "key", "res", "op", "syscall", "terminal", "name",
    ] {
        if let Some(value) = fields.get(name) {
            specific.add(name, Some(value));
        }
    }
    Ok(Out::Row(Box::new(Row {
        timestamp: epoch(m[3].parse().map_err(|_| Unsure)?),
        platform: Some("linux"),
        source: Some("audit".into()),
        event_type: Some(kind.to_lowercase()),
        event_id: Some(m[4].into()),
        username: user.map(Into::into),
        source_ip: address,
        hostname: m.get(1).map(|node| node.as_str().into()),
        message: Some(message),
        raw: raw.end(),
        specific: specific.end(),
        line_number: Some(number),
        ..Row::default()
    })))
}

regex!(HEADER, r"(?i-u)^#fields:?[ \t]");

fn split(line: &str) -> Vec<&str> {
    if line.contains('\t') {
        line.split('\t').collect()
    } else {
        line.split(is_space)
            .filter(|part| !part.is_empty())
            .collect()
    }
}

/// Read lines whose columns a `#Fields` line names.  Returns the columns that apply to the next lines.
pub fn with_columns(
    text: &str,
    first: i64,
    columns: Vec<String>,
    name: &str,
) -> (Vec<Out>, Vec<String>) {
    let mut now = Arc::new(columns);
    let mut lines: Vec<(&str, Option<Arc<Vec<String>>>)> = Vec::new();
    for line in text.split_inclusive('\n') {
        let header = line.starts_with('#');
        if header && HEADER.is_match(line) {
            now = Arc::new(
                split(no_end(line))[1..]
                    .iter()
                    .map(|column| column.to_string())
                    .collect(),
            );
        }
        lines.push((line, (!header).then(|| now.clone())));
    }
    let rows = lines
        .par_iter()
        .with_min_len(64)
        .enumerate()
        .map(|(n, (line, columns))| match columns {
            None => Out::Nothing,
            Some(columns) => match guarded(first + n as i64, line, || {
                columned(line, first + n as i64, columns, name)
            }) {
                Out::Raw(number, line) => {
                    Out::Raw(number, format!("{}\n{line}", columns.join("\t")))
                } // Python needs the columns too
                out => out,
            },
        });
    let rows = rows.collect();
    let columns = now.to_vec();
    (rows, columns)
}

fn columned(whole: &str, number: i64, columns: &[String], name: &str) -> Sure<Out> {
    let line = no_end(whole);
    if columns.is_empty() {
        return other(whole, number);
    }
    let mut fields = Fields::default();
    for (column, value) in columns.iter().zip(split(line)) {
        if !matches!(value, "-" | "(empty)" | "") {
            fields.set(column.clone(), value.into());
        }
    }
    let any = |names: &[&str]| {
        names
            .iter()
            .find_map(|name| fields.get(name))
            .map(str::to_string)
    };
    let get = |name: &str| fields.get(name).unwrap_or("");
    let when = match fields.get("ts") {
        Some(ts) if ts.bytes().all(|b| b.is_ascii_digit() || b == b'.') => {
            epoch(ts.parse().map_err(|_| Unsure)?)
        }
        Some(_) => return Err(Unsure),
        None => timestamp(&format!("{} {}", get("date"), get("time")))?,
    };
    let (source, user) = (
        any(&["c-ip", "src-ip", "id.orig_h", "src"]),
        any(&["cs-username", "user", "username"]),
    );
    let message = if let Some(method) = fields.get("cs-method") {
        // The form of other web servers, which the rules know
        let query = fields
            .get("cs-uri-query")
            .map_or(String::new(), |query| format!("?{query}"));
        let agent = fields
            .get("cs(User-Agent)")
            .unwrap_or("-")
            .replace('+', " ");
        format!(
            "{} - {} [{} {}] \"{method} {}{query}\" {} - \"-\" \"{agent}\"",
            source.as_deref().unwrap_or("-"),
            user.as_deref().unwrap_or("-"),
            get("date"),
            get("time"),
            get("cs-uri-stem"),
            fields.get("sc-status").unwrap_or("000")
        )
    } else {
        let shown = fields
            .0
            .iter()
            .filter(|(name, _)| !matches!(name.as_str(), "date" | "time" | "ts" | "uid"));
        shown
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("  ")
    };
    let mut raw = Object::new();
    raw.add("line", Some(line));
    Ok(Out::Row(Box::new(Row {
        timestamp: when,
        source: Some(fields.get("s-sitename").unwrap_or(name).into()),
        event_type: any(&["action", "note"]),
        source_ip: source,
        destination_ip: any(&["s-ip", "dst-ip", "id.resp_h", "dst"]),
        username: user,
        hostname: any(&["s-computername"]),
        message: Some(message),
        raw: raw.end(),
        specific: fields.json(),
        line_number: Some(number),
        ..Row::default()
    })))
}
