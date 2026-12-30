//! JSON logs: one object per line, a long list, or entries of the systemd journal.

use crate::common::*;
use crate::lines::{each_line, guarded};
use rayon::prelude::*;

pub enum Value {
    Null,
    Bool(bool),
    /// A number as Python writes it, and whether it is a whole number
    Number(String, bool),
    Text(String),
    List(Vec<Value>),
    Object(Vec<(String, Value)>),
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

const DEEPEST: usize = 100;

impl<'a> Reader<'a> {
    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn take(&mut self, wanted: u8) -> Sure<()> {
        if self.peek() != Some(wanted) {
            return Err(Unsure);
        }
        self.at += 1;
        Ok(())
    }

    fn word(&mut self, word: &str, value: Value) -> Sure<Value> {
        if !self.text[self.at..].starts_with(word) {
            return Err(Unsure);
        }
        self.at += word.len();
        Ok(value)
    }

    fn value(&mut self, depth: usize) -> Sure<Value> {
        if depth > DEEPEST {
            return Err(Unsure);
        }
        self.space();
        match self.peek().ok_or(Unsure)? {
            b'{' => {
                self.at += 1;
                let mut items: Vec<(String, Value)> = Vec::new();
                self.space();
                if self.peek() == Some(b'}') {
                    self.at += 1;
                    return Ok(Value::Object(items));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    self.space();
                    self.take(b':')?;
                    let value = self.value(depth + 1)?;
                    if items.len() > 200 {
                        return Err(Unsure); // looking for the same name twice would be slow
                    }
                    match items.iter_mut().find(|(known, _)| *known == key) {
                        Some(slot) => slot.1 = value,
                        None => items.push((key, value)),
                    }
                    self.space();
                    if self.peek() == Some(b'}') {
                        self.at += 1;
                        return Ok(Value::Object(items));
                    }
                    self.take(b',')?;
                }
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.peek() == Some(b']') {
                    self.at += 1;
                    return Ok(Value::List(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.space();
                    if self.peek() == Some(b']') {
                        self.at += 1;
                        return Ok(Value::List(items));
                    }
                    self.take(b',')?;
                }
            }
            b'"' => Ok(Value::Text(self.string()?)),
            b't' => self.word("true", Value::Bool(true)),
            b'f' => self.word("false", Value::Bool(false)),
            b'n' => self.word("null", Value::Null),
            _ => self.number(),
        }
    }

    fn digits(&mut self) -> Sure<usize> {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        if self.at == start {
            Err(Unsure)
        } else {
            Ok(self.at - start)
        }
    }

    fn number(&mut self) -> Sure<Value> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let first = self.peek();
        let length = self.digits()?;
        if (first == Some(b'0') && length > 1) || length > 4000 {
            return Err(Unsure);
        }
        let mut whole = true;
        if self.peek() == Some(b'.') {
            self.at += 1;
            self.digits()?;
            whole = false;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            return Err(Unsure);
        }
        let text = &self.text[start..self.at];
        if whole {
            return if text == "-0" {
                Err(Unsure)
            } else {
                Ok(Value::Number(text.into(), true))
            };
        }
        let number: f64 = text.parse().map_err(|_| Unsure)?;
        if number != 0.0 && !(1e-4..1e16).contains(&number.abs()) {
            return Err(Unsure); // Python writes these with an exponent
        }
        let mut shown = number.to_string();
        if !shown.contains('.') {
            shown.push_str(".0");
        }
        Ok(Value::Number(shown, false))
    }

    fn hex(&mut self) -> Sure<u32> {
        let digits = self.text.get(self.at..self.at + 4).ok_or(Unsure)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Unsure);
        }
        self.at += 4;
        u32::from_str_radix(digits, 16).map_err(|_| Unsure)
    }

    fn string(&mut self) -> Sure<String> {
        self.take(b'"')?;
        let mut out = String::new();
        let mut plain = self.at;
        loop {
            match self.peek().ok_or(Unsure)? {
                b'"' => {
                    out.push_str(&self.text[plain..self.at]);
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.text[plain..self.at]);
                    self.at += 2;
                    match self.text.as_bytes().get(self.at - 1).ok_or(Unsure)? {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut code = self.hex()?;
                            if (0xd800..0xdc00).contains(&code) {
                                self.take(b'\\')?;
                                self.take(b'u')?;
                                let low = self.hex()?;
                                if !(0xdc00..0xe000).contains(&low) {
                                    return Err(Unsure);
                                }
                                code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                            }
                            out.push(char::from_u32(code).ok_or(Unsure)?);
                        }
                        _ => return Err(Unsure),
                    }
                    plain = self.at;
                }
                0..=0x1f => return Err(Unsure),
                _ => self.at += 1,
            }
        }
    }
}

impl Value {
    pub fn read(text: &str) -> Sure<Value> {
        let mut reader = Reader { text, at: 0 };
        let value = reader.value(0)?;
        reader.space();
        if reader.at == text.len() {
            Ok(value)
        } else {
            Err(Unsure)
        }
    }

    /// The text that `json.dumps` gives.
    fn write(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Value::Number(text, _) => out.push_str(text),
            Value::Text(text) => quote(text, out),
            Value::List(items) => {
                out.push('[');
                for (n, item) in items.iter().enumerate() {
                    if n > 0 {
                        out.push_str(", ");
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Value::Object(items) => write_object(items.iter(), out),
        }
    }

    pub fn json(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    /// The text that `str()` gives, for simple values.
    fn text(&self) -> Sure<Option<String>> {
        match self {
            Value::Null => Ok(None),
            Value::Bool(value) => Ok(Some(if *value { "True" } else { "False" }.into())),
            Value::Number(text, _) | Value::Text(text) => Ok(Some(text.clone())),
            _ => Err(Unsure),
        }
    }

    /// A field of the journal, where binary values are lists of numbers.
    fn field(&self) -> Sure<Option<String>> {
        let Value::List(items) = self else {
            return self.text();
        };
        let mut bytes = Vec::with_capacity(items.len());
        for item in items {
            match item {
                Value::Number(text, true) => bytes.push(text.parse::<u8>().map_err(|_| Unsure)?),
                _ => return Err(Unsure),
            }
        }
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }

    /// The text that `str()` gives for any value.  Fails where Python may write a letter differently.
    pub fn shown(&self) -> Sure<String> {
        let mut out = String::new();
        match self {
            Value::Text(text) => out.push_str(text),
            other => other.show(&mut out)?,
        }
        Ok(out)
    }

    fn show(&self, out: &mut String) -> Sure<()> {
        match self {
            Value::Null => out.push_str("None"),
            Value::Bool(value) => out.push_str(if *value { "True" } else { "False" }),
            Value::Number(text, _) => out.push_str(text),
            Value::Text(text) => show_text(text, out)?,
            Value::List(items) => {
                out.push('[');
                for (n, item) in items.iter().enumerate() {
                    out.push_str(if n > 0 { ", " } else { "" });
                    item.show(out)?;
                }
                out.push(']');
            }
            Value::Object(items) => {
                out.push('{');
                for (n, (name, item)) in items.iter().enumerate() {
                    out.push_str(if n > 0 { ", " } else { "" });
                    show_text(name, out)?;
                    out.push_str(": ");
                    item.show(out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Value::Null | Value::Bool(false) => true,
            Value::Text(text) => text.is_empty(),
            Value::Number(text, _) => text.bytes().all(|b| matches!(b, b'0' | b'.' | b'-')),
            Value::List(items) => items.is_empty(),
            Value::Object(items) => items.is_empty(),
            Value::Bool(true) => false,
        }
    }
}

fn show_text(text: &str, out: &mut String) -> Sure<()> {
    let mark = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    out.push(mark);
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            _ if c == mark => out.extend(['\\', c]),
            ' '..='~' => out.push(c),
            _ if c.is_alphabetic() => out.push(c),
            _ => return Err(Unsure),
        }
    }
    out.push(mark);
    Ok(())
}

fn write_object<'a>(items: impl Iterator<Item = &'a (String, Value)>, out: &mut String) {
    out.push('{');
    for (n, (key, value)) in items.enumerate() {
        if n > 0 {
            out.push_str(", ");
        }
        quote(key, out);
        out.push_str(": ");
        value.write(out);
    }
    out.push('}');
}

const TIME: usize = 0;
const EVENT_ID: usize = 3;
const MESSAGE: usize = 9;

/// Which column a field belongs to: time, platform, source, event ID, type, severity, addresses, user, message, computer.
pub fn column(name: &str) -> Option<usize> {
    Some(match name.to_lowercase().as_str() {
        "timestamp" | "time" | "@timestamp" | "ts" => TIME,
        "platform" => 1,
        "source" | "log_source" => 2,
        "eventid" | "event_id" => EVENT_ID,
        "event_type" | "type" => 4,
        "severity" | "level" => 5,
        "src_ip" | "source_ip" | "srcaddress" | "remote_addr" | "remote_ip" | "client_ip"
        | "clientip" => 6,
        "dst_ip" | "dest_ip" | "destination_ip" | "destaddress" => 7,
        "username" | "user" => 8,
        "message" | "msg" | "description" | "log" => MESSAGE,
        "hostname" | "host" => 10,
        _ => return None,
    })
}

fn get<'a>(entry: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    entry
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn event(
    entry: &[(String, Value)],
    line_number: Option<i64>,
    record_offset: Option<i64>,
) -> Sure<Out> {
    if get(entry, "__REALTIME_TIMESTAMP").is_some() {
        return journal(entry, line_number);
    }
    let mut mapped: [Option<&Value>; 11] = [None; 11];
    let mut rest = Vec::new();
    for item in entry {
        match column(&item.0) {
            Some(n) => mapped[n] = Some(&item.1),
            None => rest.push(item),
        }
    }
    let mut texts: [Option<String>; 11] = Default::default();
    for (n, value) in mapped.iter().enumerate() {
        texts[n] = match value {
            None | Some(Value::Null) => None,
            Some(Value::Text(text)) => Some(text.clone()),
            Some(value) if n == TIME || n == EVENT_ID => value.text()?,
            Some(value) => Some(value.json()),
        };
    }
    if let Some(Value::Object(alert)) = get(entry, "alert") {
        // Suricata's eve.json
        if let Some(signature) = get(alert, "signature").filter(|s| !s.is_empty()) {
            if mapped[2].is_none() {
                texts[2] = Some("suricata".into());
            }
            if mapped[MESSAGE].is_none() {
                texts[MESSAGE] = signature.text()?;
            }
        }
    }
    let when = match &texts[TIME] {
        Some(text) => {
            check(text)?;
            timestamp(text)?
        }
        None => None,
    };
    let (mut raw, mut specific) = (String::new(), String::new());
    write_object(entry.iter(), &mut raw);
    write_object(rest.into_iter(), &mut specific);
    let [_, platform, source, event_id, event_type, severity, source_ip, destination_ip, username, message, hostname] =
        texts;
    Ok(Out::Row(Box::new(Row {
        timestamp: when,
        other_platform: platform,
        source,
        event_type,
        event_id,
        severity,
        source_ip,
        destination_ip,
        username,
        hostname,
        message,
        raw,
        specific,
        record_offset,
        line_number,
        ..Row::default()
    })))
}

pub fn journal(entry: &[(String, Value)], line_number: Option<i64>) -> Sure<Out> {
    let when = match get(entry, "__REALTIME_TIMESTAMP") {
        Some(Value::Text(text) | Value::Number(text, _))
            if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) =>
        {
            text.parse().map_err(|_| Unsure)?
        }
        _ => return Err(Unsure),
    };
    let message = get(entry, "MESSAGE")
        .map_or(Ok(None), Value::field)?
        .unwrap_or_default();
    check(&message)?;
    let names = ["SYSLOG_IDENTIFIER", "_COMM", "_TRANSPORT"];
    let source = names
        .iter()
        .find_map(|name| get(entry, name).filter(|value| !value.is_empty()))
        .or_else(|| get(entry, names[2]));
    let (mut raw, mut specific) = (String::new(), Object::new());
    write_object(entry.iter(), &mut raw);
    for (key, name) in [
        ("_SYSTEMD_UNIT", "unit"),
        ("_PID", "pid"),
        ("_UID", "uid"),
        ("_EXE", "exe"),
        ("PRIORITY", "priority"),
    ] {
        if let Some(value) = get(entry, key) {
            specific.add(name, value.field()?.as_deref());
        }
    }
    let mut row = Row {
        timestamp: epoch(when),
        platform: Some("linux"),
        source: source.map_or(Ok(None), Value::field)?,
        hostname: get(entry, "_HOSTNAME").map_or(Ok(None), Value::field)?,
        raw,
        specific: specific.end(),
        line_number,
        ..Row::default()
    };
    message_fields(&message, &mut row)?;
    row.message = Some(message);
    Ok(Out::Row(Box::new(row)))
}

/// One object per line.  Entries that `journalctl` prints have no line number, and it prints nothing else.
pub fn read_lines(text: &str, first: i64, from_journalctl: bool) -> Vec<Out> {
    each_line(text, first, |line, number| {
        if strip(line).is_empty() && !from_journalctl {
            return Ok(Out::Nothing);
        }
        match Value::read(line)? {
            Value::Object(entry) if !from_journalctl => event(&entry, Some(number), None),
            Value::Object(entry) if get(&entry, "__REALTIME_TIMESTAMP").is_some() => {
                journal(&entry, None)
            }
            _ => Err(Unsure),
        }
    })
}

/// Find where the object at the start of `text` ends.
fn object_end(text: &[u8]) -> Option<usize> {
    let (mut depth, mut quoted, mut at) = (0usize, false, 0);
    while at < text.len() {
        match (quoted, text[at]) {
            (true, b'\\') => at += 1,
            (_, b'"') => quoted = !quoted,
            (false, b'{' | b'[') => depth += 1,
            (false, b'}' | b']') => {
                depth -= 1;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// Read the complete objects at the start of a piece of a list.  Returns how many bytes were used.
pub fn read_items(text: &str, before: i64) -> (Vec<Out>, usize) {
    let bytes = text.as_bytes();
    let (mut items, mut used) = (Vec::new(), 0);
    let mut at = 0;
    loop {
        while matches!(bytes.get(at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            at += 1;
        }
        if !items.is_empty() {
            if bytes.get(at) != Some(&b',') {
                break;
            }
            at += 1;
            while matches!(bytes.get(at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                at += 1;
            }
        } else if bytes.get(at) == Some(&b',') {
            at += 1;
            while matches!(bytes.get(at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                at += 1;
            }
        }
        if bytes.get(at) != Some(&b'{') {
            break;
        }
        let Some(length) = object_end(&bytes[at..]) else {
            break;
        };
        items.push(&text[at..at + length]);
        at += length;
        used = at;
    }
    let read = items
        .par_iter()
        .with_min_len(64)
        .enumerate()
        .map(|(n, item)| {
            let number = before + n as i64 + 1;
            guarded(number, item, || match Value::read(item)? {
                Value::Object(entry) => event(&entry, None, Some(number)),
                _ => Err(Unsure),
            })
        });
    (read.collect(), used)
}
