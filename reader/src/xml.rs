//! Windows events, which are XML, and the results of Nmap.
//!
//! Only plain XML is read here: elements, attributes, text, and the usual entities.
//! Comments, CDATA, and everything else that Windows and Nmap do not write go to Python.

use crate::common::*;
use crate::lines::guarded;
use rayon::prelude::*;

const EVENT_SPACE: &str = "http://schemas.microsoft.com/win/2004/08/events/event";

struct Element<'a> {
    name: &'a str,
    space: Option<usize>,
    attributes: Vec<(&'a str, String)>,
    text: String,
    tail: String,
    children: Vec<usize>,
}

struct Document<'a> {
    spaces: Vec<String>,
    elements: Vec<Element<'a>>, // the first one is the root
}

fn is_name(text: &str) -> bool {
    let start = |b: u8| b.is_ascii_alphabetic() || b == b'_';
    let bytes = text.as_bytes();
    !bytes.is_empty()
        && start(bytes[0])
        && bytes
            .iter()
            .all(|b| start(*b) || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

fn allowed(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | ' '..='\u{fffd}' | '\u{10000}'..)
}

/// Replace the entities in a text, and refuse what is not allowed in XML.
fn plain(text: &str, attribute: bool) -> Sure<String> {
    if text.contains("]]>")
        || !text.chars().all(allowed)
        || (attribute && text.contains(['\t', '\n', '\r']))
    {
        return Err(Unsure);
    }
    let text = if text.contains('\r') {
        text.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        text.to_string()
    };
    if !text.contains('&') {
        return Ok(text);
    }
    let (mut out, mut rest) = (String::with_capacity(text.len()), text.as_str());
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let end = rest[at..].find(';').ok_or(Unsure)? + at;
        match &rest[at + 1..end] {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other => {
                let number = other.strip_prefix('#').ok_or(Unsure)?;
                let (digits, base) = number
                    .strip_prefix('x')
                    .map_or((number, 10), |hex| (hex, 16));
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Unsure);
                }
                let c = u32::from_str_radix(digits, base)
                    .ok()
                    .and_then(char::from_u32)
                    .filter(|c| allowed(*c))
                    .ok_or(Unsure)?;
                if attribute && c < ' ' {
                    return Err(Unsure);
                }
                out.push(c);
            }
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn is_blank(text: &str) -> bool {
    text.bytes()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
}

impl<'a> Document<'a> {
    fn read(text: &'a str) -> Sure<Self> {
        let mut document = Document {
            spaces: Vec::new(),
            elements: Vec::new(),
        };
        let mut open: Vec<usize> = Vec::new();
        let mut rest = text;
        if rest.starts_with("<?xml ") {
            let end = rest.find("?>").ok_or(Unsure)?;
            if !matches!(
                &rest[..end],
                "<?xml version=\"1.0\" encoding=\"utf-8\""
                    | "<?xml version=\"1.0\" encoding=\"UTF-8\""
                    | "<?xml version=\"1.0\""
            ) {
                return Err(Unsure);
            }
            rest = &rest[end + 2..];
        }
        loop {
            let at = rest.find('<').unwrap_or(rest.len());
            let text = &rest[..at];
            if !text.is_empty() {
                match open.last() {
                    None if is_blank(text) => {}
                    None => return Err(Unsure),
                    Some(parent) => {
                        let text = plain(text, false)?;
                        match document.elements[*parent].children.last().copied() {
                            Some(child) => document.elements[child].tail = text,
                            None => document.elements[*parent].text = text,
                        }
                    }
                }
            }
            rest = &rest[at..];
            if rest.is_empty() {
                break;
            }
            if let Some(closing) = rest.strip_prefix("</") {
                let end = closing.find('>').ok_or(Unsure)?;
                let current = open.pop().ok_or(Unsure)?;
                if closing[..end].trim_end_matches([' ', '\t', '\n', '\r'])
                    != document.elements[current].name
                {
                    return Err(Unsure);
                }
                rest = &closing[end + 1..];
                continue;
            }
            if open.is_empty() && !document.elements.is_empty() {
                return Err(Unsure);
            }
            let (closed, after) = document.start(&rest[1..], open.last().copied())?;
            if !closed {
                open.push(document.elements.len() - 1);
                if open.len() > 60 {
                    return Err(Unsure);
                }
            }
            rest = after;
        }
        if open.is_empty() && !document.elements.is_empty() {
            Ok(document)
        } else {
            Err(Unsure)
        }
    }

    /// Read a start tag.  Returns whether it is also the end, and what follows.
    fn start(&mut self, text: &'a str, parent: Option<usize>) -> Sure<(bool, &'a str)> {
        const SPACE: [char; 4] = [' ', '\t', '\n', '\r'];
        let end = text
            .find(|c: char| SPACE.contains(&c) || c == '/' || c == '>')
            .ok_or(Unsure)?;
        let name = &text[..end];
        if !is_name(name) {
            return Err(Unsure);
        }
        let mut space = parent.and_then(|parent| self.elements[parent].space);
        let mut attributes: Vec<(&str, String)> = Vec::new();
        let mut named = false;
        let mut rest = &text[end..];
        let closed = loop {
            let trimmed = rest.trim_start_matches(SPACE);
            if let Some(after) = trimmed.strip_prefix('>') {
                rest = after;
                break false;
            }
            if let Some(after) = trimmed.strip_prefix("/>") {
                rest = after;
                break true;
            }
            if trimmed.len() == rest.len() {
                return Err(Unsure); // attributes need a space before them
            }
            let equals = trimmed.find('=').ok_or(Unsure)?;
            let key = trimmed[..equals].trim_end_matches(SPACE);
            let value = trimmed[equals + 1..].trim_start_matches(SPACE);
            let mark = value
                .chars()
                .next()
                .filter(|c| matches!(c, '"' | '\''))
                .ok_or(Unsure)?;
            let end = value[1..].find(mark).ok_or(Unsure)? + 1;
            if !is_name(key) || value[1..end].contains('<') {
                return Err(Unsure);
            }
            let content = plain(&value[1..end], true)?;
            if key == "xmlns" {
                if std::mem::replace(&mut named, true)
                    || content.starts_with("http://www.w3.org/")
                    || content.contains('}')
                    || content.contains("schemas.xmlsoap")
                    || content.contains("purl.org")
                {
                    return Err(Unsure); // these have fixed short names in Python
                }
                space = if content.is_empty() {
                    None
                } else {
                    Some(self.space(content))
                };
            } else if attributes.iter().any(|(known, _)| *known == key) {
                return Err(Unsure);
            } else {
                attributes.push((key, content));
            }
            rest = &value[end + 1..];
        };
        let index = self.elements.len();
        self.elements.push(Element {
            name,
            space,
            attributes,
            text: String::new(),
            tail: String::new(),
            children: Vec::new(),
        });
        if let Some(parent) = parent {
            self.elements[parent].children.push(index);
        }
        Ok((closed, rest))
    }

    fn space(&mut self, address: String) -> usize {
        self.spaces
            .iter()
            .position(|known| *known == address)
            .unwrap_or_else(|| {
                self.spaces.push(address);
                self.spaces.len() - 1
            })
    }

    fn children<'d>(
        &'d self,
        element: &'d Element<'a>,
        name: &'d str,
        space: Option<usize>,
    ) -> impl Iterator<Item = &'d Element<'a>> {
        element
            .children
            .iter()
            .map(|n| &self.elements[*n])
            .filter(move |child| child.name == name && child.space == space)
    }

    /// The text that ElementTree's `tostring` gives, where every namespace gets a short name.
    fn write(&self) -> String {
        let mut names: Vec<Option<usize>> = vec![None; self.spaces.len()];
        let mut used = Vec::new();
        for element in &self.elements {
            if let Some(space) = element.space.filter(|space| names[*space].is_none()) {
                names[space] = Some(used.len());
                used.push(space);
            }
        }
        let mut out = String::new();
        self.write_element(0, &names, &used, &mut out);
        out
    }

    fn write_element(
        &self,
        index: usize,
        names: &[Option<usize>],
        used: &[usize],
        out: &mut String,
    ) {
        let element = &self.elements[index];
        let tag = |out: &mut String| {
            if let Some(number) = element.space.and_then(|space| names[space]) {
                out.push_str("ns");
                out.push_str(&number.to_string());
                out.push(':');
            }
            out.push_str(element.name);
        };
        out.push('<');
        tag(out);
        if index == 0 {
            let mut listed: Vec<(String, &str)> = used
                .iter()
                .enumerate()
                .map(|(n, space)| (format!("ns{n}"), self.spaces[*space].as_str()))
                .collect();
            listed.sort();
            for (short, address) in listed {
                out.push_str(&format!(" xmlns:{short}=\""));
                escape(address, true, out);
                out.push('"');
            }
        }
        for (key, value) in &element.attributes {
            out.push(' ');
            out.push_str(key);
            out.push_str("=\"");
            escape(value, true, out);
            out.push('"');
        }
        if element.text.is_empty() && element.children.is_empty() {
            out.push_str(" />");
        } else {
            out.push('>');
            escape(&element.text, false, out);
            for child in &element.children {
                self.write_element(*child, names, used, out);
            }
            out.push_str("</");
            tag(out);
            out.push('>');
        }
        escape(&element.tail, false, out);
    }

    /// Every element below this one, in the order of the text.
    fn below(&self, element: &Element<'a>, visit: &mut impl FnMut(&Element<'a>)) {
        visit(element);
        for child in &element.children {
            self.below(&self.elements[*child], visit);
        }
    }
}

fn escape(text: &str, attribute: bool, out: &mut String) {
    let mut plain = 0;
    for (at, byte) in text.bytes().enumerate() {
        let new = match byte {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' if attribute => "&quot;",
            _ => continue,
        };
        out.push_str(&text[plain..at]);
        out.push_str(new);
        plain = at + 1;
    }
    out.push_str(&text[plain..]);
}

impl Element<'_> {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Windows writes "-" when a logon has no network address.
fn clean_address(value: Option<&str>) -> Option<String> {
    let value = strip(value?);
    match value.strip_prefix("::ffff:") {
        Some(inner) => Some(inner.into()),
        None => (!matches!(value, "" | "-")).then(|| value.into()),
    }
}

/// Convert one Windows event.
pub fn windows_event(text: &str) -> Sure<Out> {
    let document = Document::read(text)?;
    let root = &document.elements[0];
    let space = document
        .spaces
        .iter()
        .position(|space| space == EVENT_SPACE);
    if space.is_none() {
        return Ok(Out::Nothing);
    }
    let child = |parent, name| document.children(parent, name, space).next();
    let Some(system) = child(root, "System") else {
        return Ok(Out::Nothing);
    };
    let mut fields = Fields::default();
    if let Some(data) = child(root, "EventData") {
        for (n, item) in document.children(data, "Data", space).enumerate() {
            let name = item
                .attribute("Name")
                .filter(|name| !name.is_empty())
                .map_or_else(|| format!("Data{}", n + 1), Into::into);
            fields.set(name, item.text.clone());
        }
    }
    if let Some(data) = child(root, "UserData") {
        document.below(data, &mut |item| {
            let text = strip(&item.text);
            if !text.is_empty() {
                fields.set(item.name.into(), text.into());
            }
        });
    }
    if let Some(name) = child(system, "Provider")
        .and_then(|provider| provider.attribute("Name"))
        .filter(|name| !name.is_empty())
    {
        fields.set("Provider_Name".into(), name.into());
    }
    let text = |name| child(system, name).map(|found| found.text.clone());
    let when = child(system, "TimeCreated")
        .and_then(|created| created.attribute("SystemTime"))
        .unwrap_or("");
    check(when)?;
    let message = match fields.first(&["Message"]) {
        Some(message) => message.to_string(),
        None => {
            let shown = fields.0.iter().filter(|(name, value)| {
                !matches!(value.as_str(), "" | "-")
                    && !matches!(name.as_str(), "Provider_Name" | "RuleName")
            });
            let all = shown
                .map(|(name, value)| format!("{name}: {value}"))
                .collect::<Vec<_>>()
                .join("; ");
            all.chars().take(2000).collect()
        }
    };
    let record_id = text("EventRecordID").unwrap_or_default();
    if !record_id.is_ascii() {
        return Err(Unsure);
    }
    let digits = !record_id.is_empty() && record_id.bytes().all(|b| b.is_ascii_digit());
    let mut raw = Object::new();
    raw.add("xml", Some(&document.write()));
    let last = |names: &[&str], last: &str| {
        fields
            .first(names)
            .or_else(|| fields.get(last))
            .map(str::to_string)
    };
    Ok(Out::Row(Box::new(Row {
        timestamp: timestamp(when)?,
        platform: Some("windows"),
        source: text("Channel")
            .filter(|channel| !channel.is_empty())
            .or(Some("windows".into())),
        event_id: text("EventID"),
        source_ip: clean_address(fields.first(&[
            "IpAddress",
            "SourceIp",
            "SourceIpAddress",
            "SourceAddress",
        ])),
        destination_ip: clean_address(fields.first(&[
            "DestinationIp",
            "DestinationIpAddress",
            "DestAddress",
            "DestinationAddress",
        ])),
        username: last(&["TargetUserName", "SubjectUserName"], "User"),
        hostname: text("Computer"),
        message: Some(message),
        raw: raw.end(),
        specific: fields.json(),
        record_offset: if digits {
            Some(record_id.parse().map_err(|_| Unsure)?)
        } else {
            None
        },
        ..Row::default()
    })))
}

/// Read the complete events at the start of a piece of exported XML.  Returns how many bytes were used.
pub fn read_events(text: &str) -> (Vec<Out>, usize) {
    let (mut items, mut at) = (Vec::new(), 0);
    loop {
        let start = at + (text[at..].len() - text[at..].trim_start().len());
        if !text[start..].starts_with("<Event ") && !text[start..].starts_with("<Event>") {
            break;
        }
        let Some(end) = text[start..].find("</Event>") else {
            break;
        };
        at = start + end + "</Event>".len();
        items.push(&text[start..at]);
    }
    (
        items
            .par_iter()
            .with_min_len(16)
            .map(|item| guarded(0, item, || windows_event(item)))
            .collect(),
        at,
    )
}

/// Read the complete computers at the start of a piece of Nmap's results.
pub fn read_hosts(text: &str, mut number: i64) -> (Vec<Out>, usize) {
    let (mut items, mut at) = (Vec::new(), 0);
    while let Some(start) = text[at..]
        .match_indices("<host")
        .map(|(n, _)| n)
        .find(|n| matches!(text.as_bytes().get(at + n + 5), Some(b' ' | b'>')))
    {
        let Some(end) = text[at + start..].find("</host>") else {
            break;
        };
        let end = at + start + end + "</host>".len();
        items.push(&text[at + start..end]);
        at = end;
    }
    let read: Vec<_> = items
        .par_iter()
        .with_min_len(16)
        .map(|item| open_ports(item).unwrap_or_else(|_| vec![Out::Raw(0, item.to_string())]))
        .collect();
    let mut out: Vec<Out> = read.into_iter().flatten().collect();
    for one in &mut out {
        if let Out::Row(row) = one {
            number += 1;
            row.record_offset = Some(number);
        }
    }
    (out, at)
}

fn open_ports(text: &str) -> Sure<Vec<Out>> {
    let document = Document::read(text)?;
    if !document.spaces.is_empty() {
        return Err(Unsure);
    }
    let host = &document.elements[0];
    let find = |parent, name| document.children(parent, name, None);
    let kind = |wanted: &str| {
        find(host, "address")
            .filter(|a| a.attribute("addrtype") == Some(wanted))
            .last()
            .and_then(|a| a.attribute("addr"))
            .filter(|a| !a.is_empty())
    };
    let address = kind("ipv4").or_else(|| kind("ipv6")).ok_or(Unsure)?;
    let name = find(host, "hostnames")
        .flat_map(|names| find(names, "hostname"))
        .next()
        .and_then(|name| name.attribute("name"))
        .filter(|name| !name.is_empty());
    let seconds = [host.attribute("endtime"), host.attribute("starttime")]
        .into_iter()
        .flatten()
        .find(|time| !time.is_empty())
        .unwrap_or("");
    let when = if seconds.is_empty() {
        None
    } else if seconds.len() < 11 && seconds.bytes().all(|b| b.is_ascii_digit()) {
        epoch(seconds.parse().map_err(|_| Unsure)?)
    } else {
        return Err(Unsure);
    };
    let mut out = Vec::new();
    for port in find(host, "ports").flat_map(|ports| find(ports, "port")) {
        if find(port, "state")
            .next()
            .and_then(|state| state.attribute("state"))
            != Some("open")
        {
            continue;
        }
        let service = find(port, "service").next();
        let known = |name: &str| service.and_then(|service| service.attribute(name));
        let program = ["product", "version"]
            .iter()
            .filter_map(|name| known(name))
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let (number, protocol) = (
            port.attribute("portid").ok_or(Unsure)?,
            port.attribute("protocol").ok_or(Unsure)?,
        );
        let mut fields = Object::new();
        fields.add("port", Some(number));
        fields.add("protocol", Some(protocol));
        fields.add("service", known("name"));
        fields.add("program", (!program.is_empty()).then_some(program.as_str()));
        let fields = fields.end();
        let described = [
            known("name").unwrap_or("").to_string(),
            if program.is_empty() {
                program
            } else {
                format!("({program})")
            },
        ];
        let described = described
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let described = if described.is_empty() {
            "unknown service"
        } else {
            &described
        };
        out.push(Out::Row(Box::new(Row {
            timestamp: when.clone(),
            source: Some("nmap".into()),
            event_type: Some("open_port".into()),
            destination_ip: Some(address.into()),
            hostname: Some(name.unwrap_or(address).into()),
            message: Some(format!(
                "Open port {number}/{protocol} on {address}: {described}"
            )),
            raw: fields.clone(),
            specific: fields,
            ..Row::default()
        })));
    }
    Ok(out)
}
