//! Finds the events that a detection rule could match, so that Python looks only at those.
//!
//! Python describes its rules as lists and patterns.  This module may let too many
//! events through, but never too few: whatever it cannot decide goes to Python.

use crate::common::*;
use crate::json::Value;
use fancy_regex::Regex as Fancy;
use memchr::memmem::Finder;
use rayon::prelude::*;
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

const LONGEST: usize = 8000; // characters of a message that the rules look at

/// How sure a test is that an event matches.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Answer {
    No,
    Maybe,
    Yes,
}

impl From<bool> for Answer {
    fn from(yes: bool) -> Self {
        if yes {
            Answer::Yes
        } else {
            Answer::No
        }
    }
}

fn all(answers: impl Iterator<Item = Answer>) -> Answer {
    let mut lowest = Answer::Yes;
    for answer in answers {
        lowest = lowest.min(answer);
        if lowest == Answer::No {
            break;
        }
    }
    lowest
}

fn any(answers: impl Iterator<Item = Answer>) -> Answer {
    let mut highest = Answer::No;
    for answer in answers {
        highest = highest.max(answer);
        if highest == Answer::Yes {
            break;
        }
    }
    highest
}

// ---------------------------------------------------------------- Patterns

enum Pattern {
    Fast(regex::Regex),
    Full(Fancy),
    Unknown,
}

/// Write a pattern of Python the way the Rust libraries expect it.
fn translate(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut chars = pattern.chars().peekable();
    let (mut inside, mut first) = (false, false);
    while let Some(c) = chars.next() {
        let was_first = std::mem::take(&mut first);
        match c {
            '\\' => {
                let next = chars.next().unwrap_or('\\');
                out.push('\\');
                out.push(if next == 'Z' && !inside { 'z' } else { next });
            }
            '[' if !inside => {
                (inside, first) = (true, true);
                out.push(c);
                if chars.peek() == Some(&'^') {
                    out.push('^');
                    chars.next();
                }
            }
            ']' if inside && was_first => out.push_str("\\]"),
            ']' if inside => {
                inside = false;
                out.push(c);
            }
            '[' => out.push_str("\\["),
            '&' | '~' if inside => out.extend(['\\', c]),
            '-' if inside && chars.peek() == Some(&'-') => out.push_str("\\-"),
            '{' if !inside && chars.peek() == Some(&',') => out.push_str("{0"),
            _ => out.push(c),
        }
    }
    out
}

impl Pattern {
    fn new(pattern: &str, flags: &str) -> Pattern {
        let text = if flags.is_empty() {
            translate(pattern)
        } else {
            format!("(?{flags}){}", translate(pattern))
        };
        if let Ok(fast) = regex::Regex::new(&text) {
            return Pattern::Fast(fast);
        }
        Fancy::new(&text).map_or(Pattern::Unknown, Pattern::Full)
    }

    fn search(&self, text: &str) -> Answer {
        let answer = self.once(text);
        // In Python, "$" also matches before a line end that ends the text
        match text.strip_suffix('\n') {
            Some(shorter) if answer == Answer::No => self.once(shorter),
            _ => answer,
        }
    }

    fn once(&self, text: &str) -> Answer {
        match self {
            Pattern::Fast(pattern) => pattern.is_match(text).into(),
            Pattern::Full(pattern) => pattern.is_match(text).map_or(Answer::Maybe, Answer::from),
            Pattern::Unknown => Answer::Maybe,
        }
    }
}

// ---------------------------------------------------------------- Sigma rules

enum Test {
    Equals(String),
    Contains(Box<Finder<'static>>),
    Starts(String),
    Ends(String),
    Pattern(Arc<Pattern>),
}

enum Plan {
    And(Vec<Plan>),
    Or(Vec<Plan>),
    Not(Box<Plan>),
    Count(usize, Vec<Plan>),
    Exists(usize, bool),
    /// Tests on one field, or on the whole text
    Field {
        slot: Option<usize>,
        exact: bool,
        every: bool,
        tests: Vec<Test>,
    },
    Maybe,
}

#[derive(Default)]
struct Names(HashMap<String, usize>);

impl Names {
    fn slot(&mut self, name: &str) -> usize {
        let next = self.0.len();
        *self.0.entry(name.into()).or_insert(next)
    }
}

fn text(value: &Value) -> Sure<&str> {
    if let Value::Text(text) = value {
        Ok(text)
    } else {
        Err(Unsure)
    }
}

fn list(value: &Value) -> Sure<&[Value]> {
    if let Value::List(items) = value {
        Ok(items)
    } else {
        Err(Unsure)
    }
}

fn is_true(value: &Value) -> bool {
    matches!(value, Value::Bool(true))
}

#[derive(Default)]
struct Patterns(HashMap<(String, String), Arc<Pattern>>);

impl Patterns {
    fn get(&mut self, pattern: &str, flags: &str) -> Arc<Pattern> {
        self.0
            .entry((pattern.into(), flags.into()))
            .or_insert_with(|| Arc::new(Pattern::new(pattern, flags)))
            .clone()
    }
}

struct Compiler {
    names: Names,
    patterns: Patterns,
}

impl Compiler {
    fn plan(&mut self, value: &Value) -> Sure<Plan> {
        let items = list(value)?;
        let (what, rest) = items.split_first().ok_or(Unsure)?;
        Ok(match text(what)? {
            "and" => Plan::And(self.plans(rest)?),
            "or" => Plan::Or(self.plans(rest)?),
            "not" => Plan::Not(Box::new(self.plan(rest.first().ok_or(Unsure)?)?)),
            "count" => match rest.split_first().ok_or(Unsure)? {
                (Value::Number(number, true), rest) => {
                    Plan::Count(number.parse().map_err(|_| Unsure)?, self.plans(rest)?)
                }
                _ => return Err(Unsure),
            },
            "exists" => match rest {
                [name, wanted] => Plan::Exists(self.names.slot(text(name)?), is_true(wanted)),
                _ => return Err(Unsure),
            },
            "field" => {
                let [name, exact, every, tests] = rest else {
                    return Err(Unsure);
                };
                let name = text(name)?;
                let slot = (!name.is_empty()).then(|| self.names.slot(name));
                let tests = list(tests)?
                    .iter()
                    .map(|test| self.test(test))
                    .collect::<Sure<_>>()?;
                Plan::Field {
                    slot,
                    exact: is_true(exact),
                    every: is_true(every),
                    tests,
                }
            }
            _ => Plan::Maybe,
        })
    }

    fn plans(&mut self, values: &[Value]) -> Sure<Vec<Plan>> {
        values.iter().map(|value| self.plan(value)).collect()
    }

    fn test(&mut self, value: &Value) -> Sure<Test> {
        let items = list(value)?;
        let (how, wanted) = (
            text(items.first().ok_or(Unsure)?)?,
            text(items.get(1).ok_or(Unsure)?)?,
        );
        Ok(match how {
            "equals" => Test::Equals(wanted.into()),
            "contains" => Test::Contains(Box::new(Finder::new(wanted).into_owned())),
            "startswith" => Test::Starts(wanted.into()),
            "endswith" => Test::Ends(wanted.into()),
            "regex" => Test::Pattern(
                self.patterns
                    .get(wanted, text(items.get(2).ok_or(Unsure)?)?),
            ),
            _ => return Err(Unsure),
        })
    }
}

impl Test {
    fn of(&self, text: &str) -> Answer {
        match self {
            Test::Equals(wanted) => (text == wanted).into(),
            Test::Contains(wanted) => wanted.find(text.as_bytes()).is_some().into(),
            Test::Starts(wanted) => text.starts_with(wanted.as_str()).into(),
            Test::Ends(wanted) => text.ends_with(wanted.as_str()).into(),
            Test::Pattern(pattern) => pattern.search(text),
        }
    }
}

impl Plan {
    fn of(&self, record: &Record) -> Answer {
        match self {
            Plan::And(plans) => all(plans.iter().map(|plan| plan.of(record))),
            Plan::Or(plans) => any(plans.iter().map(|plan| plan.of(record))),
            Plan::Not(plan) => match plan.of(record) {
                Answer::No => Answer::Yes,
                Answer::Maybe => Answer::Maybe,
                Answer::Yes => Answer::No,
            },
            Plan::Count(needed, plans) => {
                let answers: Vec<Answer> = plans.iter().map(|plan| plan.of(record)).collect();
                let at_least = |answer| answers.iter().filter(|a| **a >= answer).count() >= *needed;
                if at_least(Answer::Yes) {
                    Answer::Yes
                } else if at_least(Answer::Maybe) {
                    Answer::Maybe
                } else {
                    Answer::No
                }
            }
            Plan::Exists(slot, wanted) => (record.slots[*slot].is_some() == *wanted).into(),
            Plan::Field {
                slot,
                exact,
                every,
                tests,
            } => {
                let text = match (slot, exact) {
                    (None, true) => record.text,
                    (None, false) => record.lower_text.get_or_init(|| record.text.to_lowercase()),
                    (Some(slot), true) => {
                        record.slots[*slot].as_ref().map_or("", |(value, _)| value)
                    }
                    (Some(slot), false) => record.lower(*slot),
                };
                let answers = tests.iter().map(|test| test.of(text));
                if *every {
                    all(answers)
                } else {
                    any(answers)
                }
            }
            Plan::Maybe => Answer::Maybe,
        }
    }
}

struct Rule {
    plan: Plan,
    /// Fields and what their last part has to be, if that is known
    needs: Option<Vec<(usize, Vec<String>)>>,
}

/// The rules for one kind of event, found by the program or file that they name.
struct Shelf {
    always: Vec<usize>,
    named: Vec<(usize, HashMap<String, Vec<usize>>)>,
}

impl Shelf {
    fn new(rules: &[Rule], chosen: &[usize]) -> Shelf {
        let mut shelf = Shelf {
            always: Vec::new(),
            named: Vec::new(),
        };
        for index in chosen.iter().filter(|index| **index < rules.len()) {
            let Some(needs) = &rules[*index].needs else {
                shelf.always.push(*index);
                continue;
            };
            for (slot, values) in needs {
                let at = shelf
                    .named
                    .iter()
                    .position(|(known, _)| known == slot)
                    .unwrap_or_else(|| {
                        shelf.named.push((*slot, HashMap::new()));
                        shelf.named.len() - 1
                    });
                for value in values {
                    shelf.named[at]
                        .1
                        .entry(value.clone())
                        .or_default()
                        .push(*index);
                }
            }
        }
        shelf
    }
}

// ---------------------------------------------------------------- Events

/// What Python passes on for each event.
pub struct Event {
    pub message: String,
    pub fields: String,
    pub source: String,
    pub event_id: String,
    pub event_type: Option<String>,
    pub address: String,
    pub platform: String,
}

/// The kind of log that an event is from: Windows, the channel, the event ID, from a web server, from the audit log.
pub type Kind = (bool, String, String, bool, bool);

/// The fields that Sigma rules see.
struct Record<'a> {
    text: &'a str,
    lower_text: OnceCell<String>,
    slots: Vec<Option<(String, OnceCell<String>)>>,
}

impl Record<'_> {
    fn lower(&self, slot: usize) -> &str {
        self.slots[slot].as_ref().map_or("", |(value, lower)| {
            lower.get_or_init(|| value.to_lowercase())
        })
    }
}

struct Prepared {
    text: String,
    fields: HashMap<String, String>,
    kind: Kind,
    /// Whether one of the built-in rules could match
    busy: bool,
}

pub enum Found {
    Nothing,
    Everything,
    Rules(Vec<usize>),
}

struct Condition {
    fields: Vec<String>,
    pattern: Arc<Pattern>,
}

struct Command {
    words: Vec<Finder<'static>>,
    pattern: Arc<Pattern>,
}

/// Events that a built-in rule looks at: a part of the log's name, and what must be true.
type Checks = Vec<(String, Vec<Condition>)>;

pub struct Screen {
    names: Names,
    rules: Vec<Rule>,
    shelves: HashMap<Kind, Option<Shelf>>,
    checks: HashMap<String, Checks>,
    /// Kinds of events that always go to Python
    types: HashSet<String>,
    sources: HashSet<String>,
    messages: Vec<Arc<Pattern>>,
    commands: Vec<Command>,
    web: Vec<Arc<Pattern>>,
    request: regex::Regex,
    windows: Vec<String>,
    aliases: HashMap<String, Vec<(String, String)>>,
}

regex!(AUDIT, r#"(\w+)=("[^"]*"|\S+)"#);

fn strings(value: &Value) -> Sure<Vec<String>> {
    list(value)?
        .iter()
        .map(|item| text(item).map(Into::into))
        .collect()
}

/// The first `LONGEST` characters.
fn cut(text: &str) -> &str {
    if text.len() <= LONGEST {
        text
    } else {
        text.char_indices()
            .nth(LONGEST)
            .map_or(text, |(at, _)| &text[..at])
    }
}

/// Whether Python and Rust could see different letters in a text.
fn is_odd(text: &str) -> bool {
    text.bytes().any(|b| (0x1c..=0x1f).contains(&b))
        || !text.is_ascii() && (text.contains(['ı', 'İ']) || check(text).is_err())
}

/// Undo URL encoding once.
fn decode(text: &str) -> Sure<String> {
    let text = text.replace('+', " ");
    if !text.contains('%') {
        return Ok(text);
    }
    let bytes = text.as_bytes();
    let (mut out, mut at) = (Vec::with_capacity(bytes.len()), 0);
    while at < bytes.len() {
        let code = (bytes[at] == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .filter(|c| c.iter().all(u8::is_ascii_hexdigit));
        match code.and_then(|code| u8::from_str_radix(std::str::from_utf8(code).ok()?, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| Unsure)
}

impl Screen {
    pub fn new(config: &str) -> Sure<Screen> {
        let Value::Object(config) = Value::read(config)? else {
            return Err(Unsure);
        };
        let part = |name: &str| {
            config
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
                .ok_or(Unsure)
        };
        let mut compiler = Compiler {
            names: Names::default(),
            patterns: Patterns::default(),
        };
        let mut rules = Vec::new();
        for rule in list(part("rules")?)? {
            let [plan, needs] = list(rule)? else {
                return Err(Unsure);
            };
            let plan = compiler.plan(plan)?;
            let needs = match needs {
                Value::Null => None,
                needs => {
                    let mut all = Vec::new();
                    for need in list(needs)? {
                        let [name, values] = list(need)? else {
                            return Err(Unsure);
                        };
                        all.push((compiler.names.slot(text(name)?), strings(values)?));
                    }
                    Some(all)
                }
            };
            rules.push(Rule { plan, needs });
        }
        let mut checks: HashMap<String, Checks> = HashMap::new();
        for item in list(part("checks")?)? {
            let [event_id, log, conditions] = list(item)? else {
                return Err(Unsure);
            };
            let mut wanted = Vec::new();
            for condition in list(conditions)? {
                let [fields, pattern, flags] = list(condition)? else {
                    return Err(Unsure);
                };
                wanted.push(Condition {
                    fields: strings(fields)?,
                    pattern: compiler.patterns.get(text(pattern)?, text(flags)?),
                });
            }
            checks
                .entry(text(event_id)?.into())
                .or_default()
                .push((text(log)?.into(), wanted));
        }
        let mut patterns = |name: &str| -> Sure<Vec<Arc<Pattern>>> {
            let mut all = Vec::new();
            for item in list(part(name)?)? {
                let [pattern, flags] = list(item)? else {
                    return Err(Unsure);
                };
                all.push(compiler.patterns.get(text(pattern)?, text(flags)?));
            }
            Ok(all)
        };
        let (messages, web, command_patterns) = (
            patterns("messages")?,
            patterns("web")?,
            patterns("commands")?,
        );
        let words = list(part("words")?)?;
        let commands = command_patterns
            .into_iter()
            .zip(words)
            .map(|(pattern, words)| {
                Ok(Command {
                    words: strings(words)?
                        .iter()
                        .map(|word| Finder::new(word).into_owned())
                        .collect(),
                    pattern,
                })
            })
            .collect::<Sure<_>>()?;
        let mut aliases: HashMap<String, Vec<(String, String)>> = HashMap::new();
        for item in list(part("aliases")?)? {
            let [event_id, alias, name] = &strings(item)?[..] else {
                return Err(Unsure);
            };
            aliases
                .entry(event_id.clone())
                .or_default()
                .push((alias.clone(), name.clone()));
        }
        Ok(Screen {
            names: compiler.names,
            rules,
            shelves: HashMap::new(),
            checks,
            types: strings(part("types")?)?.into_iter().collect(),
            sources: strings(part("sources")?)?.into_iter().collect(),
            messages,
            commands,
            web,
            request: regex::Regex::new(&translate(text(part("request")?)?)).map_err(|_| Unsure)?,
            windows: strings(part("windows")?)?,
            aliases,
        })
    }

    /// Look at the events.  `applies` returns the rules for a kind of log.
    pub fn prepare(&self, events: Vec<Event>) -> Looked {
        Looked(
            events
                .into_par_iter()
                .with_min_len(16)
                .map(|event| {
                    catch_unwind(AssertUnwindSafe(|| self.look(event)))
                        .unwrap_or(Err(Unsure))
                        .ok()
                })
                .collect(),
        )
    }

    pub fn missing(&self, looked: &Looked) -> HashSet<Kind> {
        looked
            .0
            .iter()
            .flatten()
            .filter(|one| !self.shelves.contains_key(&one.kind))
            .map(|one| one.kind.clone())
            .collect()
    }

    pub fn learn(&mut self, kind: Kind, rules: &[usize]) {
        if self.shelves.len() > 5000 {
            self.shelves.clear(); // the next batch asks again
        }
        let shelf = (!rules.is_empty()).then(|| Shelf::new(&self.rules, rules));
        self.shelves.insert(kind, shelf);
    }

    pub fn finish(&self, looked: Looked) -> Vec<Found> {
        looked
            .0
            .into_par_iter()
            .with_min_len(16)
            .map(|one| {
                one.map_or(Found::Everything, |one| {
                    catch_unwind(AssertUnwindSafe(|| self.compare(one)))
                        .unwrap_or(Found::Everything)
                })
            })
            .collect()
    }

    fn look(&self, event: Event) -> Sure<Prepared> {
        let Value::Object(fields) = Value::read(&event.fields)? else {
            return Err(Unsure);
        };
        let message = cut(&event.message);
        if is_odd(message) || is_odd(&event.source) {
            return Err(Unsure);
        }
        let mut texts: Vec<(&str, String, bool)> = Vec::with_capacity(fields.len() + 1); // name, value, whether Python calls it true
        let mut whole = String::with_capacity(message.len() + event.fields.len());
        whole.push_str(message);
        whole.push(' ');
        let mut first = true;
        for (name, value) in &fields {
            let shown = value.shown()?;
            if is_odd(&shown) || is_odd(name) {
                return Err(Unsure);
            }
            if !value.is_empty() && !message.contains(&shown) {
                if !std::mem::take(&mut first) {
                    whole.push(' ');
                }
                whole.push_str(&shown);
            }
            let shown = if matches!(value, Value::Null) {
                String::new()
            } else {
                shown
            };
            texts.push((name, shown, !value.is_empty()));
        }
        let whole = cut(&whole).to_string();
        let kept = fields.iter().find(|(name, _)| name == "event_type");
        let event_type = match kept {
            Some((_, Value::Text(kind))) => kind.clone(),
            Some(_) => String::new(),
            None => {
                let kind = event.event_type.clone().unwrap_or_default();
                texts.push(("event_type", kind.clone(), !kind.is_empty()));
                kind
            }
        };
        let request = self.request.captures(message);
        let busy = self.is_busy(
            &event,
            message,
            &whole,
            &event_type,
            &texts,
            request.as_ref(),
        )?;

        let mut fields: HashMap<String, String> = HashMap::with_capacity(texts.len() + 8);
        for (name, shown, _) in texts {
            fields.insert(name.to_lowercase(), shown);
        }
        let channel = fields
            .get("channel")
            .filter(|channel| !channel.is_empty())
            .unwrap_or(&event.source)
            .to_lowercase();
        let event_id = if event.event_id.is_empty() {
            fields.get("eventid").cloned().unwrap_or_default()
        } else {
            event.event_id.clone()
        };
        fields
            .entry("eventid".into())
            .or_insert_with(|| event_id.clone());
        fields
            .entry("channel".into())
            .or_insert_with(|| channel.clone());
        for (alias, name) in self.aliases.get(&event_id).into_iter().flatten() {
            if let Some(value) = fields.get(name).cloned() {
                fields.entry(alias.clone()).or_insert(value);
            }
        }
        let audit = whole.contains("msg=audit(");
        if let Some(request) = &request {
            let part = |name| request.name(name).map_or("", |m| m.as_str());
            let (uri, agent) = (part("uri"), part("agent"));
            let (stem, query) = uri.split_once('?').unwrap_or((uri, ""));
            for (name, value) in [
                ("cs-method", part("method")),
                ("cs-uri", uri),
                ("c-uri", uri),
                ("cs-uri-stem", stem),
                ("cs-uri-query", uri),
                ("c-uri-query", query),
                ("sc-status", part("status")),
                ("c-ip", part("ip")),
                ("cs-user-agent", agent),
                ("c-useragent", agent),
            ] {
                fields.insert(name.into(), value.into());
            }
        } else if audit {
            for found in AUDIT.captures_iter(&whole) {
                fields
                    .entry(found[1].to_lowercase())
                    .or_insert_with(|| found[2].trim_matches('"').into());
            }
        }
        let windows = event.platform == "windows"
            || self
                .windows
                .iter()
                .any(|name| channel.starts_with(name.as_str()));
        let kind = (windows, channel, event_id, request.is_some(), audit);
        Ok(Prepared {
            text: whole,
            fields,
            kind,
            busy,
        })
    }

    /// Whether one of the built-in rules could match.
    fn is_busy(
        &self,
        event: &Event,
        message: &str,
        whole: &str,
        event_type: &str,
        texts: &[(&str, String, bool)],
        request: Option<&regex::Captures>,
    ) -> Sure<bool> {
        if self.types.contains(event_type) || self.sources.contains(&event.source) {
            return Ok(true);
        }
        if self
            .messages
            .iter()
            .any(|pattern| pattern.search(message) != Answer::No)
        {
            return Ok(true);
        }
        if let Some(checks) = self.checks.get(&event.event_id) {
            let source = event.source.to_lowercase();
            let value = |names: &[String]| -> String {
                if names[0] == "@address" {
                    return event.address.clone();
                }
                names
                    .iter()
                    .find_map(|name| texts.iter().find(|(known, _, full)| known == name && *full))
                    .map_or(String::new(), |(_, shown, _)| shown.clone())
            };
            let fits = |conditions: &[Condition]| {
                conditions
                    .iter()
                    .all(|one| one.pattern.search(&value(&one.fields)) != Answer::No)
            };
            if checks
                .iter()
                .any(|(log, conditions)| source.contains(log.as_str()) && fits(conditions))
            {
                return Ok(true);
            }
        }
        match request {
            Some(request) => {
                if matches!(&request["status"], "403" | "404") {
                    return Ok(true);
                }
                let asked = format!(
                    "{} {}",
                    &request["uri"],
                    request.name("agent").map_or("", |m| m.as_str())
                );
                let asked = decode(&decode(&asked)?)?;
                Ok(is_odd(&asked)
                    || self
                        .web
                        .iter()
                        .any(|pattern| pattern.search(&asked) != Answer::No))
            }
            None => {
                let lower = whole.to_lowercase();
                Ok(self.commands.iter().any(|one| {
                    one.words
                        .iter()
                        .any(|word| word.find(lower.as_bytes()).is_some())
                        && one.pattern.search(whole) != Answer::No
                }))
            }
        }
    }

    fn compare(&self, one: Prepared) -> Found {
        let mut found = Vec::new();
        match self.shelves.get(&one.kind) {
            None => return Found::Everything,
            Some(None) => {}
            Some(Some(shelf)) => {
                let mut record = Record {
                    text: &one.text,
                    lower_text: OnceCell::new(),
                    slots: Vec::new(),
                };
                record.slots.resize_with(self.names.0.len(), || None);
                for (name, value) in one.fields {
                    if let Some(slot) = self.names.0.get(&name) {
                        record.slots[*slot] = Some((value, OnceCell::new()));
                    }
                }
                let mut tried = HashSet::new();
                let mut attempt = |index: usize| {
                    if self.rules[index].plan.of(&record) != Answer::No {
                        found.push(index);
                    }
                };
                shelf.always.iter().for_each(|index| attempt(*index));
                for (slot, rules) in &shelf.named {
                    let value = record.lower(*slot);
                    let last = value.rsplit('\\').next().unwrap_or(value);
                    for index in rules.get(last).into_iter().flatten() {
                        if tried.insert(*index) {
                            attempt(*index);
                        }
                    }
                }
            }
        }
        if one.busy || !found.is_empty() {
            Found::Rules(found)
        } else {
            Found::Nothing
        }
    }
}

/// Events that have been read, where None is for those that Python has to read.
pub struct Looked(Vec<Option<Prepared>>);
