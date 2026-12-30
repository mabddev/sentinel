//! Tables: comma-separated files and their relatives.  Works like Python's `csv` module.

use crate::common::*;
use crate::json::column;
use crate::lines::guarded;
use rayon::prelude::*;

const LONGEST: usize = 131_072; // characters in one field, the limit of Python

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    Field,
    Plain,
    Quoted,
    Quote,
}

pub struct Table {
    delimiter: char,
    quote: char,
    double: bool,
    skip_space: bool,
    state: State,
    after_return: bool,
    field: String,
    length: usize,
    record: Vec<String>,
    names: Vec<String>,
    rows: i64,
}

impl Table {
    pub fn new(
        delimiter: char,
        quote: char,
        double: bool,
        skip_space: bool,
        names: Vec<String>,
    ) -> Self {
        let (field, record) = (String::new(), Vec::new());
        Table {
            delimiter,
            quote,
            double,
            skip_space,
            state: State::Start,
            after_return: false,
            field,
            length: 0,
            record,
            names,
            rows: -1,
        }
    }

    fn save(&mut self) {
        self.record.push(std::mem::take(&mut self.field));
        self.length = 0;
    }

    fn add(&mut self, c: char) -> Result<(), ()> {
        self.length += 1;
        self.field.push(c);
        if self.length > LONGEST {
            Err(())
        } else {
            Ok(())
        }
    }

    /// Read a piece of the file.  The flag tells whether a field was too long to go on.
    pub fn feed(&mut self, text: &str, last: bool) -> (Vec<Out>, bool) {
        let mut records = Vec::new();
        let mut failed = false;
        for c in text.chars() {
            if c == '\0' {
                continue;
            }
            if std::mem::take(&mut self.after_return) && c == '\n' {
                continue;
            }
            if self.step(c, &mut records).is_err() {
                failed = true;
                break;
            }
        }
        if last && !failed && self.state != State::Start {
            self.save();
            records.push(std::mem::take(&mut self.record));
            self.state = State::Start;
        }
        // The first record holds the names, and empty ones do not count
        let mut numbered = Vec::with_capacity(records.len());
        for record in records {
            if self.rows < 0 {
                self.rows = 0;
            } else if !record.is_empty() {
                self.rows += 1;
                numbered.push((self.rows + 1, record));
            }
        }
        let names = &self.names;
        let rows = numbered
            .par_iter()
            .with_min_len(64)
            .map(|(number, record)| {
                let out = guarded(*number, "", || row(names, record, *number));
                match out {
                    Out::Raw(number, _) => Out::Raw(number, list(record)),
                    out => out,
                }
            });
        (rows.collect(), failed)
    }

    fn step(&mut self, c: char, records: &mut Vec<Vec<String>>) -> Result<(), ()> {
        let ends = c == '\n' || c == '\r';
        match self.state {
            State::Start | State::Field | State::Plain | State::Quote if ends => {
                if self.state != State::Start {
                    self.save();
                }
                records.push(std::mem::take(&mut self.record));
                self.state = State::Start;
                self.after_return = c == '\r';
            }
            State::Start | State::Field => {
                if c == self.quote {
                    self.state = State::Quoted;
                } else if c == ' ' && self.skip_space {
                    self.state = State::Field;
                } else if c == self.delimiter {
                    self.save();
                    self.state = State::Field;
                } else {
                    self.state = State::Plain;
                    self.add(c)?;
                }
            }
            State::Plain => {
                if c == self.delimiter {
                    self.save();
                    self.state = State::Field;
                } else {
                    self.add(c)?;
                }
            }
            State::Quoted => {
                if c == self.quote {
                    self.state = if self.double {
                        State::Quote
                    } else {
                        State::Plain
                    };
                } else {
                    self.add(c)?;
                }
            }
            State::Quote => {
                if c == self.quote {
                    self.state = State::Quoted;
                    self.add(c)?;
                } else if c == self.delimiter {
                    self.save();
                    self.state = State::Field;
                } else {
                    self.state = State::Plain;
                    self.add(c)?;
                }
            }
        }
        Ok(())
    }
}

fn list(values: &[String]) -> String {
    let mut out = String::from("[");
    for (n, value) in values.iter().enumerate() {
        if n > 0 {
            out.push_str(", ");
        }
        quote(value, &mut out);
    }
    out.push(']');
    out
}

/// The columns of tables have fewer names than the fields of JSON.
fn table_column(name: &str) -> Option<usize> {
    match name.to_lowercase().as_str() {
        "date" => Some(0),
        "logsource" => Some(2),
        "ts" | "log_source" | "srcaddress" | "remote_addr" | "remote_ip" | "client_ip"
        | "clientip" | "dest_ip" | "destaddress" | "description" | "log" => None,
        _ => column(name),
    }
}

fn row(names: &[String], record: &[String], number: i64) -> Sure<Out> {
    let mut texts: [Option<String>; 11] = Default::default();
    let (mut raw, mut specific) = (Object::new(), Object::new());
    for (n, name) in names.iter().enumerate() {
        let value = record.get(n).map(String::as_str);
        raw.add(name, value);
        let name = strip(name);
        match table_column(name) {
            Some(column) => texts[column] = value.map(Into::into),
            None => specific.add(name, value),
        }
    }
    if record.len() > names.len() {
        raw.key("null"); // Python keeps the values without a name like this
        raw.text.push_str(&list(&record[names.len()..]));
    }
    let when = texts[0].as_deref().unwrap_or("");
    check(when)?;
    let when = timestamp(when)?;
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
        raw: raw.end(),
        specific: specific.end(),
        line_number: Some(number),
        ..Row::default()
    })))
}
