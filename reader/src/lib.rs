//! Reads log files for SENTINEL, many times faster than its Python readers and with the same results.
//!
//! Python opens and unpacks the files, and asks this module to read piece by piece.
//! Each answer is a list with, for every event, the values for the database;
//! `(number, text)` for what Python has to read itself; or a text with a problem to note.

mod common;
mod csv;
mod journal;
mod json;
mod lines;
mod logins;
mod screen;
mod xml;

use common::{Out, Row};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyList, PyTuple};
use rayon::prelude::*;
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::Mutex;

fn to_python<'py>(py: Python<'py>, outs: Vec<Out>) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for out in outs {
        match out {
            Out::Nothing => {}
            Out::Note(text) => list.append(text)?,
            Out::Raw(number, text) => list.append((number, text))?,
            Out::Row(row) => list.append(tuple(py, *row)?)?,
        }
    }
    Ok(list)
}

fn tuple<'py>(py: Python<'py>, r: Row) -> PyResult<Bound<'py, PyTuple>> {
    let platform = r.other_platform.or(r.platform.map(Into::into));
    PyTuple::new(
        py,
        [
            r.timestamp.into_pyobject(py)?.into_any(),
            platform.into_pyobject(py)?.into_any(),
            r.source.into_pyobject(py)?.into_any(),
            r.event_type.into_pyobject(py)?.into_any(),
            r.event_id.into_pyobject(py)?.into_any(),
            r.severity.into_pyobject(py)?.into_any(),
            r.source_ip.into_pyobject(py)?.into_any(),
            r.destination_ip.into_pyobject(py)?.into_any(),
            r.username.into_pyobject(py)?.into_any(),
            r.hostname.into_pyobject(py)?.into_any(),
            r.message.into_pyobject(py)?.into_any(),
            r.raw.into_pyobject(py)?.into_any(),
            r.specific.into_pyobject(py)?.into_any(),
            r.record_offset.into_pyobject(py)?.into_any(),
            r.line_number.into_pyobject(py)?.into_any(),
            r.is_plain.into_pyobject(py)?.to_owned().into_any(),
        ],
    )
}

/// Read lines of a system log, an audit log, plain text, or JSON.
#[pyfunction]
fn read_lines<'py>(
    py: Python<'py>,
    kind: &str,
    text: &str,
    first: i64,
) -> PyResult<Bound<'py, PyList>> {
    let outs = py.detach(|| {
        Some(match kind {
            "syslog" => lines::each_line(text, first, lines::syslog),
            "linux.audit" => lines::each_line(text, first, lines::audit),
            "text" => lines::each_line(text, first, lines::plain),
            "json" => json::read_lines(text, first, false),
            "linux.journal" => json::read_lines(text, first, true),
            _ => return None,
        })
    });
    to_python(
        py,
        outs.ok_or_else(|| PyValueError::new_err("unknown kind of log"))?,
    )
}

/// Read lines whose columns a `#Fields` line names.  Also returns the columns for the lines that follow.
#[pyfunction]
fn read_columns<'py>(
    py: Python<'py>,
    text: &str,
    first: i64,
    columns: Vec<String>,
    name: &str,
) -> PyResult<(Bound<'py, PyList>, Vec<String>)> {
    let (outs, columns) = py.detach(|| lines::with_columns(text, first, columns, name));
    Ok((to_python(py, outs)?, columns))
}

/// Read what is complete in a piece of a JSON list, exported Windows events, or Nmap's results, and return the rest.
#[pyfunction]
fn read_items<'py>(
    py: Python<'py>,
    kind: &str,
    text: &str,
    before: i64,
) -> PyResult<(Bound<'py, PyList>, String)> {
    let (outs, used) = py
        .detach(|| {
            Some(match kind {
                "json" => json::read_items(text, before),
                "windows.eventxml" => xml::read_events(text),
                "nmap" => xml::read_hosts(text, before),
                _ => return None,
            })
        })
        .ok_or_else(|| PyValueError::new_err("unknown kind of log"))?;
    Ok((to_python(py, outs)?, text[used..].to_string()))
}

/// Read binary login records.
#[pyfunction]
fn read_logins<'py>(
    py: Python<'py>,
    data: &[u8],
    size: usize,
    failed: bool,
    dotted: bool,
    before: i64,
) -> PyResult<Bound<'py, PyList>> {
    if !logins::SIZES.contains(&size) {
        return Err(PyValueError::new_err("unknown layout"));
    }
    let outs = py.detach(|| logins::read(data, size, failed, dotted, before));
    to_python(py, outs)
}

/// Reads a table piece by piece.
#[pyclass]
struct Table(csv::Table);

#[pymethods]
impl Table {
    #[new]
    fn new(
        delimiter: char,
        quote: char,
        double: bool,
        skip_space: bool,
        names: Vec<String>,
    ) -> Self {
        Table(csv::Table::new(delimiter, quote, double, skip_space, names))
    }

    /// Returns the rows, and whether a field was too long to go on.
    fn feed<'py>(
        &mut self,
        py: Python<'py>,
        text: &str,
        last: bool,
    ) -> PyResult<(Bound<'py, PyList>, bool)> {
        let table = &mut self.0;
        let (outs, failed) = py.detach(|| table.feed(text, last));
        Ok((to_python(py, outs)?, failed))
    }
}

/// Reads a file in the background, while the events before are stored.
#[pyclass]
struct Background(Mutex<Receiver<Vec<Out>>>);

const BATCH: usize = 2000;

/// Run `work` in a thread of its own.  It gets a function that passes events on and tells whether more are wanted.
fn in_background(work: impl FnOnce(&dyn Fn(Vec<Out>) -> bool) + Send + 'static) -> Background {
    let (send, receive) = sync_channel(4);
    std::thread::spawn(move || {
        let pass = |outs| send.send(outs).is_ok();
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&pass))).is_err() {
            pass(vec![Out::Note(
                "Reading stopped early, because the file is damaged.".into(),
            )]);
        }
    });
    Background(Mutex::new(receive))
}

#[pyfunction]
fn open_windows_log(py: Python<'_>, path: std::path::PathBuf) -> PyResult<Background> {
    let mut parser = py
        .detach(|| evtx::EvtxParser::from_path(path))
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok(in_background(move |pass| {
        let mut records = parser.records();
        loop {
            let batch: Vec<_> = records.by_ref().take(BATCH).collect();
            let read = batch
                .into_par_iter()
                .with_min_len(16)
                .map(|record| match record {
                    Ok(record) => {
                        lines::guarded(0, &record.data, || xml::windows_event(&record.data))
                    }
                    Err(error) => Out::Note(format!("Damaged record skipped: {error}")),
                });
            let outs: Vec<Out> = read.collect();
            if outs.is_empty() || !pass(outs) {
                break; // the end, or nobody wants more
            }
        }
    }))
}

#[pyfunction]
fn open_journal(py: Python<'_>, path: std::path::PathBuf) -> PyResult<Background> {
    let journal = py
        .detach(|| journal::Journal::open(std::fs::read(path).map_err(|error| error.to_string())?))
        .map_err(PyValueError::new_err)?;
    Ok(in_background(move |pass| {
        for entries in journal.entries.chunks(BATCH) {
            if !pass(journal.read(entries)) {
                return;
            }
        }
        if journal.damaged {
            pass(vec![Out::Note(
                "The journal is damaged, so its last entries may be missing.".into(),
            )]);
        }
    }))
}

#[pymethods]
impl Background {
    fn __iter__(this: PyRef<'_, Self>) -> PyRef<'_, Self> {
        this
    }

    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyList>>> {
        match py.detach(|| self.0.lock().ok()?.recv().ok()) {
            Some(outs) => to_python(py, outs).map(Some),
            None => Ok(None),
        }
    }
}

/// Finds the events that a detection rule could match.
#[pyclass]
struct Screen(screen::Screen);

/// Message, fields, source, event ID, event type, source address, and platform.
type EventParts = (
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
);

#[pymethods]
impl Screen {
    #[new]
    fn new(py: Python<'_>, rules: &str) -> PyResult<Self> {
        py.detach(|| screen::Screen::new(rules))
            .map(Screen)
            .map_err(|_| PyValueError::new_err("the rules cannot be read"))
    }

    /// For each event: None if no rule can match, True if every rule has to be tried,
    /// or a list with the numbers of the Sigma rules to try besides the built-in ones.
    ///
    /// `applies` is asked which Sigma rules are for a kind of log.
    fn check<'py>(
        &mut self,
        py: Python<'py>,
        events: Vec<EventParts>,
        applies: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyList>> {
        let this = &mut self.0;
        let looked = py.detach(|| {
            let event = |e: EventParts| screen::Event {
                message: e.0,
                fields: e.1,
                source: e.2,
                event_id: e.3,
                event_type: e.4,
                address: e.5,
                platform: e.6,
            };
            this.prepare(events.into_iter().map(event).collect())
        });
        for kind in this.missing(&looked) {
            let rules: Vec<usize> = applies.call1(kind.clone())?.extract()?;
            this.learn(kind, &rules);
        }
        let list = PyList::empty(py);
        for found in py.detach(|| this.finish(looked)) {
            match found {
                screen::Found::Nothing => list.append(py.None())?,
                screen::Found::Everything => list.append(true)?,
                screen::Found::Rules(rules) => list.append(rules)?,
            }
        }
        Ok(list)
    }
}

#[pymodule]
fn sentinel_reader(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("API", 1)?; // SENTINEL uses the module only if it knows this number
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(read_lines, m)?)?;
    m.add_function(wrap_pyfunction!(read_columns, m)?)?;
    m.add_function(wrap_pyfunction!(read_items, m)?)?;
    m.add_function(wrap_pyfunction!(read_logins, m)?)?;
    m.add_class::<Table>()?;
    m.add_class::<Screen>()?;
    m.add_function(wrap_pyfunction!(open_windows_log, m)?)?;
    m.add_function(wrap_pyfunction!(open_journal, m)?)?;
    m.add_class::<Background>()
}
