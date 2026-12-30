//! Binary files of the systemd journal, on any system and without `journalctl`.
//!
//! The format is described at <https://systemd.io/JOURNAL_FILE_FORMAT/>.  Offsets come
//! from the file, which may be damaged or made to do harm, so every one is checked.

use crate::common::*;
use crate::json::{journal, Value};
use rayon::prelude::*;
use std::io::Read;

const COMPACT: u32 = 16;
const KNOWN: u32 = 1 | 2 | 4 | 8 | COMPACT;
const LONGEST: usize = 64 * 1024; // bytes kept of one field

pub struct Journal {
    data: Vec<u8>,
    compact: bool,
    pub entries: Vec<usize>,
    /// Whether a part of the list of entries could not be read
    pub damaged: bool,
}

impl Journal {
    pub fn open(data: Vec<u8>) -> Result<Journal, String> {
        let mut journal = Journal {
            data,
            compact: false,
            entries: Vec::new(),
            damaged: false,
        };
        if !journal.data.starts_with(b"LPKSHHRH") || journal.data.len() < 208 {
            return Err("this is not a journal file".into());
        }
        let flags = journal.u32(12).unwrap_or(0);
        if flags & !KNOWN != 0 {
            return Err("the journal has a newer format".into());
        }
        journal.compact = flags & COMPACT != 0;
        journal.list_entries();
        Ok(journal)
    }

    fn u32(&self, at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            self.data.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    }

    fn u64(&self, at: usize) -> Option<u64> {
        Some(u64::from_le_bytes(
            self.data.get(at..at.checked_add(8)?)?.try_into().ok()?,
        ))
    }

    fn offset(&self, at: usize) -> Option<usize> {
        usize::try_from(self.u64(at)?).ok()
    }

    /// The bytes of an object after its header, if it has the expected type.
    fn object(&self, at: usize, kind: u8) -> Option<(&[u8], u8)> {
        let size = self.offset(at.checked_add(8)?)?;
        if *self.data.get(at)? != kind || size < 16 {
            return None;
        }
        Some((
            self.data.get(at + 16..at.checked_add(size)?)?,
            self.data[at + 1],
        ))
    }

    /// Follow the chain of lists that holds the position of every entry.
    fn list_entries(&mut self) {
        let mut next = self.offset(176).unwrap_or(0);
        let mut last = 0;
        while next != 0 {
            // Each list lies behind the one before, so a loop is not possible
            let Some((list, _)) = self
                .object(next, 6)
                .filter(|(list, _)| next > last && list.len() >= 8)
            else {
                self.damaged = true;
                return;
            };
            let width = if self.compact { 4 } else { 8 };
            let mut found = Vec::new();
            for item in list[8..].chunks_exact(width) {
                let position = item
                    .iter()
                    .rev()
                    .fold(0u64, |sum, byte| sum << 8 | u64::from(*byte))
                    as usize;
                if position == 0 {
                    break;
                }
                found.push(position);
            }
            last = next;
            next = self.offset(next + 16).unwrap_or(0);
            self.entries.extend(found);
        }
    }

    fn payload(&self, at: usize) -> Option<Vec<u8>> {
        let (data, flags) = self.object(at, 1)?;
        let data = data.get(if self.compact { 56 } else { 48 }..)?;
        let mut out = Vec::new();
        match flags & 7 {
            0 => out.extend_from_slice(&data[..data.len().min(LONGEST)]),
            1 if data.len() <= LONGEST => {
                let mut limited = Limited(Vec::new());
                let ended =
                    lzma_rs::xz_decompress(&mut std::io::BufReader::new(data), &mut limited);
                if ended.is_err() && limited.0.len() < LONGEST {
                    return None;
                }
                out = limited.0;
            }
            2 => {
                let size = u64::from_le_bytes(data.get(..8)?.try_into().ok()?);
                if size > 64 << 20 {
                    return None;
                }
                out = lz4_flex::block::decompress(&data[8..], size as usize).ok()?;
                out.truncate(LONGEST);
            }
            4 => {
                let frame = ruzstd::decoding::StreamingDecoder::new(data).ok()?;
                frame.take(LONGEST as u64).read_to_end(&mut out).ok()?;
            }
            _ => return None,
        }
        Some(out)
    }

    fn entry(&self, at: usize) -> Option<Vec<(String, Value)>> {
        let (entry, _) = self.object(at, 3)?;
        let text = |number: Option<u64>| Value::Text(number.unwrap_or(0).to_string());
        let boot: String = entry
            .get(24..40)?
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mut fields = vec![
            ("__REALTIME_TIMESTAMP".to_string(), text(self.u64(at + 24))),
            ("__MONOTONIC_TIMESTAMP".to_string(), text(self.u64(at + 32))),
            ("_BOOT_ID".to_string(), Value::Text(boot)),
        ];
        let items = entry.get(48..)?;
        let width = if self.compact { 4 } else { 16 };
        for item in items.chunks_exact(width).take(1000) {
            let position = item[..width.min(8)]
                .iter()
                .rev()
                .fold(0u64, |sum, byte| sum << 8 | u64::from(*byte))
                as usize;
            let Some(payload) = self.payload(position) else {
                continue;
            };
            let Some(equals) = payload.iter().position(|byte| *byte == b'=') else {
                continue;
            };
            let Ok(name) = std::str::from_utf8(&payload[..equals]) else {
                continue;
            };
            let value = value(&payload[equals + 1..]);
            match fields.iter_mut().find(|(known, _)| known == name) {
                Some(_) if name == "_BOOT_ID" => {}
                Some((_, Value::List(values)))
                    if matches!(values.first(), Some(Value::Text(_) | Value::List(_))) =>
                {
                    values.push(value)
                }
                Some((_, known)) => {
                    let first = std::mem::replace(known, Value::Null);
                    *known = Value::List(vec![first, value]);
                }
                None => fields.push((name.into(), value)),
            }
        }
        Some(fields)
    }

    pub fn read(&self, entries: &[usize]) -> Vec<Out> {
        let read = entries.par_iter().with_min_len(32).map(|at| {
            let Some(fields) = self.entry(*at) else {
                return Out::Note("An entry of the journal could not be read.".into());
            };
            match journal(&fields, None) {
                Ok(out) => out,
                Err(Unsure) => Out::Raw(0, Value::Object(fields).json()),
            }
        });
        read.collect()
    }
}

/// Text stays text, and anything else becomes a list of numbers, as `journalctl` writes it.
fn value(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text)
            if !text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\t')) =>
        {
            Value::Text(text.into())
        }
        _ => Value::List(
            bytes
                .iter()
                .map(|byte| Value::Number(byte.to_string(), true))
                .collect(),
        ),
    }
}

/// Keeps the start of what is written, so that a small file cannot fill the memory.
struct Limited(Vec<u8>);

impl std::io::Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let room = LONGEST - self.0.len();
        self.0.extend_from_slice(&bytes[..bytes.len().min(room)]);
        if bytes.len() > room {
            Err(std::io::ErrorKind::FileTooLarge.into())
        } else {
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
