//! The binary login records of Linux: `wtmp` (logins) and `btmp` (failed logins).

use crate::common::*;
use rayon::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Where the fields are: on PCs, and on 64-bit ARM.
pub const SIZES: [usize; 2] = [384, 400];

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes.split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
}

/// Write an address like Python.  `dotted` tells how it writes an IPv4 address inside an IPv6 one, which depends on its version.
fn shown(address: IpAddr, dotted: bool) -> String {
    match address {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() && !dotted => {
            let parts = v6.segments();
            format!("::ffff:{:x}:{:x}", parts[6], parts[7])
        }
        IpAddr::V6(v6) => v6.to_string(),
        IpAddr::V4(v4) => v4.to_string(),
    }
}

fn address(host: &str, bytes: &[u8], dotted: bool) -> Option<String> {
    let (name, scope) = host
        .split_once('%')
        .map_or((host, None), |(name, scope)| (name, Some(scope)));
    match name.parse::<IpAddr>() {
        Ok(found) if scope.is_none() => return Some(shown(found, dotted)),
        Ok(found @ IpAddr::V6(_)) => {
            if let Some(scope) = scope.filter(|scope| !scope.is_empty() && !scope.contains('%')) {
                return Some(format!("{}%{scope}", shown(found, dotted)));
            }
        }
        _ => {}
    }
    let all: [u8; 16] = bytes.try_into().ok()?;
    if all.iter().all(|b| *b == 0) {
        None
    } else if all[4..].iter().all(|b| *b == 0) {
        Some(Ipv4Addr::new(all[0], all[1], all[2], all[3]).to_string())
    } else {
        Some(shown(Ipv6Addr::from(all).into(), dotted))
    }
}

pub fn read(data: &[u8], size: usize, failed: bool, dotted: bool, mut number: i64) -> Vec<Out> {
    let read: Vec<Out> = data
        .par_chunks_exact(size)
        .with_min_len(256)
        .map(|record| one(record, size, failed, dotted))
        .collect();
    let mut out = Vec::with_capacity(read.len());
    for mut one in read {
        if let Out::Row(row) = &mut one {
            number += 1;
            row.record_offset = Some(number);
            out.push(one);
        }
    }
    out
}

fn one(record: &[u8], size: usize, failed: bool, dotted: bool) -> Out {
    let int = |at: usize| i32::from_le_bytes(record[at..at + 4].try_into().unwrap_or_default());
    let kind = i16::from_le_bytes([record[0], record[1]]);
    let (process, terminal, user, host) = (
        int(4),
        text(&record[8..40]),
        text(&record[44..76]),
        text(&record[76..332]),
    );
    let (seconds, place) = if size == SIZES[0] {
        (int(340) as i64, &record[348..364])
    } else {
        (
            i64::from_le_bytes(record[344..352].try_into().unwrap_or_default()),
            &record[360..376],
        )
    };
    let ip = address(&host, place, dotted);
    let from = ip
        .clone()
        .or_else(|| filled(&host))
        .unwrap_or_else(|| "this computer".into());
    let at = if terminal.is_empty() {
        String::new()
    } else {
        format!(" on {terminal}")
    };
    let (what, message) = match kind {
        _ if failed => (
            "login_failed",
            format!(
                "Failed login for {} from {from}{at}",
                if user.is_empty() { "(empty)" } else { &user }
            ),
        ),
        7 => (
            "login",
            format!("Accepted login for {user} from {from}{at}"),
        ),
        2 => ("boot", format!("System started ({host})")),
        8 => ("logout", format!("Session on {terminal} ended")),
        _ => return Out::Nothing, // run levels and waiting terminals
    };
    let mut raw = Object::new();
    raw.number("type", kind.into());
    raw.number("pid", process.into());
    raw.add("terminal", Some(&terminal));
    raw.add("user", Some(&user));
    raw.add("host", Some(&host));
    let mut specific = Object::new();
    specific.add("terminal", Some(&terminal));
    specific.number("pid", process.into());
    Out::Row(Box::new(Row {
        timestamp: epoch(seconds as f64),
        platform: Some("linux"),
        source: Some("linux.logins".into()),
        event_type: Some(what.into()),
        source_ip: ip,
        username: filled(&user),
        message: Some(message),
        raw: raw.end(),
        specific: specific.end(),
        ..Row::default()
    }))
}
