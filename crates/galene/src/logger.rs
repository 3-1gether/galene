//! The log, written like Go's log package, without IP addresses.

use std::borrow::Cow;
use std::mem;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use jiff::ZonedDateTime;
use log::{Level, Log, Metadata, Record};
use parking_lot::Mutex;

/// `line` with every IP address replaced. Logs are kept and an address may be a person's, so none
/// is written, whatever an error text of ours or of a dependency carries.
pub(crate) fn without_addresses(line: &str) -> Cow<'_, str> {
    let part = |b: u8| b.is_ascii_hexdigit() || b == b'.' || b == b':';
    let bytes = line.as_bytes();
    let edge = |i: Option<usize>| {
        !i.and_then(|i| bytes.get(i))
            .is_some_and(|b| b.is_ascii_alphanumeric() || !b.is_ascii())
    };
    let (mut out, mut done, mut i) = (String::new(), 0, 0);
    while i < bytes.len() {
        if !part(bytes[i]) {
            i += 1;
            continue;
        }
        // A run of digits, dots and colons: the longest address in it, if any.
        let end = i + bytes[i..].iter().take_while(|&&b| part(b)).count();
        let found = (i..end)
            .flat_map(|a| (a + 2..=end.min(a + 45)).map(move |b| (a, b)))
            .filter(|&(a, b)| {
                edge(a.checked_sub(1)) && edge(Some(b)) && line[a..b].parse::<IpAddr>().is_ok()
            })
            .max_by_key(|&(a, b)| b - a);
        match found {
            Some((a, b)) => {
                out.push_str(&line[done..a]);
                out.push_str("<address>");
                (done, i) = (b, b);
            }
            None => i = end,
        }
    }
    if done == 0 {
        return line.into();
    }
    out.push_str(&line[done..]);
    out.into()
}

/// Prints the helper crates' log lines (TURN, tokens, recording) like Go's log package.
pub(crate) struct Logger;

/// The turn crate logs an error for each datagram it can't use, which whoever holds a relay can
/// send by the million: it gets a few lines a minute.
static TURN_LINES: Mutex<Quota> = Mutex::new(Quota {
    start: None,
    lines: 0,
    dropped: 0,
});

/// Lines let through in the minute from `start`, and those dropped since the last one.
struct Quota {
    start: Option<Instant>,
    lines: u32,
    dropped: u64,
}

impl Quota {
    /// Whether a line may be written at `now`, and if so how many were dropped before it.
    fn take(&mut self, now: Instant) -> Option<u64> {
        if self
            .start
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(60))
        {
            (self.start, self.lines) = (Some(now), 0);
        }
        if self.lines == 10 {
            self.dropped += 1;
            return None;
        }
        self.lines += 1;
        Some(mem::take(&mut self.dropped))
    }
}

impl Log for Logger {
    fn enabled(&self, m: &Metadata) -> bool {
        let ours = m.target().starts_with("galene") || m.target().starts_with(crate::app().name);
        m.level() <= if ours { Level::Info } else { Level::Error }
    }
    fn log(&self, r: &Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let dropped = match r.target().split("::").next() {
            Some("turn") => TURN_LINES.lock().take(Instant::now()),
            _ => Some(0),
        };
        let Some(dropped) = dropped else { return };
        let time = ZonedDateTime::now();
        let time = time.strftime("%Y/%m/%d %H:%M:%S");
        if dropped > 0 {
            eprintln!("{time} TURN: {dropped} more lines not logged");
        }
        eprintln!("{time} {}", without_addresses(&r.args().to_string()));
    }
    fn flush(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_address_reaches_the_log() {
        let masked = |s: &str| without_addresses(s).into_owned();
        assert_eq!(
            masked("listening on 203.0.113.7:8444"),
            "listening on <address>:8444"
        );
        assert_eq!(
            masked("dial [2001:db8::1]:3478: refused"),
            "dial [<address>]:3478: refused"
        );
        assert_eq!(
            masked("turn:198.51.100.2:1194?transport=tcp"),
            "turn:<address>:1194?transport=tcp"
        );
        assert_eq!(masked("from ::ffff:192.0.2.1."), "from <address>.");
        assert_eq!(masked("192.0.2.1 and fe80::1"), "<address> and <address>");
        assert_eq!(masked("udp4:192.0.2.9:80"), "udp4:<address>:80");
        // Not addresses: times, versions, Rust paths, ids.
        for s in [
            "at 22:13:05",
            "version 0.1.1",
            "std::io::Error in galene::web",
            "id a1b2c3 port 8444",
            "héllo: é::é",
            "",
        ] {
            assert!(matches!(without_addresses(s), Cow::Borrowed(_)), "{s}");
        }
    }

    #[test]
    fn few_turn_lines() {
        let mut quota = Quota {
            start: None,
            lines: 0,
            dropped: 0,
        };
        let t = Instant::now();
        assert!((0..10).all(|_| quota.take(t) == Some(0)));
        assert!((0..5).all(|_| quota.take(t + Duration::from_secs(59)).is_none()));
        assert_eq!(
            quota.take(t + Duration::from_secs(60)),
            Some(5),
            "how many were dropped, with the next one"
        );
        assert_eq!(quota.take(t + Duration::from_secs(60)), Some(0));
    }
}
