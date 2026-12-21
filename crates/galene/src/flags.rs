//! Galène's command-line flags, in Go `flag` syntax.

use std::ops::RangeInclusive;

pub(crate) struct Flags {
    pub(crate) http: String,
    pub(crate) static_dir: String,
    pub(crate) insecure: bool,
    pub(crate) data: String,
    pub(crate) groups: String,
    pub(crate) recordings: String,
    pub(crate) udp_range: String,
    pub(crate) relay_only: bool,
    pub(crate) turn: String,
}

/// The usage text of the program `name`.
pub(crate) fn usage(name: &str) -> String {
    format!(
        "Usage of {name}:
  -data directory        data directory (default \"./data/\")
  -groups directory      group description directory (default \"./groups/\")
  -http address          web server address (default \":8443\")
  -insecure              act as an HTTP server rather than HTTPS
  -mdns                  gather mDNS addresses (accepted for compatibility; remote mDNS is always resolved)
  -recordings directory  recordings directory (default \"./recordings/\")
  -relay-only            require use of TURN relays for all media traffic
  -static directory      web server root directory (default: the built-in pages, if any)
  -turn address          built-in TURN server address (\"\" to disable) (default \"auto\")
  -udp-range port        UDP port (multiplexing) or port1-port2 (range)"
    )
}

/// Go `flag` syntax, so Galène's command lines keep working: -name value, -name=value,
/// --name, and bare booleans.
pub(crate) fn parse(args: impl Iterator<Item = String>) -> Result<Flags, String> {
    let mut f = Flags {
        http: ":8443".into(),
        static_dir: String::new(),
        insecure: false,
        data: "./data/".into(),
        groups: "./groups/".into(),
        recordings: "./recordings/".into(),
        udp_range: String::new(),
        relay_only: false,
        turn: "auto".into(),
    };
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        let Some(flag) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
            return Err(format!("unexpected argument {arg}"));
        };
        let (name, inline) = match flag.split_once('=') {
            Some((n, v)) => (n, Some(v.to_owned())),
            None => (flag, None),
        };
        let boolean = |v: Option<String>| -> Result<bool, String> {
            match v.as_deref() {
                None | Some("true" | "1" | "t" | "T" | "TRUE" | "True") => Ok(true),
                Some("false" | "0" | "f" | "F" | "FALSE" | "False") => Ok(false),
                Some(v) => Err(format!("invalid boolean value {v:?} for -{name}")),
            }
        };
        let mut value = || {
            inline
                .clone()
                .or_else(|| args.next())
                .ok_or(format!("flag needs an argument: -{name}"))
        };
        match name {
            "http" => f.http = value()?,
            "static" => f.static_dir = value()?,
            "data" => f.data = value()?,
            "groups" => f.groups = value()?,
            "recordings" => f.recordings = value()?,
            "udp-range" => f.udp_range = value()?,
            "turn" => f.turn = value()?,
            "insecure" => f.insecure = boolean(inline)?,
            "relay-only" => f.relay_only = boolean(inline)?,
            "mdns" => {
                boolean(inline)?;
            }
            "cpuprofile" | "memprofile" | "mutexprofile" => {
                value()?;
                log::info!("-{name} is a Go profiling flag; ignored");
            }
            "h" | "help" => return Err(String::new()),
            _ => return Err(format!("flag provided but not defined: -{name}")),
        }
    }
    Ok(f)
}

/// How the server's UDP ports are chosen (`-udp-range`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UdpPorts {
    /// Any port, one per connection.
    Any,
    /// A port from this range per connection.
    Range(RangeInclusive<u16>),
    /// This port, shared by all connections: the mux.
    Mux(u16),
}

/// "port1-port2" is a range of ports, one per connection; a single port is shared by all
/// connections (the mux).
pub(crate) fn parse_udp_ports(s: &str) -> Result<UdpPorts, String> {
    if s.is_empty() {
        return Ok(UdpPorts::Any);
    }
    let Some((a, b)) = s.split_once('-') else {
        return s
            .parse::<u16>()
            .map(UdpPorts::Mux)
            .map_err(|e| format!("UDP: {e}"));
    };
    match (a.parse::<u16>(), b.parse::<u16>()) {
        (Ok(lo), Ok(hi)) if lo > 0 && lo <= hi => Ok(UdpPorts::Range(lo..=hi)),
        _ => Err("UDP range: bad range".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> impl Iterator<Item = String> {
        s.split_whitespace()
            .map(String::from)
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn go_style_flags() {
        let f = parse(args(
            "-http :9000 --insecure -turn= -data=/tmp/d -relay-only=false",
        ))
        .unwrap();
        assert_eq!(
            (
                f.http.as_str(),
                f.insecure,
                f.turn.as_str(),
                f.data.as_str(),
                f.relay_only
            ),
            (":9000", true, "", "/tmp/d", false)
        );
        assert!(parse(args("-nope")).is_err());
        assert!(parse(args("-http")).is_err());
        assert_eq!(
            parse_udp_ports("10000-20000").unwrap(),
            UdpPorts::Range(10000..=20000)
        );
        assert_eq!(parse_udp_ports("8443").unwrap(), UdpPorts::Mux(8443));
        assert_eq!(parse_udp_ports("").unwrap(), UdpPorts::Any);
        assert!(parse_udp_ports("20-10").is_err());
    }
}
