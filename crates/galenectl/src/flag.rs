//! The subset of Go's `flag` package (and the option types of
//! galenectl/flag.go) that galenectl uses, with the same syntax,
//! error messages, usage output and exit codes.

use std::process;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    /// A string, as with Go's `flag.StringVar`.
    Str,
    /// A bool, as with Go's `flag.BoolVar`.
    Bool,
    /// An int, as with Go's `flag.IntVar`.
    Int,
    /// A duration, as with Go's `flag.DurationVar`.
    Duration,
    /// An optional string (galenectl's `stringOption`).
    OptStr,
    /// An optional bool (galenectl's `boolOption`).
    OptBool,
    /// An optional duration (galenectl's `durationOption`).
    OptDuration,
}

struct Flag {
    name: &'static str,
    kind: Kind,
    def: String,
    usage: &'static str,
    value: Option<String>,
}

pub struct FlagSet {
    flags: Vec<Flag>,
    /// Usage text printed before the flag defaults.
    prefix: String,
    /// Usage text printed after the flag defaults.
    pub suffix: String,
}

#[derive(Debug, PartialEq)]
pub enum ParseError {
    Help,
    Bad(String),
}

impl FlagSet {
    pub fn new(prefix: String) -> Self {
        FlagSet {
            flags: Vec::new(),
            prefix,
            suffix: String::new(),
        }
    }

    pub fn flag(mut self, name: &'static str, kind: Kind, def: &str, usage: &'static str) -> Self {
        self.flags.push(Flag {
            name,
            kind,
            def: def.to_string(),
            usage,
            value: None,
        });
        self
    }

    /// FlagSet.Parse: returns the remaining (non-flag) arguments.
    pub fn parse(&mut self, mut args: &[String]) -> Result<Vec<String>, ParseError> {
        while let Some(s) = args.first() {
            let b = s.as_bytes();
            if b.len() < 2 || b[0] != b'-' {
                break;
            }
            let mut minuses = 1;
            if b[1] == b'-' {
                if b.len() == 2 {
                    // "--" terminates the flags
                    args = &args[1..];
                    break;
                }
                minuses = 2;
            }
            let name = &s[minuses..];
            if name.is_empty() || name.starts_with(['-', '=']) {
                return Err(ParseError::Bad(format!("bad flag syntax: {s}")));
            }
            args = &args[1..];
            let (name, value) = match name.bytes().skip(1).position(|c| c == b'=') {
                Some(i) => (&name[..i + 1], Some(&name[i + 2..])),
                None => (name, None),
            };
            let Some(f) = self.flags.iter_mut().find(|f| f.name == name) else {
                if name == "help" || name == "h" {
                    return Err(ParseError::Help);
                }
                return Err(ParseError::Bad(format!(
                    "flag provided but not defined: -{name}"
                )));
            };
            let v = if matches!(f.kind, Kind::Bool | Kind::OptBool) {
                let v = value.unwrap_or("true");
                if parse_bool(v).is_none() {
                    let err = if f.kind == Kind::Bool {
                        "parse error".to_string()
                    } else {
                        format!("strconv.ParseBool: parsing {}: invalid syntax", quote(v))
                    };
                    return Err(ParseError::Bad(format!(
                        "invalid boolean value {} for -{name}: {err}",
                        quote(v)
                    )));
                }
                v.to_string()
            } else {
                let v = match (value, args.split_first()) {
                    (Some(v), _) => v.to_string(),
                    (None, Some((v, rest))) => {
                        args = rest;
                        v.clone()
                    }
                    (None, None) => {
                        return Err(ParseError::Bad(format!("flag needs an argument: -{name}")));
                    }
                };
                let err = match f.kind {
                    Kind::Int => parse_int(&v).err().map(str::to_string),
                    Kind::Duration => parse_duration(&v).err().map(|_| "parse error".into()),
                    Kind::OptDuration => parse_duration(&v).err(),
                    Kind::Str | Kind::Bool | Kind::OptStr | Kind::OptBool => None,
                };
                if let Some(err) = err {
                    return Err(ParseError::Bad(format!(
                        "invalid value {} for flag -{name}: {err}",
                        quote(&v)
                    )));
                }
                v
            };
            f.value = Some(v);
        }
        Ok(args.to_vec())
    }

    /// Parse with flag.ExitOnError semantics: usage and exit 0 on -help,
    /// error, usage and exit 2 on a bad flag.
    pub fn parse_or_exit(&mut self, args: &[String]) -> Vec<String> {
        match self.parse(args) {
            Ok(rest) => rest,
            Err(e) => {
                if let ParseError::Bad(msg) = &e {
                    eprintln!("{msg}");
                }
                self.exit_usage(if e == ParseError::Help { 0 } else { 2 })
            }
        }
    }

    pub fn exit_usage(&self, code: i32) -> ! {
        eprint!("{}", self.usage());
        process::exit(code)
    }

    pub fn usage(&self) -> String {
        format!("{}{}{}", self.prefix, self.defaults(), self.suffix)
    }

    /// Go's `FlagSet.PrintDefaults`.
    fn defaults(&self) -> String {
        let mut flags: Vec<&Flag> = self.flags.iter().collect();
        flags.sort_by_key(|f| f.name);
        let mut out = String::new();
        for f in flags {
            let mut b = format!("  -{}", f.name);
            let (argname, usage) = unquote_usage(f);
            if !argname.is_empty() {
                b += " ";
                b += &argname;
            }
            // single-letter boolean flags get their usage on the same line
            b += if b.len() <= 4 { "\t" } else { "\n    \t" };
            b += &usage.replace('\n', "\n    \t");
            let zero = match f.kind {
                Kind::Str => "",
                Kind::Bool => "false",
                Kind::Int => "0",
                Kind::Duration => "0s",
                // option types never print their default
                Kind::OptStr | Kind::OptBool | Kind::OptDuration => &f.def,
            };
            if f.def != zero {
                if f.kind == Kind::Str {
                    b += &format!(" (default {})", quote(&f.def));
                } else {
                    b += &format!(" (default {})", f.def);
                }
            }
            out += &b;
            out += "\n";
        }
        out
    }

    fn get(&self, name: &str) -> &Flag {
        self.flags
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("unknown flag {name}"))
    }

    pub fn is_set(&self, name: &str) -> bool {
        self.get(name).value.is_some()
    }

    pub fn str(&self, name: &str) -> String {
        let f = self.get(name);
        f.value.clone().unwrap_or_else(|| f.def.clone())
    }

    pub fn bool(&self, name: &str) -> bool {
        parse_bool(&self.str(name)).unwrap_or(false)
    }

    pub fn int(&self, name: &str) -> i64 {
        parse_int(&self.str(name)).unwrap_or(0)
    }

    /// The duration flag `name`, in nanoseconds.
    pub fn duration(&self, name: &str) -> i64 {
        parse_duration(&self.str(name)).unwrap_or(0)
    }
}

/// Go's `flag.UnquoteUsage`.
fn unquote_usage(f: &Flag) -> (String, String) {
    let u = f.usage;
    if let Some(i) = u.find('`')
        && let Some(j) = u[i + 1..].find('`')
    {
        let name = &u[i + 1..i + 1 + j];
        return (
            name.to_string(),
            format!("{}{}{}", &u[..i], name, &u[i + 2 + j..]),
        );
    }
    let name = match f.kind {
        Kind::Bool | Kind::OptBool => "",
        Kind::Duration => "duration",
        Kind::Int => "int",
        Kind::Str => "string",
        Kind::OptStr | Kind::OptDuration => "value",
    };
    (name.to_string(), u.to_string())
}

// shortcut: Rust's Debug escaping differs from strconv.Quote for control
// characters (\u{1} vs \x01); upgrade if someone relies on that.
pub fn quote(s: &str) -> String {
    format!("{s:?}")
}

/// Go's `strconv.ParseBool`.
pub fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// strconv.ParseInt(s, 0, 64), with the error strings of flag.IntVar.
pub fn parse_int(s0: &str) -> Result<i64, &'static str> {
    const SYNTAX: &str = "parse error";
    const RANGE: &str = "value out of range";
    let (neg, s) = match s0.as_bytes().first() {
        Some(b'-') => (true, &s0[1..]),
        Some(b'+') => (false, &s0[1..]),
        _ => (false, s0),
    };
    let b = s.as_bytes();
    if b.is_empty() {
        return Err(SYNTAX);
    }
    let (base, digits) = match (b[0], b.get(1).map(|c| c | 0x20)) {
        (b'0', Some(p @ (b'b' | b'o' | b'x'))) if b.len() >= 3 => (
            match p {
                b'b' => 2,
                b'o' => 8,
                _ => 16,
            },
            &s[2..],
        ),
        (b'0', _) => (8, &s[1..]),
        _ => (10, s),
    };
    let mut n: u64 = 0;
    for c in digits.chars() {
        if c == '_' {
            continue;
        }
        let d = c.to_digit(base).ok_or(SYNTAX)?;
        n = n
            .checked_mul(base.into())
            .and_then(|n| n.checked_add(d.into()))
            .ok_or(RANGE)?;
    }
    if s.contains('_') && !underscore_ok(s) {
        return Err(SYNTAX);
    }
    if neg {
        if n > 1 << 63 {
            return Err(RANGE);
        }
        Ok((n as i64).wrapping_neg())
    } else {
        i64::try_from(n).map_err(|_| RANGE)
    }
}

/// strconv.underscoreOK: underscores may only separate digits.
fn underscore_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let mut saw = b'^';
    let mut i = 0;
    let mut hex = false;
    if b.len() >= 2 && b[0] == b'0' && matches!(b[1] | 0x20, b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = b[1] | 0x20 == b'x';
    }
    for &c in &b[i..] {
        if c.is_ascii_digit() || hex && (c | 0x20).is_ascii_hexdigit() {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else if saw == b'_' {
            return false;
        } else {
            saw = b'!';
        }
    }
    saw != b'_'
}

/// time.ParseDuration, in nanoseconds.
pub fn parse_duration(orig: &str) -> Result<i64, String> {
    let invalid = || format!("time: invalid duration {}", quote(orig));
    let mut s = orig.as_bytes();
    let mut neg = false;
    if let Some(&c @ (b'-' | b'+')) = s.first() {
        neg = c == b'-';
        s = &s[1..];
    }
    if s == b"0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(invalid());
    }
    let mut d: u64 = 0;
    while !s.is_empty() {
        if !(s[0] == b'.' || s[0].is_ascii_digit()) {
            return Err(invalid());
        }
        // leadingInt
        let n = s.iter().take_while(|c| c.is_ascii_digit()).count();
        let mut v: u64 = 0;
        for &c in &s[..n] {
            if v > (1 << 63) / 10 {
                return Err(invalid());
            }
            v = v * 10 + u64::from(c - b'0');
            if v > 1 << 63 {
                return Err(invalid());
            }
        }
        let pre = n > 0;
        s = &s[n..];
        // leadingFraction
        let (mut f, mut scale, mut post) = (0u64, 1f64, false);
        if s.first() == Some(&b'.') {
            s = &s[1..];
            let n = s.iter().take_while(|c| c.is_ascii_digit()).count();
            let mut overflow = false;
            for &c in &s[..n] {
                if overflow {
                    continue;
                }
                if f > ((1u64 << 63) - 1) / 10 {
                    overflow = true;
                    continue;
                }
                let y = f * 10 + u64::from(c - b'0');
                if y > 1 << 63 {
                    overflow = true;
                    continue;
                }
                f = y;
                scale *= 10.0;
            }
            post = n > 0;
            s = &s[n..];
        }
        if !pre && !post {
            return Err(invalid());
        }
        let i = s
            .iter()
            .position(|&c| c == b'.' || c.is_ascii_digit())
            .unwrap_or(s.len());
        if i == 0 {
            return Err(format!("time: missing unit in duration {}", quote(orig)));
        }
        let u = String::from_utf8_lossy(&s[..i]).into_owned();
        s = &s[i..];
        let unit: u64 = match u.as_str() {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => {
                return Err(format!(
                    "time: unknown unit {} in duration {}",
                    quote(&u),
                    quote(orig)
                ));
            }
        };
        if v > (1 << 63) / unit {
            return Err(invalid());
        }
        v *= unit;
        if f > 0 {
            v += (f as f64 * (unit as f64 / scale)) as u64;
            if v > 1 << 63 {
                return Err(invalid());
            }
        }
        d += v;
        if d > 1 << 63 {
            return Err(invalid());
        }
    }
    if neg {
        return Ok((d as i64).wrapping_neg());
    }
    i64::try_from(d).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set() -> FlagSet {
        FlagSet::new("prog [option...] cmd [option...]\n".into())
            .flag("group", Kind::Str, "", "group `name`")
            .flag("wildcard", Kind::Bool, "false", "wildcard")
            .flag("n", Kind::Int, "4096", "`number` of iterations")
            .flag("auto", Kind::OptBool, "", "auto")
            .flag("perm", Kind::OptStr, "", "permissions")
            .flag("d", Kind::Duration, "24h0m0s", "time interval")
            .flag("od", Kind::OptDuration, "", "duration")
            .flag("l", Kind::Bool, "false", "long")
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn syntax() {
        for a in [
            &["-group", "x"][..],
            &["--group", "x"],
            &["-group=x"],
            &["--group=x"],
        ] {
            let mut f = set();
            assert_eq!(f.parse(&args(a)).unwrap(), Vec::<String>::new());
            assert_eq!(f.str("group"), "x");
        }
        let mut f = set();
        let rest = f
            .parse(&args(&[
                "-wildcard",
                "-auto=false",
                "-l",
                "pat",
                "-group",
                "y",
            ]))
            .unwrap();
        assert_eq!(rest, args(&["pat", "-group", "y"]));
        assert!(f.bool("wildcard") && f.bool("l"));
        assert!(f.is_set("auto") && !f.bool("auto"));
        assert!(!f.is_set("perm") && f.str("group").is_empty());
        assert_eq!(f.int("n"), 4096);
        assert_eq!(f.duration("d"), 24 * 3600 * 1_000_000_000);

        // a boolean flag never consumes the next argument
        let mut f = set();
        assert_eq!(
            f.parse(&args(&["-wildcard", "false"])).unwrap(),
            args(&["false"])
        );
        // "--" terminates flags, "-" is an argument, last value wins
        let mut f = set();
        assert_eq!(
            f.parse(&args(&["-n", "1", "-n=0x10", "--", "-l"])).unwrap(),
            args(&["-l"])
        );
        assert_eq!(f.int("n"), 16);
        assert!(!f.bool("l"));
        let mut f = set();
        assert_eq!(f.parse(&args(&["-", "-l"])).unwrap(), args(&["-", "-l"]));
        // empty value with =
        let mut f = set();
        f.parse(&args(&["-group=", "-perm="])).unwrap();
        assert!(f.is_set("perm") && f.str("perm").is_empty());
    }

    #[test]
    fn errors() {
        let bad = |a: &[&str]| match set().parse(&args(a)) {
            Err(ParseError::Bad(m)) => m,
            r => panic!("{a:?}: {r:?}"),
        };
        assert_eq!(bad(&["-foo"]), "flag provided but not defined: -foo");
        assert_eq!(bad(&["---group"]), "bad flag syntax: ---group");
        assert_eq!(bad(&["-=x"]), "bad flag syntax: -=x");
        assert_eq!(bad(&["-group"]), "flag needs an argument: -group");
        assert_eq!(
            bad(&["-wildcard=yes"]),
            "invalid boolean value \"yes\" for -wildcard: parse error"
        );
        assert_eq!(
            bad(&["-auto=yes"]),
            "invalid boolean value \"yes\" for -auto: strconv.ParseBool: parsing \"yes\": invalid syntax"
        );
        assert_eq!(
            bad(&["-n", "x"]),
            "invalid value \"x\" for flag -n: parse error"
        );
        assert_eq!(
            bad(&["-n", "99999999999999999999"]),
            "invalid value \"99999999999999999999\" for flag -n: value out of range"
        );
        assert_eq!(
            bad(&["-d", "1"]),
            "invalid value \"1\" for flag -d: parse error"
        );
        assert_eq!(
            bad(&["-od", "1"]),
            "invalid value \"1\" for flag -od: time: missing unit in duration \"1\""
        );
        for h in ["-h", "-help", "--help", "-help=x"] {
            assert_eq!(set().parse(&args(&[h])), Err(ParseError::Help));
        }
    }

    #[test]
    fn defaults() {
        assert_eq!(
            set().usage(),
            "prog [option...] cmd [option...]
  -auto
    \tauto
  -d duration
    \ttime interval (default 24h0m0s)
  -group name
    \tgroup name
  -l\tlong
  -n number
    \tnumber of iterations (default 4096)
  -od value
    \tduration
  -perm value
    \tpermissions
  -wildcard
    \twildcard
"
        );
    }

    #[test]
    fn ints() {
        assert_eq!(parse_int("42"), Ok(42));
        assert_eq!(parse_int("-42"), Ok(-42));
        assert_eq!(parse_int("+0x1f"), Ok(31));
        assert_eq!(parse_int("010"), Ok(8));
        assert_eq!(parse_int("0o10"), Ok(8));
        assert_eq!(parse_int("0b101"), Ok(5));
        assert_eq!(parse_int("0"), Ok(0));
        assert_eq!(parse_int("1_000"), Ok(1000));
        assert_eq!(parse_int("1__0"), Err("parse error"));
        assert_eq!(parse_int("09"), Err("parse error"));
        assert_eq!(parse_int(""), Err("parse error"));
        assert_eq!(parse_int("-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(parse_int("9223372036854775808"), Err("value out of range"));
    }

    #[test]
    fn durations() {
        const S: i64 = 1_000_000_000;
        assert_eq!(parse_duration("24h"), Ok(24 * 3600 * S));
        assert_eq!(parse_duration("24h0m0s"), Ok(24 * 3600 * S));
        assert_eq!(parse_duration("1h30m"), Ok(5400 * S));
        assert_eq!(parse_duration("1.5h"), Ok(5400 * S));
        assert_eq!(parse_duration("-2m"), Ok(-120 * S));
        assert_eq!(parse_duration("300ms"), Ok(S * 3 / 10));
        assert_eq!(parse_duration("1\u{b5}s"), Ok(1000));
        assert_eq!(parse_duration(".5s"), Ok(S / 2));
        assert_eq!(parse_duration("0"), Ok(0));
        assert_eq!(
            parse_duration(""),
            Err("time: invalid duration \"\"".into())
        );
        assert_eq!(
            parse_duration(".s"),
            Err("time: invalid duration \".s\"".into())
        );
        assert_eq!(
            parse_duration("3d"),
            Err("time: unknown unit \"d\" in duration \"3d\"".into())
        );
        assert!(parse_duration("9999999999h").is_err());
    }
}
