//! A Rust implementation of the Galène videoconference server, as a library: an [`App`] built
//! on it (2gether's `twogether`) adds its own routes, web UI and settings, and calls [`main`].
//!
//! It reads Galène's `groups/` and `data/` files, speaks Galène's WebSocket protocol and
//! admin API, and accepts Galène's command-line flags.

pub mod api;
pub mod client;
pub mod config;
#[cfg(feature = "recording")]
pub mod disk;
pub mod group;
pub mod media;
pub mod precondition;
pub mod protocol;
pub mod sdpfrag;
pub mod stats;
pub mod udpmux;
pub mod web;
#[cfg(feature = "whip")]
pub mod whip;

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use galene_ice::{Holder, IceServer};
use parking_lot::Mutex;
use serde_json::Value;
use webrtc::peer_connection::RTCIceServer;

pub struct Server {
    pub data_dir: PathBuf,
    pub groups_dir: PathBuf,
    pub recordings_dir: PathBuf,
    /// Serve the web UI from this directory instead of the built-in one.
    pub static_dir: Option<PathBuf>,
    pub insecure: bool,
    pub udp_range: Option<(u16, u16)>,
    pub ice: galene_ice::IceConfig,
    /// The ICE getters are async; sessions read this snapshot synchronously. Without the built-in
    /// TURN server, whose entry each holder gets with a credential of their own.
    ice_cache: Mutex<IceCache>,
}

#[derive(Default)]
struct IceCache {
    /// For the server's own peer connections.
    servers: Vec<IceServer>,
    /// The RTCConfiguration for browsers.
    browser: Value,
}

static SERVER: OnceLock<Server> = OnceLock::new();

/// What a program built on Galène adds to it.
pub struct App {
    /// The program's name: the usage text, and its crate's log lines are shown.
    pub name: &'static str,
    /// The built-in web UI (without -static): a file by its path.
    pub asset: fn(&str) -> Option<rust_embed::EmbeddedFile>,
    /// More HTTP routes, tried before the static files.
    pub routes: fn() -> axum::Router,
    /// Where `/` leads when the web UI has no index.html.
    pub home: Option<&'static str>,
    /// The codecs of a group whose description lists none; empty: Galène's.
    pub codecs: fn(&str) -> Vec<String>,
    /// Whether clients may join the group of this name at all; the others look as if they
    /// didn't exist. For a group that only holds accounts, or settings for its subgroups.
    pub joinable: fn(&str) -> bool,
    /// Runs once the configuration is loaded.
    pub init: fn(&Server),
}

impl Default for App {
    /// Galène alone.
    fn default() -> Self {
        App {
            name: "galene",
            asset: |_| None,
            routes: axum::Router::new,
            home: None,
            codecs: |_| vec![],
            joinable: |_| true,
            init: |_| {},
        }
    }
}

static APP: OnceLock<App> = OnceLock::new();

pub fn app() -> &'static App {
    APP.get_or_init(App::default)
}

/// Sets the app, for tests ([`main`] sets it). The first app set stays: a later call does nothing,
/// and so does a call after the first [`app`], which sets Galène alone. So a test sets it before
/// anything serves a request.
pub fn set_app(app: App) {
    let _ = APP.set(app);
}

pub fn server() -> &'static Server {
    SERVER.get().expect("server initialised in main")
}

impl Server {
    pub fn pc_config(&self, codecs: Vec<String>) -> media::PcConfig {
        media::PcConfig {
            codecs,
            ice_servers: self
                .ice_servers(Holder::Server)
                .into_iter()
                .map(|s| RTCIceServer {
                    urls: s.urls,
                    username: s.username,
                    credential: s.credential,
                })
                .collect(),
            relay_only: self.ice.relay_only(),
            udp_range: self.udp_range,
        }
    }

    /// The ICE servers for `who`: the built-in TURN server's entry carries a credential of their own.
    pub fn ice_servers(&self, who: Holder) -> Vec<IceServer> {
        let mut servers = self.ice_cache.lock().servers.clone();
        servers.extend(self.ice.turn_server().credential(who));
        servers
    }

    /// The RTCConfiguration for the client `id` of the user `username`: the built-in TURN server's
    /// credential names the user, so that a person's clients share their relays, or the client if
    /// it has no username.
    pub fn browser_ice(&self, username: &str, id: &str) -> Value {
        let who = if username.is_empty() {
            Holder::Client(id)
        } else {
            Holder::User(username)
        };
        let mut conf = self.ice_cache.lock().browser.clone();
        if let (Some(turn), Some(conf)) =
            (self.ice.turn_server().credential(who), conf.as_object_mut())
            && let Value::Array(servers) = conf.entry("iceServers").or_insert(Value::Array(vec![]))
        {
            servers.push(turn.to_json());
        }
        conf
    }

    async fn refresh_ice(&self) {
        let servers = self.ice.servers().await;
        let browser = self.ice.browser_configuration().await;
        *self.ice_cache.lock() = IceCache { servers, browser };
    }
}

struct Flags {
    http: String,
    static_dir: String,
    insecure: bool,
    data: String,
    groups: String,
    recordings: String,
    udp_range: String,
    relay_only: bool,
    turn: String,
}

const USAGE: &str = "Usage of {name}:
  -data directory        data directory (default \"./data/\")
  -groups directory      group description directory (default \"./groups/\")
  -http address          web server address (default \":8443\")
  -insecure              act as an HTTP server rather than HTTPS
  -mdns                  gather mDNS addresses (accepted for compatibility; remote mDNS is always resolved)
  -recordings directory  recordings directory (default \"./recordings/\")
  -relay-only            require use of TURN relays for all media traffic
  -static directory      web server root directory (default: the built-in web UI)
  -turn address          built-in TURN server address (\"\" to disable) (default \"auto\")
  -udp-range port        UDP port (multiplexing) or port1-port2 (range)";

/// Go `flag` syntax, so Galène's command lines keep working: -name value, -name=value,
/// --name, and bare booleans.
fn parse_flags(args: impl Iterator<Item = String>) -> Result<Flags, String> {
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

/// A range of ports, one per connection, or a single port shared by all (the mux).
type UdpRange = (Option<(u16, u16)>, Option<u16>);

/// "port1-port2" is a range of ports, one per connection; a single port is shared by all
/// connections (the mux).
fn parse_udp_range(s: &str) -> Result<UdpRange, String> {
    if s.is_empty() {
        return Ok((None, None));
    }
    let Some((a, b)) = s.split_once('-') else {
        return s
            .parse::<u16>()
            .map(|p| (None, Some(p)))
            .map_err(|e| format!("UDP: {e}"));
    };
    match (a.parse::<u16>(), b.parse::<u16>()) {
        (Ok(lo), Ok(hi)) if lo > 0 && lo <= hi => Ok((Some((lo, hi)), None)),
        _ => Err("UDP range: bad range".into()),
    }
}

/// `line` with every IP address replaced. Logs are kept and an address may be a person's, so none
/// is written, whatever an error text of ours or of a dependency carries.
fn without_addresses(line: &str) -> std::borrow::Cow<'_, str> {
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
                edge(a.checked_sub(1))
                    && edge(Some(b))
                    && line[a..b].parse::<std::net::IpAddr>().is_ok()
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
struct Logger;

/// The turn crate logs an error for each datagram it can't use, which whoever holds a relay can
/// send by the million: it gets a few lines a minute.
static TURN_LINES: Mutex<Quota> = Mutex::new(Quota {
    start: None,
    lines: 0,
    dropped: 0,
});

/// Lines let through in the minute from `start`, and those dropped since the last one.
struct Quota {
    start: Option<std::time::Instant>,
    lines: u32,
    dropped: u64,
}

impl Quota {
    /// Whether a line may be written at `now`, and if so how many were dropped before it.
    fn take(&mut self, now: std::time::Instant) -> Option<u64> {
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
        Some(std::mem::take(&mut self.dropped))
    }
}

impl log::Log for Logger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        let ours = m.target().starts_with("galene") || m.target().starts_with(app().name);
        m.level()
            <= if ours {
                log::Level::Info
            } else {
                log::Level::Error
            }
    }
    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let dropped = match r.target().split("::").next() {
            Some("turn") => TURN_LINES.lock().take(std::time::Instant::now()),
            _ => Some(0),
        };
        let Some(dropped) = dropped else { return };
        let time = jiff::ZonedDateTime::now();
        let time = time.strftime("%Y/%m/%d %H:%M:%S");
        if dropped > 0 {
            eprintln!("{time} TURN: {dropped} more lines not logged");
        }
        eprintln!("{time} {}", without_addresses(&r.args().to_string()));
    }
    fn flush(&self) {}
}

/// Runs the server: parses the command line, serves until SIGINT or SIGTERM.
pub fn main(app: App) {
    set_app(app);
    // Some glibcs (Ubuntu's 2.43) ask for transparent huge pages for every malloc arena, so each
    // thread's first allocation pins 2 MiB: 10 of an idle server's 12 MiB of heap on a Pi.
    // Done before the runtime starts its worker threads, which create those arenas.
    #[cfg(target_os = "linux")]
    let _ = nix::sys::prctl::set_thp_disable(true);
    // The limit on open files, often 1024, raised as far as this process may: a call takes
    // dozens, and a server out of them can't answer anyone.
    #[cfg(target_os = "linux")]
    {
        use nix::sys::resource::{Resource, getrlimit, setrlimit};
        if let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE)
            && soft < hard
        {
            let _ = setrlimit(Resource::RLIMIT_NOFILE, hard, hard);
        }
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(run());
}

async fn run() {
    let _ = log::set_logger(&Logger).map(|()| log::set_max_level(log::LevelFilter::Info));
    galene_config::throttle::enable(true);
    #[allow(
        deprecated,
        reason = "the non-deprecated provider needs aws-lc; ring keeps the build C-free"
    )]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let flags = match parse_flags(std::env::args().skip(1)) {
        Ok(f) => f,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("{}", without_addresses(&e));
            }
            eprintln!("{}", USAGE.replace("{name}", app().name));
            std::process::exit(2);
        }
    };
    let (udp_range, mux_port) = parse_udp_range(&flags.udp_range).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    if let Some(port) = mux_port
        && let Err(e) = udpmux::start(port).await
    {
        eprintln!("UDP: {e}");
        std::process::exit(1);
    }

    let data_dir = PathBuf::from(&flags.data);
    let ice = galene_ice::IceConfig::new(&data_dir, &flags.turn, flags.relay_only);
    let srv = Server {
        groups_dir: PathBuf::from(&flags.groups),
        recordings_dir: PathBuf::from(&flags.recordings),
        static_dir: (!flags.static_dir.is_empty()).then(|| PathBuf::from(&flags.static_dir)),
        insecure: flags.insecure,
        udp_range,
        ice,
        ice_cache: Mutex::default(),
        data_dir,
    };
    if SERVER.set(srv).is_err() {
        unreachable!("main runs once");
    }
    config::init(&server().groups_dir, &server().data_dir);
    (app().init)(server());

    // Starts the built-in TURN server if required.
    server().ice.update().await;
    server().refresh_ice().await;
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            server().refresh_ice().await;
        }
    });
    tokio::task::spawn_blocking(group::update);
    tokio::spawn(async {
        let mut tick = tokio::time::interval(Duration::from_secs(15 * 60));
        tick.tick().await;
        loop {
            tick.tick().await;
            let _ = tokio::task::spawn_blocking(|| {
                group::update();
                config::expire_tokens();
            })
            .await;
        }
    });
    tokio::spawn(async {
        loop {
            relay_test().await;
            tokio::time::sleep(Duration::from_secs(12 * 3600)).await;
        }
    });

    let serving = web::serve(&flags.http);
    tokio::select! {
        r = serving => if let Err(e) = r {
            log::info!("Server: {e}");
            std::process::exit(1);
        },
        _ = shutdown_signal() => {
            group::shutdown("server is shutting down");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    let _ = server().ice.turn_server().stop().await;
}

async fn relay_test() {
    let start = std::time::Instant::now();
    match server().ice.relay_test(Duration::from_secs(20)).await {
        Ok(rtt) => log::info!(
            "Relay test successful in {:?}, RTT = {rtt:?}",
            start.elapsed()
        ),
        Err(e) => {
            log::info!("Relay test failed: {e}");
            log::info!("Perhaps you didn't configure a TURN server?");
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = ctrl_c => {}
        _ = term.recv() => {}
    }
}

/// Go runs a package's tests one after the other; tests that touch the server's globals
/// (group registry, configuration directories) take this lock to do the same: async tests
/// with `SERIAL.lock().await`, others with serial_test(). Also for an app's tests (feature
/// `test-support`).
#[cfg(any(test, feature = "test-support"))]
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(any(test, feature = "test-support"))]
pub fn serial_test() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.blocking_lock()
}

/// The server for in-process tests (Galène's tests call Serve once): serves `static_dir`,
/// no TURN server. Later calls keep the first server.
#[cfg(any(test, feature = "test-support"))]
pub fn init_test_server(insecure: bool, static_dir: &std::path::Path) {
    galene_config::throttle::reset(); // each test from no failed passwords
    SERVER.get_or_init(|| Server {
        data_dir: static_dir.into(),
        groups_dir: static_dir.into(),
        recordings_dir: static_dir.into(),
        static_dir: Some(static_dir.into()),
        insecure,
        udp_range: None,
        ice: galene_ice::IceConfig::new(static_dir, "", false),
        ice_cache: Mutex::default(),
    });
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
            assert!(
                matches!(without_addresses(s), std::borrow::Cow::Borrowed(_)),
                "{s}"
            );
        }
    }

    #[test]
    fn few_turn_lines() {
        let mut quota = Quota {
            start: None,
            lines: 0,
            dropped: 0,
        };
        let t = std::time::Instant::now();
        assert!((0..10).all(|_| quota.take(t) == Some(0)));
        assert!((0..5).all(|_| quota.take(t + Duration::from_secs(59)).is_none()));
        assert_eq!(
            quota.take(t + Duration::from_secs(60)),
            Some(5),
            "how many were dropped, with the next one"
        );
        assert_eq!(quota.take(t + Duration::from_secs(60)), Some(0));
    }

    /// Each client gets the built-in TURN server with a credential of its own, that names its
    /// user, or itself without one; the server's own connections get another; the file's servers
    /// come first, as they are.
    #[tokio::test(flavor = "multi_thread")]
    async fn each_client_gets_a_turn_credential_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("ice-servers.json"),
            r#"[{"urls": ["stun:stun.example.org"]}]"#,
        )
        .unwrap();
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let srv = Server {
            data_dir: dir.path().into(),
            groups_dir: dir.path().into(),
            recordings_dir: dir.path().into(),
            static_dir: None,
            insecure: true,
            udp_range: None,
            ice: galene_ice::IceConfig::new(dir.path(), &format!("127.0.0.1:{port}"), true),
            ice_cache: Mutex::default(),
        };
        srv.ice.update().await;
        srv.refresh_ice().await;
        let stun =
            serde_json::json!({"credentialType": "password", "urls": ["stun:stun.example.org"]});
        let tag = |user: &str| user.split_once(':').unwrap().1.to_owned();
        let turn = |username, id| {
            let conf = srv.browser_ice(username, id);
            assert_eq!(conf["iceTransportPolicy"], "relay");
            let servers = conf["iceServers"].as_array().unwrap().clone();
            assert_eq!((servers.len(), &servers[0]), (2, &stun));
            assert_eq!(servers[1]["urls"][0], format!("turn:127.0.0.1:{port}"));
            tag(servers[1]["username"].as_str().unwrap())
        };
        let (alice, again, bob, anonymous) = (
            turn("alice", "c1"),
            turn("alice", "c2"),
            turn("bob", "c1"),
            turn("", "c1"),
        );
        assert_eq!(alice, again, "the user's, whichever client");
        assert!(alice != bob && alice != anonymous && bob != anonymous);
        assert_ne!(
            turn("", "c1"),
            turn("", "c2"),
            "a client's own, without a username"
        );
        let own = srv.pc_config(vec![]).ice_servers;
        assert_eq!(own.len(), 2);
        assert_eq!(own[0].urls, ["stun:stun.example.org"]);
        assert!(
            ![&alice, &bob, &anonymous].contains(&&tag(&own[1].username)),
            "the server's own"
        );
        let whip = srv.ice_servers(Holder::Client("w1"));
        assert_eq!(tag(&whip[1].username), turn("", "w1"));
        srv.ice.turn_server().stop().await.unwrap();
        assert_eq!(
            srv.browser_ice("alice", "c1")["iceServers"]
                .as_array()
                .unwrap()
                .len(),
            1,
            "stopped: none"
        );
    }

    #[test]
    fn go_style_flags() {
        let f = parse_flags(args(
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
        assert!(parse_flags(args("-nope")).is_err());
        assert!(parse_flags(args("-http")).is_err());
        assert_eq!(
            parse_udp_range("10000-20000").unwrap(),
            (Some((10000, 20000)), None)
        );
        assert_eq!(parse_udp_range("8443").unwrap(), (None, Some(8443)));
        assert!(parse_udp_range("20-10").is_err());
    }
}
