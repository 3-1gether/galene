//! The `galene` program, run by its operator in a directory of its own.

use std::fs::{self, File};
use std::net::{TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, ExitStatus, Stdio};
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use std::{env, mem, thread};

use nix::sys::signal::{self, Signal};
use nix::unistd::Pid;
use serde_json::{Value, json};
use tempfile::TempDir;

use super::http::{Method, RequestBuilder, Scheme};
use super::wait;

/// A port no test uses, below those the system gives out on its own.
///
/// # Panics
///
/// If there is none.
pub fn free_port() -> u16 {
    const FIRST: u32 = 20_000;
    const PORTS: u32 = 12_000;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    (0..PORTS)
        // Two runs of the tests at a time start apart.
        .map(|_| (FIRST + (process::id() * 97 + NEXT.fetch_add(1, Relaxed)) % PORTS) as u16)
        // Connecting rather than listening: a program started meanwhile would inherit the listener
        // for a moment, and seem to be the server.
        .find(|&port| {
            TcpStream::connect(("127.0.0.1", port)).is_err()
                && UdpSocket::bind(("::", port)).is_ok()
        })
        .expect("a free port")
}

/// The files an operator puts in place, before and while the server runs.
pub struct Files(TempDir);

impl Files {
    /// An empty directory, with the folders the server looks for by default.
    ///
    /// # Panics
    ///
    /// If it can't be made.
    #[must_use]
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for folder in ["data", "groups", "recordings", "static"] {
            fs::create_dir(dir.path().join(folder)).unwrap();
        }
        Files(dir)
    }

    /// The files for the group `meeting`, which `settings` tell more about: alice, whose password
    /// is `wonderland`, moderates it, and anybody may join under another name with the password
    /// `hello`.
    #[must_use]
    pub fn meeting(settings: Value) -> Self {
        let files = Self::new();
        let mut description = json!({
            "users": {"alice": {"password": "wonderland", "permissions": "op"}},
            "wildcard-user": {"password": "hello", "permissions": "present"},
        });
        if let (Value::Object(all), Value::Object(more)) = (&mut description, settings) {
            all.extend(more);
        }
        files.group("meeting", &description);
        files
    }

    /// Where `name` is.
    #[must_use]
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    /// Puts `contents` in the file `name`, whole at once, as an editor does.
    ///
    /// # Panics
    ///
    /// If it can't be written.
    pub fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let draft = path.with_extension("draft");
        fs::write(&draft, contents).unwrap();
        fs::rename(draft, path).unwrap();
    }

    /// Describes the group `name`.
    pub fn group(&self, name: &str, description: &Value) {
        self.write(&format!("groups/{name}.json"), description.to_string());
    }

    /// Writes `data/config.json`.
    pub fn config(&self, config: &Value) {
        self.write("data/config.json", config.to_string());
    }
}

impl Default for Files {
    fn default() -> Self {
        Self::new()
    }
}

/// A running server.
pub struct Server {
    child: Child,
    /// Its files.
    pub files: Files,
    /// The port it serves on, on 127.0.0.1.
    pub port: u16,
    scheme: Scheme,
}

impl Server {
    /// Starts the `galene` program with `files`, over plain HTTP and without a TURN server, and
    /// waits until it answers.
    #[must_use]
    pub fn start(files: Files) -> Self {
        Self::start_with(files, &["-insecure", "-turn", ""])
    }

    /// Starts the `galene` program with `files` and the flags `flags`.
    #[must_use]
    pub fn start_with(files: Files, flags: &[&str]) -> Self {
        Self::start_program(Path::new(env!("CARGO_BIN_EXE_galene")), files, flags)
    }

    /// Starts `program`, galene or an app built on it, in the directory of `files`, and waits
    /// until it answers. Its log has every signalling message, too (`GALENE_DEBUG=1`).
    ///
    /// # Panics
    ///
    /// If it doesn't.
    #[must_use]
    pub fn start_program(program: &Path, files: Files, flags: &[&str]) -> Self {
        let port = free_port();
        let mut server = Server {
            child: spawn(program, &files, port, flags),
            files,
            port,
            scheme: if flags.iter().any(|f| f.contains("-insecure")) {
                Scheme::Http
            } else {
                Scheme::Https
            },
        };
        wait::until_blocking("the server to answer", || {
            let ended = server.child.try_wait().unwrap();
            assert!(ended.is_none(), "it ended: {ended:?}\n{}", server.log());
            TcpStream::connect(("127.0.0.1", port)).ok()
        });
        server
    }

    /// The URL of `path`, which starts with a slash.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        format!("{}://localhost:{}{path}", self.scheme, self.port)
    }

    /// A request for `path`.
    pub fn request(&self, method: Method, path: &str) -> RequestBuilder {
        RequestBuilder::new().method(method).uri(self.url(path))
    }

    /// What it has logged.
    #[must_use]
    pub fn log(&self) -> String {
        fs::read_to_string(self.files.path("log")).unwrap_or_default()
    }

    /// Stops it as a service manager does (SIGTERM), and tells how it ended.
    pub fn stop(&mut self) -> ExitStatus {
        self.signal(Signal::SIGTERM)
    }

    /// Its files, once it has ended, for another one to start with.
    ///
    /// # Panics
    ///
    /// If it runs.
    #[must_use]
    pub fn into_files(mut self) -> Files {
        assert!(self.child.try_wait().unwrap().is_some(), "it still runs");
        mem::take(&mut self.files)
    }

    /// Sends it `signal`, and tells how it ended.
    ///
    /// # Panics
    ///
    /// If it doesn't end.
    pub fn signal(&mut self, signal: Signal) -> ExitStatus {
        signal::kill(Pid::from_raw(self.child.id() as i32), signal).unwrap();
        wait::until_blocking("the server to end", || self.child.try_wait().unwrap())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        let _ = signal::kill(Pid::from_raw(self.child.id() as i32), Signal::SIGTERM);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        if thread::panicking() {
            eprintln!("--- the server's log\n{}", self.log());
        }
    }
}

fn spawn(program: &Path, files: &Files, port: u16, flags: &[&str]) -> Child {
    let log = File::create(files.path("log")).unwrap();
    Command::new(program)
        .args(["-http", &format!("127.0.0.1:{port}")])
        .args(flags)
        .current_dir(files.0.path())
        .env("GALENE_DEBUG", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap()
}

/// Runs the `galene` program with `flags` until it ends on its own: how it ended, and what it
/// wrote to the terminal.
///
/// # Panics
///
/// If it can't be run.
pub fn run(flags: &[&str]) -> (ExitStatus, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_galene"))
        .args(flags)
        .current_dir(env::temp_dir())
        .output()
        .unwrap();
    (
        output.status,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}
