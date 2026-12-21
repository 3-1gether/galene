//! Runs the galenectl binary against a mock Galène API server and checks
//! the requests it sends, its output and its exit codes.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::{Value, json};

#[derive(Debug)]
struct Req {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.0 == name)
            .map(|h| h.1.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

type Resp = (u16, &'static [(&'static str, &'static str)], &'static str);

/// A one-request-per-connection HTTP server answering with `responses`
/// in order and recording the requests.
fn serve(responses: Vec<Resp>) -> (String, Arc<Mutex<Vec<Req>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let log = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    std::thread::spawn(move || {
        let mut responses = responses.into_iter();
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut r = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap().to_string();
            let path = parts.next().unwrap().to_string();
            let mut headers = Vec::new();
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let Some((k, v)) = h.trim_end().split_once(':') else {
                    break;
                };
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
            let len = headers
                .iter()
                .find(|h| h.0 == "content-length")
                .map_or(0, |h| h.1.parse().unwrap());
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            log2.lock().push(Req {
                method,
                path,
                headers,
                body,
            });

            let (status, hdrs, body) = responses.next().unwrap_or((500, &[], ""));
            let mut out = format!(
                "HTTP/1.1 {status} Whatever\r\nconnection: close\r\ncontent-length: {}\r\n",
                body.len()
            );
            for (k, v) in hdrs {
                out += &format!("{k}: {v}\r\n");
            }
            out += "\r\n";
            out += body;
            let _ = stream.write_all(out.as_bytes());
        }
    });
    (base, log)
}

fn tmpdir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs galenectl in `dir`, which is also its user configuration directory.
fn run_in(dir: &Path, args: &[&str], stdin: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_galenectl"));
    c.args(args)
        .current_dir(dir)
        .env("XDG_CONFIG_HOME", dir)
        .env("HOME", dir);
    for v in [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ] {
        c.env_remove(v);
    }
    c.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

fn run(args: &[&str], stdin: &str) -> Output {
    run_in(&tmpdir(), args, stdin)
}

/// Runs a command against a mock server with basic authentication.
fn api(responses: Vec<Resp>, args: &[&str], stdin: &str) -> (Output, Vec<Req>) {
    let (base, log) = serve(responses);
    let mut a = vec![
        "-server",
        &base,
        "-admin-username",
        "admin",
        "-admin-password",
        "pw",
    ];
    a.extend(args);
    let out = run(&a, stdin);
    let reqs = std::mem::take(&mut *log.lock());
    (out, reqs)
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

const BASIC: &str = "Basic YWRtaW46cHc="; // admin:pw
const ETAG: &[(&str, &str)] = &[("etag", "\"e1\""), ("content-type", "application/json")];

fn expires_in(v: &Value, secs: i64) {
    let t: jiff::Timestamp = v.as_str().unwrap().parse().unwrap();
    let delta = t.as_second() - jiff::Timestamp::now().as_second() - secs;
    assert!(delta.abs() < 30, "{v} not {secs}s from now");
}

#[test]
fn usage() {
    let bin = env!("CARGO_BIN_EXE_galenectl");
    // one directory, so that the default -config in the usage stays the same
    let dir = tmpdir();
    let run = |args: &[&str], stdin: &str| run_in(&dir, args, stdin);
    let o = run(&["-help"], "");
    assert_eq!(code(&o), 0);
    let e = stderr(&o);
    assert!(e.starts_with(&format!(
        "{bin} [option...] command [option...] [args...]\n  -admin-password password\n    \tadministrator password\n"
    )));
    assert!(e.contains("  -insecure\n    \tdon't check server certificates\n  -server url\n"));
    assert!(e.contains(
        "\n\n  create-group       create a group\n  create-token       request a token\n"
    ));
    assert!(e.ends_with(&format!(
        "  update-user        change a user's permissions\n\nSee \"{bin} command -help\" for information on individual commands.\n"
    )));
    assert_eq!(stdout(&o), "");

    let o = run(&[], "");
    assert_eq!((code(&o), stderr(&o)), (1, e.clone()));
    let o = run(&["no-such-command"], "");
    assert_eq!((code(&o), stderr(&o)), (1, e.clone()));
    let o = run(&["-foo", "list-groups"], "");
    assert_eq!(
        (code(&o), stderr(&o)),
        (2, format!("flag provided but not defined: -foo\n{e}"))
    );

    let sub = format!(
        "{bin} [option...] create-group [option...]
  -auto-subgroups
    \tcreate subgroups automatically
  -group name
    \tgroup name
  -json
    \tread JSON template from standard input
  -unrestricted-tokens
    \tallow ordinary users to create tokens
"
    );
    for h in ["-help", "-h", "--help"] {
        let o = run(&["create-group", h], "");
        assert_eq!((code(&o), stderr(&o)), (0, sub.clone()));
    }
    // stray arguments, missing and malformed options
    let o = run(&["create-group", "-group", "g", "extra"], "");
    assert_eq!((code(&o), stderr(&o)), (1, sub.clone()));
    let o = run(&["create-group", "-group"], "");
    assert_eq!(
        (code(&o), stderr(&o)),
        (2, format!("flag needs an argument: -group\n{sub}"))
    );
    let o = run(&["create-group", "-json=maybe"], "");
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).starts_with("invalid boolean value \"maybe\" for -json: parse error\n"));
    let o = run(&["create-group"], "");
    assert_eq!(
        (code(&o), stderr(&o)),
        (1, "Option \"-group\" is required\n".into())
    );
    // a boolean flag doesn't take a separate value
    let o = run(&["delete-user", "-group", "g", "-wildcard", "false"], "");
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).starts_with(&format!("{bin} [option...] delete-user [option...]\n")));
    let o = run(
        &["delete-user", "-group", "g", "-user", "u", "-wildcard"],
        "",
    );
    assert_eq!(
        (code(&o), stderr(&o)),
        (
            1,
            "Exactly one of \"-user\" and \"-wildcard\" is required\n".into()
        )
    );
    // log.Fatal style
    let o = run(&["show-group"], "");
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).ends_with(" Option \"-group\" is required.\n"));
    let o = run(&["update-token", "-group", "g"], "");
    assert_eq!(
        (code(&o), stderr(&o)),
        (1, "Options \"-group\" and \"-token\" are required\n".into())
    );
    let o = run(
        &[
            "create-user",
            "-group",
            "g",
            "-user",
            "u",
            "-permissions",
            "[x",
        ],
        "",
    );
    assert_eq!(
        (code(&o), stderr(&o)),
        (1, "Could not parse \"-permissions\"\n".into())
    );
}

#[test]
fn create_group() {
    let (o, reqs) = api(
        vec![(201, &[], "")],
        &[
            "create-group",
            "--group=city-watch",
            "-unrestricted-tokens",
            "-json",
        ],
        r#"{"public": true, "unrestricted-tokens": false, "auto-subgroups": true}"#,
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let [r] = &reqs[..] else { panic!("{reqs:?}") };
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("PUT", "/galene-api/v0/.groups/city-watch")
    );
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(r.header("if-none-match"), Some("*"));
    assert_eq!(r.header("if-match"), None);
    assert_eq!(r.header("authorization"), Some(BASIC));
    assert_eq!(
        r.body,
        r#"{"auto-subgroups":true,"public":true,"unrestricted-tokens":true}"#
    );

    let (o, reqs) = api(
        vec![(412, &[], "")],
        &["create-group", "-group", "g", "-auto-subgroups=false"],
        "",
    );
    assert_eq!(code(&o), 1);
    assert!(
        stderr(&o).ends_with(" Create group: HTTP error: 412 Precondition Failed\n"),
        "{}",
        stderr(&o)
    );
    assert_eq!(reqs[0].body, r#"{"auto-subgroups":false}"#);
}

#[test]
fn update_group() {
    let (o, reqs) = api(
        vec![
            (
                200,
                ETAG,
                r#"{"public":true,"redirect":"x","auto-subgroups":true}"#,
            ),
            (204, &[], ""),
        ],
        &["update-group", "-group", "g", "-json", "-auto-subgroups=0"],
        r#"{"redirect": null, "description": "d", "auto-subgroups": true}"#,
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let [get, put] = &reqs[..] else {
        panic!("{reqs:?}")
    };
    assert_eq!(
        (get.method.as_str(), get.path.as_str()),
        ("GET", "/galene-api/v0/.groups/g")
    );
    assert_eq!(get.header("authorization"), Some(BASIC));
    assert_eq!(
        (put.method.as_str(), put.path.as_str()),
        ("PUT", "/galene-api/v0/.groups/g")
    );
    assert_eq!(put.header("if-match"), Some("\"e1\""));
    assert_eq!(put.header("if-none-match"), None);
    assert_eq!(put.header("content-type"), Some("application/json"));
    assert_eq!(
        put.json(),
        json!({"auto-subgroups": false, "description": "d", "public": true})
    );

    // without -json, standard input is ignored
    let (_, reqs) = api(
        vec![(200, ETAG, r#"{"public":true}"#), (204, &[], "")],
        &["update-group", "-group", "g"],
        "{",
    );
    assert_eq!(reqs[1].json(), json!({"public": true}));

    let (o, reqs) = api(vec![(200, &[], "{}")], &["update-group", "-group", "g"], "");
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).ends_with(" Update group: missing ETag\n"));
    assert_eq!(reqs.len(), 1);

    let (o, _) = api(
        vec![(200, ETAG, "{}"), (412, &[], "")],
        &["update-group", "-group", "g"],
        "",
    );
    assert!(stderr(&o).ends_with(" Update group: HTTP error: 412 Precondition Failed\n"));

    let (o, _) = api(vec![(404, &[], "")], &["update-group", "-group", "g"], "");
    assert!(stderr(&o).ends_with(" Update group: HTTP error: 404 Not Found\n"));
}

#[test]
fn delete_group() {
    let (o, reqs) = api(
        vec![(204, &[], "")],
        &["delete-group", "-group", "a b/c"],
        "",
    );
    assert_eq!(code(&o), 0);
    assert_eq!(
        (reqs[0].method.as_str(), reqs[0].path.as_str()),
        ("DELETE", "/galene-api/v0/.groups/a%20b/c")
    );
    assert_eq!(reqs[0].header("content-type"), None);

    let o = run(
        &[
            "-server",
            "http://127.0.0.1:1",
            "delete-group",
            "-group",
            "g",
        ],
        "",
    );
    assert_eq!(code(&o), 1);
    assert!(
        stderr(&o)
            .contains(" Delete group: Delete \"http://127.0.0.1:1/galene-api/v0/.groups/g\": ")
    );
}

#[test]
fn users() {
    let (o, reqs) = api(
        vec![(201, &[], "")],
        &[
            "create-user",
            "-group",
            "g",
            "-user",
            "vimes",
            "-permissions",
            "op",
        ],
        "",
    );
    assert_eq!(code(&o), 0);
    assert_eq!(
        (reqs[0].method.as_str(), reqs[0].path.as_str()),
        ("PUT", "/galene-api/v0/.groups/g/.users/vimes")
    );
    assert_eq!(reqs[0].header("if-none-match"), Some("*"));
    assert_eq!(reqs[0].body, r#"{"permissions":"op"}"#);

    // template permissions are kept, otherwise default to "present"
    let (_, reqs) = api(
        vec![(201, &[], "")],
        &["create-user", "-group", "g", "-wildcard", "-json"],
        r#"{"permissions":"observe"}"#,
    );
    assert_eq!(reqs[0].path, "/galene-api/v0/.groups/g/.wildcard-user");
    assert_eq!(reqs[0].body, r#"{"permissions":"observe"}"#);
    let (_, reqs) = api(
        vec![(201, &[], "")],
        &["create-user", "-group", "g", "-wildcard"],
        "",
    );
    assert_eq!(reqs[0].body, r#"{"permissions":"present"}"#);

    let (o, reqs) = api(
        vec![
            (200, ETAG, r#"{"password":"x","permissions":"op"}"#),
            (204, &[], ""),
        ],
        &[
            "update-user",
            "-group",
            "g",
            "-user",
            "vimes",
            "-permissions",
            r#"["message", "present"]"#,
        ],
        "",
    );
    assert_eq!(code(&o), 0);
    assert_eq!(reqs[1].path, "/galene-api/v0/.groups/g/.users/vimes");
    assert_eq!(reqs[1].header("if-match"), Some("\"e1\""));
    assert_eq!(
        reqs[1].json(),
        json!({"password": "x", "permissions": ["message", "present"]})
    );

    let (o, reqs) = api(
        vec![(204, &[], "")],
        &["delete-user", "-group", "g", "-wildcard"],
        "",
    );
    assert_eq!(code(&o), 0);
    assert_eq!(
        (reqs[0].method.as_str(), reqs[0].path.as_str()),
        ("DELETE", "/galene-api/v0/.groups/g/.wildcard-user")
    );
}

#[test]
fn passwords() {
    let (base, log) = serve(vec![(204, &[], "")]);
    let o = run(
        &[
            "-server",
            &base,
            "-admin-token",
            "tok",
            "set-password",
            "-group",
            "g",
            "-user",
            "vimes",
            "-type",
            "pbkdf2",
            "-password",
            "secret",
        ],
        "",
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let r = &log.lock()[0];
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("PUT", "/galene-api/v0/.groups/g/.users/vimes/.password")
    );
    assert_eq!(r.header("authorization"), Some("Bearer tok"));
    assert_eq!(r.header("if-none-match"), None);
    let pw = r.json();
    assert_eq!(
        (
            pw["type"].as_str(),
            pw["hash"].as_str(),
            pw["iterations"].as_i64()
        ),
        (Some("pbkdf2"), Some("sha-256"), Some(4096))
    );
    assert!(
        r.body
            .starts_with(r#"{"type":"pbkdf2","hash":"sha-256","key":""#)
    );
    check_pbkdf2(&pw, "secret");

    let (o, reqs) = api(
        vec![(204, &[], "")],
        &[
            "set-password",
            "-group",
            "g",
            "-wildcard",
            "-type",
            "wildcard",
        ],
        "",
    );
    assert_eq!(code(&o), 0);
    assert_eq!(
        reqs[0].path,
        "/galene-api/v0/.groups/g/.wildcard-user/.password"
    );
    assert_eq!(reqs[0].body, r#"{"type":"wildcard"}"#);

    let (o, reqs) = api(
        vec![(204, &[], "")],
        &["delete-password", "-group", "g", "-user", "vimes"],
        "",
    );
    assert_eq!(code(&o), 0);
    assert_eq!(
        (reqs[0].method.as_str(), reqs[0].path.as_str()),
        ("DELETE", "/galene-api/v0/.groups/g/.users/vimes/.password")
    );
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn check_pbkdf2(pw: &Value, password: &str) {
    let key = unhex(pw["key"].as_str().unwrap());
    let mut theirs = vec![0; key.len()];
    let salt = unhex(pw["salt"].as_str().unwrap());
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(
        password.as_bytes(),
        &salt,
        pw["iterations"].as_u64().unwrap() as u32,
        &mut theirs,
    );
    assert_eq!(key, theirs);
}

#[test]
fn tokens() {
    let (o, reqs) = api(
        vec![(201, &[("location", "tok1")], "")],
        &[
            "create-token",
            "-group",
            "g",
            "-user",
            "vimes",
            "-permissions",
            "op",
            "-duration",
            "1h",
            "-include-subgroups",
        ],
        "",
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(stdout(&o), "tok1\n");
    let r = &reqs[0];
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("POST", "/galene-api/v0/.groups/g/.tokens/")
    );
    assert_eq!(r.header("content-type"), Some("application/json"));
    let t = r.json();
    assert_eq!(
        t["permissions"],
        json!(["op", "present", "message", "caption", "token"])
    );
    assert_eq!(
        (&t["username"], &t["includeSubgroups"]),
        (&json!("vimes"), &json!(true))
    );
    expires_in(&t["expires"], 3600);
    assert_eq!(t.as_object().unwrap().len(), 4);

    // defaults
    let (_, reqs) = api(
        vec![(201, &[("location", "t")], "")],
        &["create-token", "-group", "g"],
        "",
    );
    let t = reqs[0].json();
    assert_eq!(t["permissions"], json!(["present", "message"]));
    expires_in(&t["expires"], 24 * 3600);
    assert_eq!(t.as_object().unwrap().len(), 2);

    let old = r#"{"token":"tok1","group":"g","permissions":["present"],"expires":"2030-01-01T00:00:00Z"}"#;
    let (o, reqs) = api(
        vec![(200, ETAG, old), (204, &[], "")],
        &[
            "update-token",
            "-group",
            "g",
            "-token",
            "tok1",
            "-permissions",
            "message",
            "-duration",
            "2h",
        ],
        "",
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let [get, put] = &reqs[..] else { panic!() };
    assert_eq!(
        (get.method.as_str(), get.path.as_str()),
        ("GET", "/galene-api/v0/.groups/g/.tokens/tok1")
    );
    assert_eq!(
        (put.method.as_str(), put.header("if-match")),
        ("PUT", Some("\"e1\""))
    );
    let t = put.json();
    assert_eq!(
        (&t["token"], &t["group"], &t["permissions"]),
        (&json!("tok1"), &json!("g"), &json!(["message"]))
    );
    expires_in(&t["expires"], 7200);

    let (o, reqs) = api(
        vec![(200, ETAG, old), (204, &[], "")],
        &["revoke-token", "-group", "g", "-token", "tok1"],
        "",
    );
    assert_eq!(code(&o), 0);
    let t = reqs[1].json();
    expires_in(&t["expires"], -60);
    assert_eq!(t["permissions"], json!(["present"]));

    let (o, reqs) = api(
        vec![(204, &[], "")],
        &["delete-token", "-group", "g", "-token", "tok1"],
        "",
    );
    assert_eq!(code(&o), 0);
    assert_eq!(
        (reqs[0].method.as_str(), reqs[0].path.as_str()),
        ("DELETE", "/galene-api/v0/.groups/g/.tokens/tok1")
    );
}

#[test]
fn listing() {
    let (o, reqs) = api(
        vec![(200, &[], r#"["b","c","a","x"]"#)],
        &["list-groups", "[ab]*", "x"],
        "",
    );
    assert_eq!(code(&o), 0);
    assert_eq!(reqs[0].path, "/galene-api/v0/.groups/");
    assert_eq!(stdout(&o), "a\nb\nx\n");

    let (o, _) = api(vec![(200, &[], r#"["a"]"#)], &["list-groups", "["], "");
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).ends_with(" Match: syntax error in pattern\n"));

    let (o, reqs) = api(
        vec![
            (200, &[], r#"["vimes","carrot","nobby"]"#),
            (200, &[], r#"{"permissions":"op"}"#),
            (404, &[], ""),
            (200, &[], r#"{"permissions":["message","present"]}"#),
        ],
        &["list-users", "-group", "g", "-l"],
        "",
    );
    assert_eq!(code(&o), 0);
    let paths: Vec<_> = reqs.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/galene-api/v0/.groups/g/.users/",
            "/galene-api/v0/.groups/g/.users/carrot",
            "/galene-api/v0/.groups/g/.users/nobby",
            "/galene-api/v0/.groups/g/.users/vimes"
        ]
    );
    assert_eq!(
        stdout(&o),
        "carrot       op\nnobby        (ERROR=HTTP error: 404 Not Found)\nvimes        [mp]\n"
    );

    let (o, reqs) = api(
        vec![
            (200, &[], r#"["t3","t2","t1"]"#),
            (
                200,
                &[],
                r#"{"token":"t1","username":"bob","permissions":["present","message"],"includeSubgroups":true,"expires":"2999-01-02T03:04:05+01:00"}"#,
            ),
            (
                200,
                &[],
                r#"{"token":"t2","permissions":[],"expires":"2000-01-01T00:00:00Z"}"#,
            ),
            (200, &[], r#"{"token":"t3","permissions":["op"]}"#),
        ],
        &["list-tokens", "-group", "g", "-l"],
        "",
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(reqs[0].path, "/galene-api/v0/.groups/g/.tokens/");
    assert_eq!(reqs[1].path, "/galene-api/v0/.groups/g/.tokens/t1");
    assert_eq!(
        stdout(&o),
        "t1          bob                  Hmp  2999-01-02 03:04:05 \n\
         t2                                    (expired)           \n\
         t3                               o    (no expiration date)\n"
    );

    let (o, _) = api(
        vec![(200, &[], r#"["t2","t1"]"#)],
        &["list-tokens", "-group", "g"],
        "",
    );
    assert_eq!(stdout(&o), "t1\nt2\n");
}

#[test]
fn show_group() {
    let (o, reqs) = api(
        vec![(
            200,
            &[],
            r#"{"public":true,"description":"a<b","presenter":[{"username":"x"}],"codecs":[]}"#,
        )],
        &["show-group", "-group", "g"],
        "",
    );
    assert_eq!(code(&o), 0);
    assert_eq!(reqs[0].path, "/galene-api/v0/.groups/g");
    assert_eq!(
        stdout(&o),
        "{\n    \"codecs\": [],\n    \"description\": \"a\\u003cb\",\n    \"presenter\": [\n        {\n            \"username\": \"x\"\n        }\n    ],\n    \"public\": true\n}\n"
    );
}

#[test]
fn config_file() {
    let (base, log) = serve(vec![(204, &[], "")]);
    let dir = tmpdir();
    std::fs::create_dir_all(dir.join("galene")).unwrap();
    let conf = json!({"server": base, "admin-username": "admin", "admin-token": "tok"});
    std::fs::write(dir.join("galene/galenectl.json"), conf.to_string()).unwrap();
    let o = run_in(&dir, &["delete-group", "-group", "g"], "");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    // the token takes precedence over the username
    assert_eq!(
        log.lock()[0].header("authorization"),
        Some("Bearer tok")
    );

    std::fs::write(dir.join("other.json"), r#"{"server": "x", "bogus": 1}"#).unwrap();
    let o = run_in(&dir, &["-config", "other.json", "list-groups"], "");
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains(" Failed to read configuration file: "));
}

#[test]
fn hash_password() {
    let o = run(
        &[
            "hash-password",
            "-type",
            "pbkdf2",
            "-password",
            "secret",
            "-iterations",
            "10",
            "-salt",
            "4",
        ],
        "",
    );
    assert_eq!(code(&o), 0);
    let out = stdout(&o);
    assert!(out.ends_with("}\n") && out.lines().count() == 1);
    let pw: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(pw["salt"].as_str().unwrap().len(), 8);
    check_pbkdf2(&pw, "secret");

    let o = run(&["hash-password", "-password", "secret", "-cost", "4"], "");
    let pw: Value = serde_json::from_str(&stdout(&o)).unwrap();
    let key = pw["key"].as_str().unwrap();
    assert!(key.starts_with("$2a$04$"));
    assert!(bcrypt::verify("secret", key).unwrap());
    assert_eq!(pw.as_object().unwrap().len(), 2);

    let o = run(&["hash-password", "-type", "wildcard"], "");
    assert_eq!(stdout(&o), "{\"type\":\"wildcard\"}\n");
    let o = run(&["hash-password", "-type", "md5", "-password", "x"], "");
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).ends_with(" Make password: unknown password type\n"));
}

#[test]
fn initial_setup() {
    let dir = tmpdir();
    let args = [
        "-admin-username",
        "admin",
        "-admin-password",
        "pw",
        "-server",
        "https://galene.example.org:8443",
        "initial-setup",
    ];
    let o = run_in(&dir, &args, "");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let ctlconf = dir.join("galene/galenectl.json");
    assert_eq!(
        stdout(&o),
        format!(
            "The file config.json has been created.  Please copy it into your server's\n\"data/\" directory.\n\
             The file {} has been created.  It contains the administrator's\npassword in cleartext, please keep it secure.\n",
            ctlconf.display()
        )
    );
    assert_eq!(
        std::fs::read_to_string(&ctlconf).unwrap(),
        "{\n    \"server\": \"https://galene.example.org:8443\",\n    \"admin-username\": \"admin\",\n    \"admin-password\": \"pw\"\n}\n"
    );
    let galene = std::fs::read_to_string(dir.join("config.json")).unwrap();
    assert!(galene.starts_with("{\n    \"writableGroups\": true,\n    \"users\": {\n        \"admin\": {\n            \"password\": {\n                \"type\": \"bcrypt\",\n                \"key\": \"$2a$12$"), "{galene}");
    let v: Value = serde_json::from_str(&galene).unwrap();
    assert_eq!(v["users"]["admin"]["permissions"], "admin");
    assert!(
        bcrypt::verify(
            "pw",
            v["users"]["admin"]["password"]["key"].as_str().unwrap()
        )
        .unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            (
                mode(&dir.join("config.json")),
                mode(&ctlconf),
                mode(&dir.join("galene"))
            ),
            (0o600, 0o600, 0o700)
        );
    }

    // never overwrites
    let o = run_in(&dir, &args, "");
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains(" Create config.json: "));

    // a token-only setup has no users
    let dir = tmpdir();
    let o = run_in(
        &dir,
        &[
            "-admin-username",
            "admin",
            "-admin-token",
            "t",
            "initial-setup",
            "-config",
            "galene.json",
        ],
        "",
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(
        std::fs::read_to_string(dir.join("galene.json")).unwrap(),
        "{\n    \"writableGroups\": true\n}\n"
    );

    let o = run(&["initial-setup"], "");
    assert_eq!(
        (code(&o), stderr(&o)),
        (1, "Option \"-admin-username\" is required.\n".into())
    );
}
