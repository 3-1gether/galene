//! galenectl: administer a Galène server through its HTTP API.
//! A port of Galène's galenectl/galenectl.go.

mod flag;
mod util;

use std::collections::BTreeMap;
use std::fmt::Display;
use std::fs::{File, OpenOptions};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::exit;

use base64::Engine;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use ureq::config::RedirectAuthHeaders;
use ureq::http::Response;
use ureq::tls::{RootCerts, TlsConfig};
use ureq::{Body, RequestBuilder};

use flag::FlagSet;
use flag::Kind::{Bool, Duration, Int, OptBool, OptDuration, OptStr, Str};
use util::{
    Password, Permissions, format_raw_permissions, go_json, join_url, make_password, match_any,
    parse_permissions, time_from_now,
};

const GROUPS: &str = "/galene-api/v0/.groups";

type Command = fn(&Ctl, &str, &[String]);

/// Sorted by name, as printed in the usage message.
const COMMANDS: &[(&str, Command, &str)] = &[
    ("create-group", create_group_cmd, "create a group"),
    ("create-token", create_token_cmd, "request a token"),
    ("create-user", create_user_cmd, "create a user"),
    ("delete-group", delete_group_cmd, "delete a group"),
    (
        "delete-password",
        delete_password_cmd,
        "delete a user's password",
    ),
    ("delete-token", delete_token_cmd, "delete a token"),
    ("delete-user", delete_user_cmd, "delete a user"),
    (
        "hash-password",
        hash_password_cmd,
        "generate a hashed password",
    ),
    (
        "initial-setup",
        initial_setup_cmd,
        "initial setup of Galene and galenectl",
    ),
    ("list-groups", list_groups_cmd, "list groups"),
    ("list-tokens", list_tokens_cmd, "list tokens"),
    ("list-users", list_users_cmd, "list users"),
    ("revoke-token", revoke_token_cmd, "revoke a token"),
    ("set-password", set_password_cmd, "set a user's password"),
    ("show-group", show_group_cmd, "show group definition"),
    (
        "update-group",
        update_group_cmd,
        "change a group's definition",
    ),
    (
        "update-token",
        update_token_cmd,
        "change a token's permissions, etc.",
    ),
    (
        "update-user",
        update_user_cmd,
        "change a user's permissions",
    ),
];

/// The galenectl.json configuration file.
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Configuration {
    server: String,
    #[serde(rename = "admin-username", skip_serializing_if = "String::is_empty")]
    admin_username: String,
    #[serde(rename = "admin-password", skip_serializing_if = "String::is_empty")]
    admin_password: String,
    #[serde(rename = "admin-token", skip_serializing_if = "String::is_empty")]
    admin_token: String,
}

struct Ctl {
    argv0: String,
    server: String,
    username: String,
    password: String,
    token: String,
    config_file: String,
    agent: ureq::Agent,
}

/// log.Fatal
pub fn fatal(msg: impl Display) -> ! {
    eprintln!(
        "{} {msg}",
        jiff::ZonedDateTime::now().strftime("%Y/%m/%d %H:%M:%S")
    );
    exit(1)
}

/// fmt.Fprintf(cmd.Output(), ...); os.Exit(1)
fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    exit(1)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let argv0 = args.first().cloned().unwrap_or_default();
    let configdir = user_config_dir().unwrap_or_else(|e| fatal(format!("UserConfigDir: {e}")));
    let default_config = configdir.join("galene").join("galenectl.json");

    let mut fs = FlagSet::new(format!(
        "{argv0} [option...] command [option...] [args...]\n"
    ))
    .flag("server", Str, "", "server `url`")
    .flag("insecure", Bool, "false", "don't check server certificates")
    .flag(
        "config",
        Str,
        &default_config.to_string_lossy(),
        "configuration `file`",
    )
    .flag("admin-username", Str, "", "administrator `username`")
    .flag("admin-password", Str, "", "administrator `password`")
    .flag("admin-token", Str, "", "administrator `token`");
    fs.suffix = "\n".into();
    for (name, _, description) in COMMANDS {
        fs.suffix += &format!("  {name:<15}    {description}\n");
    }
    fs.suffix +=
        &format!("\nSee \"{argv0} command -help\" for information on individual commands.\n");
    let rest = fs.parse_or_exit(args.get(1..).unwrap_or_default());
    if rest.is_empty() {
        fs.exit_usage(1);
    }

    let config_file = fs.str("config");
    let config = read_config(&config_file)
        .unwrap_or_else(|e| fatal(format!("Failed to read configuration file: {e}")));
    let or = |flag: String, conf: String| if flag.is_empty() { conf } else { flag };
    let mut server = or(fs.str("server"), config.server);
    if server.is_empty() {
        server = "https://localhost:8443".into();
    }

    let tls = TlsConfig::builder()
        .root_certs(RootCerts::PlatformVerifier)
        .disable_verification(fs.bool("insecure"))
        .build();
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        // like Go's client, keep credentials on same-host redirects
        .redirect_auth_headers(RedirectAuthHeaders::SameHost)
        .tls_config(tls)
        .build()
        .into();
    let ctl = Ctl {
        argv0,
        server,
        username: or(fs.str("admin-username"), config.admin_username),
        password: or(fs.str("admin-password"), config.admin_password),
        token: or(fs.str("admin-token"), config.admin_token),
        config_file,
        agent,
    };

    let Some((name, command, _)) = COMMANDS.iter().find(|c| c.0 == rest[0]) else {
        fs.exit_usage(1)
    };
    command(&ctl, name, &rest[1..]);
}

/// os.UserConfigDir
fn user_config_dir() -> Result<PathBuf, String> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        return env("AppData").ok_or_else(|| "%AppData% is not defined".into());
    }
    if cfg!(target_os = "macos") {
        return env("HOME")
            .map(|h| h.join("Library/Application Support"))
            .ok_or_else(|| "$HOME is not defined".into());
    }
    match env("XDG_CONFIG_HOME") {
        Some(d) if d.is_absolute() => Ok(d),
        Some(_) => Err("path in $XDG_CONFIG_HOME is relative".into()),
        None => env("HOME")
            .map(|h| h.join(".config"))
            .ok_or_else(|| "neither $XDG_CONFIG_HOME nor $HOME are defined".into()),
    }
}

fn read_config(filename: &str) -> Result<Configuration, String> {
    match File::open(filename) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Configuration::default()),
        Err(e) => Err(format!("open {filename}: {e}")),
        Ok(f) => Configuration::deserialize(&mut serde_json::Deserializer::from_reader(
            BufReader::new(f),
        ))
        .map_err(|e| e.to_string()),
    }
}

fn http_error<T>(resp: &Response<T>) -> Result<(), String> {
    let s = resp.status();
    match (s.as_u16(), s.canonical_reason()) {
        (..300, _) => Ok(()),
        (code, Some(reason)) => Err(format!("HTTP error: {code} {reason}")),
        (code, None) => Err(format!("HTTP error: {code}")),
    }
}

impl Ctl {
    fn flags(&self, cmdname: &str, tail: &str) -> FlagSet {
        FlagSet::new(format!("{} [option...] {cmdname}{tail}\n", self.argv0))
    }

    /// url.JoinPath(serverURL, elems...)
    fn url(&self, elems: &[&str]) -> String {
        join_url(&self.server, elems).unwrap_or_else(|e| fatal(format!("Build URL: {e}")))
    }

    /// The user's URL, with `under` (`.password`) after it.
    fn user_url(&self, wildcard: bool, group: &str, user: &str, under: &[&str]) -> String {
        let mut e = vec![GROUPS, group];
        if wildcard {
            e.push(".wildcard-user");
        } else {
            e.extend([".users", user]);
        }
        e.extend(under);
        self.url(&e)
    }

    /// setAuthorization plus extra headers
    fn prep<B>(&self, mut r: RequestBuilder<B>, headers: &[(&str, &str)]) -> RequestBuilder<B> {
        if !self.token.is_empty() {
            r = r.header("Authorization", format!("Bearer {}", self.token));
        } else if !self.username.is_empty() {
            let creds = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", self.username, self.password));
            r = r.header("Authorization", format!("Basic {creds}"));
        }
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r
    }

    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<String>,
    ) -> Result<Response<Body>, String> {
        let a = &self.agent;
        let json = ("Content-Type", "application/json");
        let res = match (method, body) {
            ("GET", _) => self.prep(a.get(url), headers).call(),
            ("DELETE", _) => self.prep(a.delete(url), headers).call(),
            ("POST", b) => self
                .prep(a.post(url), headers)
                .header(json.0, json.1)
                .send(b.unwrap_or_default()),
            (_, b) => self
                .prep(a.put(url), headers)
                .header(json.0, json.1)
                .send(b.unwrap_or_default()),
        };
        // the shape of Go's *url.Error
        let op = format!("{}{}", &method[..1], method[1..].to_lowercase());
        res.map_err(|e| format!("{op} {}: {e}", flag::quote(url)))
    }

    /// getJSON: the decoded body and the ETag
    fn get_json<T: DeserializeOwned>(&self, url: &str) -> Result<(String, T), String> {
        let mut resp = self.send("GET", url, &[], None)?;
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        http_error(&resp)?;
        let mut de = serde_json::Deserializer::from_reader(resp.body_mut().as_reader());
        let value = T::deserialize(&mut de).map_err(|e| e.to_string())?;
        Ok((etag, value))
    }

    fn put_json(&self, url: &str, value: &impl Serialize, overwrite: bool) -> Result<(), String> {
        let h: &[(&str, &str)] = if overwrite {
            &[]
        } else {
            &[("If-None-Match", "*")]
        };
        http_error(&self.send("PUT", url, h, Some(go_json(value, false)))?)
    }

    /// postJSON: returns the Location header
    fn post_json(&self, url: &str, value: &impl Serialize) -> Result<String, String> {
        let resp = self.send("POST", url, &[], Some(go_json(value, false)))?;
        http_error(&resp)?;
        let location = resp.headers().get("location").and_then(|v| v.to_str().ok());
        Ok(location.unwrap_or_default().to_string())
    }

    /// updateJSON: read-modify-write guarded by If-Match
    fn update_json(
        &self,
        url: &str,
        update: impl FnOnce(&mut Map<String, Value>),
    ) -> Result<(), String> {
        let (etag, mut value) = self.get_json::<Map<String, Value>>(url)?;
        if etag.is_empty() {
            return Err("missing ETag".into());
        }
        update(&mut value);
        let body = Some(go_json(&value, false));
        http_error(&self.send("PUT", url, &[("If-Match", &etag)], body)?)
    }

    fn delete_value(&self, url: &str) -> Result<(), String> {
        http_error(&self.send("DELETE", url, &[], None)?)
    }
}

fn no_args(fs: &FlagSet, rest: &[String]) {
    if !rest.is_empty() {
        fs.exit_usage(1);
    }
}

fn need_group(group: &str) {
    if group.is_empty() {
        fail("Option \"-group\" is required");
    }
}

fn need_user(wildcard: bool, user: &str) {
    if wildcard != user.is_empty() {
        fail("Exactly one of \"-user\" and \"-wildcard\" is required");
    }
}

fn user_flags(fs: FlagSet, wildcard_usage: &'static str) -> FlagSet {
    fs.flag("group", Str, "", "group `name`")
        .flag("user", Str, "", "user `name`")
        .flag("wildcard", Bool, "false", wildcard_usage)
}

fn password_flags(fs: FlagSet) -> FlagSet {
    fs.flag("password", Str, "", "new `password`")
        .flag("type", Str, "bcrypt", "password `type`")
        .flag("iterations", Int, "4096", "`number` of iterations (pbkdf2)")
        .flag("cost", Int, "8", "`cost` (bcrypt)")
        .flag("key", Int, "32", "key `length` (pbkdf2)")
        .flag("salt", Int, "8", "salt `length` (pbkdf2)")
}

/// Prompts for the password if needed, then makePassword.
fn password_from_flags(fs: &FlagSet) -> Password {
    let algorithm = fs.str("type");
    let mut password = fs.str("password");
    if algorithm != "wildcard" && password.is_empty() {
        let pw = rpassword::prompt_password("New password: ");
        println!();
        password = pw.unwrap_or_else(|e| fatal(format!("ReadPassword: {e}")));
    }
    let (iterations, length) = (fs.int("iterations"), fs.int("key"));
    make_password(
        &password,
        &algorithm,
        iterations,
        length,
        fs.int("salt"),
        fs.int("cost"),
    )
    .unwrap_or_else(|e| fatal(format!("Make password: {e}")))
}

fn permissions_flag(fs: &FlagSet, expand: bool) -> Option<Value> {
    fs.is_set("permissions").then(|| {
        parse_permissions(&fs.str("permissions"), expand)
            .unwrap_or_else(|_| fail("Could not parse \"-permissions\""))
    })
}

/// stdinJSON: a JSON dictionary from standard input if doit is true
fn stdin_json(doit: bool) -> Map<String, Value> {
    if !doit {
        return Map::new();
    }
    let mut de = serde_json::Deserializer::from_reader(std::io::stdin().lock());
    Map::deserialize(&mut de).unwrap_or_else(|e| fatal(format!("Decode standard input: {e}")))
}

fn hash_password_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = password_flags(ctl.flags(name, " [option...]"));
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    println!("{}", go_json(&password_from_flags(&fs), false));
}

fn create_private(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

fn initial_setup_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = ctl.flags(name, " [option...]").flag(
        "config",
        Str,
        "config.json",
        "Galene configuration `file`",
    );
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let galene_config_fn = fs.str("config");

    if ctl.username.is_empty() {
        fail("Option \"-admin-username\" is required.");
    }
    let mut admin_password = ctl.password.clone();
    if admin_password.is_empty() && ctl.token.is_empty() {
        admin_password = rpassword::prompt_password("Administrator password: ")
            .unwrap_or_else(|e| fatal(format!("ReadPassword: {e}")));
    }

    if let Some(dir) = Path::new(&ctl.config_file)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
    {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(dir)
            .unwrap_or_else(|e| fatal(format!("Create directory {}: {e}", dir.display())));
    }
    let mut galene_config = create_private(Path::new(&galene_config_fn))
        .unwrap_or_else(|e| fatal(format!("Create {galene_config_fn}: {e}")));
    let mut galenectl_config = create_private(Path::new(&ctl.config_file)).unwrap_or_else(|e| {
        let _ = std::fs::remove_file(&galene_config_fn);
        fatal(format!("Create {}: {e}", ctl.config_file))
    });

    #[derive(Serialize)]
    struct UserDescription<'a> {
        password: &'a Password,
        permissions: &'a str,
    }
    #[derive(Serialize)]
    struct GaleneConfig<'a> {
        #[serde(rename = "writableGroups")]
        writable_groups: bool,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        users: BTreeMap<&'a str, UserDescription<'a>>,
    }
    let pw;
    let mut users = BTreeMap::new();
    if !admin_password.is_empty() {
        pw = make_password(&admin_password, "bcrypt", 0, 0, 0, 12)
            .unwrap_or_else(|e| fatal(format!("makePassword: {e}")));
        users.insert(
            ctl.username.as_str(),
            UserDescription {
                password: &pw,
                permissions: "admin",
            },
        );
    }
    let config = GaleneConfig {
        writable_groups: true,
        users,
    };
    let write = |f: &mut File, v: String, name: &str| {
        std::io::Write::write_all(f, format!("{v}\n").as_bytes())
            .unwrap_or_else(|e| fatal(format!("Encode {name}: {e}")))
    };
    write(
        &mut galene_config,
        go_json(&config, true),
        &galene_config_fn,
    );

    let ctl_config = Configuration {
        server: ctl.server.clone(),
        admin_username: ctl.username.clone(),
        admin_password,
        admin_token: ctl.token.clone(),
    };
    write(
        &mut galenectl_config,
        go_json(&ctl_config, true),
        &ctl.config_file,
    );

    print!("The file {galene_config_fn} has been created.  ");
    print!("Please copy it into your server's\n\"data/\" directory.\n");
    print!("The file {} has been created.  ", ctl.config_file);
    print!("It contains the administrator's\npassword in cleartext, ");
    println!("please keep it secure.");
}

fn set_password_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let fs = user_flags(
        ctl.flags(name, " [option...]"),
        "set wildcard user's password",
    );
    let mut fs = password_flags(fs);
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let (group, user, wildcard) = (fs.str("group"), fs.str("user"), fs.bool("wildcard"));
    need_group(&group);
    need_user(wildcard, &user);
    let pw = password_from_flags(&fs);
    let u = ctl.user_url(wildcard, &group, &user, &[".password"]);
    ctl.put_json(&u, &pw, true)
        .unwrap_or_else(|e| fatal(format!("Set password: {e}")));
}

fn delete_password_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = user_flags(
        ctl.flags(name, " [option...]"),
        "set wildcard user's password",
    );
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let (group, user, wildcard) = (fs.str("group"), fs.str("user"), fs.bool("wildcard"));
    need_group(&group);
    need_user(wildcard, &user);
    let u = ctl.user_url(wildcard, &group, &user, &[".password"]);
    ctl.delete_value(&u)
        .unwrap_or_else(|e| fatal(format!("Delete password: {e}")));
}

fn group_flags(fs: FlagSet) -> FlagSet {
    fs.flag("group", Str, "", "group `name`")
        .flag(
            "unrestricted-tokens",
            OptBool,
            "",
            "allow ordinary users to create tokens",
        )
        .flag(
            "auto-subgroups",
            OptBool,
            "",
            "create subgroups automatically",
        )
        .flag(
            "json",
            Bool,
            "false",
            "read JSON template from standard input",
        )
}

/// Parses a create-group/update-group command line, returns the group URL.
fn group_command(ctl: &Ctl, name: &str, args: &[String]) -> (FlagSet, String) {
    let mut fs = group_flags(ctl.flags(name, " [option...]"));
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let group = fs.str("group");
    need_group(&group);
    let u = ctl.url(&[GROUPS, &group]);
    (fs, u)
}

fn group_options(fs: &FlagSet, m: &mut Map<String, Value>) {
    for k in ["unrestricted-tokens", "auto-subgroups"] {
        if fs.is_set(k) {
            m.insert(k.into(), json!(fs.bool(k)));
        }
    }
}

fn create_group_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let (fs, u) = group_command(ctl, name, args);
    let mut data = stdin_json(fs.bool("json"));
    group_options(&fs, &mut data);
    ctl.put_json(&u, &data, false)
        .unwrap_or_else(|e| fatal(format!("Create group: {e}")));
}

fn update_group_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let (fs, u) = group_command(ctl, name, args);
    let data = stdin_json(fs.bool("json"));
    ctl.update_json(&u, |m| {
        // command line, if any, overrides template
        for (k, v) in data {
            if v.is_null() {
                m.remove(&k);
            } else {
                m.insert(k, v);
            }
        }
        group_options(&fs, m);
    })
    .unwrap_or_else(|e| fatal(format!("Update group: {e}")));
}

fn delete_group_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = ctl
        .flags(name, " [option...]")
        .flag("group", Str, "", "group `name`");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let group = fs.str("group");
    need_group(&group);
    ctl.delete_value(&ctl.url(&[GROUPS, &group]))
        .unwrap_or_else(|e| fatal(format!("Delete group: {e}")));
}

/// Fetches a list of names, sorted.
fn get_list(ctl: &Ctl, url: &str, what: &str) -> Vec<String> {
    let (_, list): (_, Option<Vec<String>>) = ctl
        .get_json(url)
        .unwrap_or_else(|e| fatal(format!("Get {what}: {e}")));
    let mut list = list.unwrap_or_default();
    list.sort();
    list
}

fn matches(patterns: &[String], value: &str) -> bool {
    patterns.is_empty()
        || match_any(patterns, value).unwrap_or_else(|e| fatal(format!("Match: {e}")))
}

fn list_users_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = ctl
        .flags(name, " [option...] [pattern...]")
        .flag("group", Str, "", "group `name`")
        .flag("l", Bool, "false", "display permissions");
    let patterns = fs.parse_or_exit(args);
    let group = fs.str("group");
    need_group(&group);
    let u = ctl.url(&[GROUPS, &group, ".users/"]);
    for user in get_list(ctl, &u, "users") {
        if !matches(&patterns, &user) {
            continue;
        }
        if !fs.bool("l") {
            println!("{user}");
            continue;
        }
        let perms = join_url(&u, &[&user])
            .and_then(|uu| ctl.get_json::<Map<String, Value>>(&uu))
            .and_then(|(_, d)| Permissions::from_json(d.get("permissions")));
        match perms {
            Ok(p) => println!("{user:<12} {}", p.format()),
            Err(e) => println!("{user:<12} (ERROR={e})"),
        }
    }
}

fn create_user_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = user_flags(ctl.flags(name, " [option...]"), "create the wildcard user")
        .flag(
            "permissions",
            OptStr,
            "",
            "permissions (default \"present\")",
        )
        .flag(
            "json",
            Bool,
            "false",
            "read JSON template from standard input",
        );
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let (group, user, wildcard) = (fs.str("group"), fs.str("user"), fs.bool("wildcard"));
    need_group(&group);
    need_user(wildcard, &user);
    let perms = permissions_flag(&fs, false);
    let u = ctl.user_url(wildcard, &group, &user, &[]);
    let mut data = stdin_json(fs.bool("json"));
    // command line overrides template.  If neither, default to "present".
    if let Some(p) = perms {
        data.insert("permissions".into(), p);
    } else {
        data.entry("permissions").or_insert(json!("present"));
    }
    ctl.put_json(&u, &data, false)
        .unwrap_or_else(|e| fatal(format!("Create user: {e}")));
}

fn update_user_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    // like galenectl.go, this has neither "-json" nor any validation
    let mut fs = user_flags(ctl.flags(name, " [option...]"), "update the wildcard user").flag(
        "permissions",
        OptStr,
        "",
        "permissions",
    );
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let u = ctl.user_url(fs.bool("wildcard"), &fs.str("group"), &fs.str("user"), &[]);
    let perms = permissions_flag(&fs, false);
    ctl.update_json(&u, |m| {
        if let Some(p) = perms {
            m.insert("permissions".into(), p);
        }
    })
    .unwrap_or_else(|e| fatal(format!("Update user: {e}")));
}

fn delete_user_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = user_flags(ctl.flags(name, " [option...]"), "delete the wildcard user");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let (group, user, wildcard) = (fs.str("group"), fs.str("user"), fs.bool("wildcard"));
    need_group(&group);
    need_user(wildcard, &user);
    ctl.delete_value(&ctl.user_url(wildcard, &group, &user, &[]))
        .unwrap_or_else(|e| fatal(format!("Delete user: {e}")));
}

fn show_group_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = ctl.flags(name, "").flag("group", Str, "", "group `name`");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let group = fs.str("group");
    if group.is_empty() {
        fatal("Option \"-group\" is required.");
    }
    let (_, description): (_, Option<Map<String, Value>>) = ctl
        .get_json(&ctl.url(&[GROUPS, &group]))
        .unwrap_or_else(|e| fatal(format!("Get group description: {e}")));
    println!("{}", go_json(&description, true));
}

fn list_groups_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = ctl.flags(name, " [pattern...]");
    let patterns = fs.parse_or_exit(args);
    for g in get_list(ctl, &ctl.url(&["/galene-api/v0/.groups/"]), "groups") {
        if matches(&patterns, &g) {
            println!("{g}");
        }
    }
}

/// The fields of token.Stateful that list-tokens displays.
#[derive(Deserialize)]
struct Token {
    username: Option<String>,
    permissions: Option<Vec<String>>,
    #[serde(rename = "includeSubgroups", default)]
    include_subgroups: bool,
    expires: Option<String>,
}

fn list_tokens_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = ctl
        .flags(name, " [option...]")
        .flag("group", OptStr, "", "group `name`")
        .flag("l", Bool, "false", "display token fields");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    if !fs.is_set("group") {
        fail("Option \"-group\" is required");
    }
    let u = ctl.url(&[GROUPS, &fs.str("group"), ".tokens/"]);
    let now = jiff::Timestamp::now();
    for t in get_list(ctl, &u, "tokens") {
        if !fs.bool("l") {
            println!("{t}");
            continue;
        }
        let token = join_url(&u, &[&t]).and_then(|uu| ctl.get_json::<Token>(&uu));
        let line = token.and_then(|(_, tt)| {
            let exp = match &tt.expires {
                None => "(no expiration date)".to_string(),
                Some(e) => {
                    let bad = |err: jiff::Error| format!("parsing time {e:?}: {err}");
                    // As written, in its own offset, like Go's time.Format.
                    let written = jiff::fmt::temporal::Pieces::parse(e).map_err(bad)?;
                    if e.parse::<jiff::Timestamp>().map_err(bad)? < now {
                        "(expired)".to_string()
                    } else {
                        let time = written.time().unwrap_or(jiff::civil::Time::midnight());
                        written
                            .date()
                            .to_datetime(time)
                            .strftime("%Y-%m-%d %H:%M:%S")
                            .to_string()
                    }
                }
            };
            let perms =
                format_raw_permissions(&tt.permissions.unwrap_or_default(), tt.include_subgroups);
            let perms = &perms[1..perms.len() - 1];
            let username = tt.username.unwrap_or_default();
            Ok(format!("{t:<11} {username:<20} {perms:<4} {exp:<20}"))
        });
        match line {
            Ok(l) => println!("{l}"),
            Err(e) => println!("{t:<12} (ERROR={e})"),
        }
    }
}

fn create_token_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = ctl
        .flags(name, " [option...]")
        .flag("group", OptStr, "", "group `name`")
        .flag("include-subgroups", OptBool, "", "include subgroups")
        .flag("user", Str, "", "encode user `name` in token")
        .flag("permissions", Str, "present", "permissions")
        .flag(
            "duration",
            Duration,
            "24h0m0s",
            "time interval during which the token will be valid",
        );
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    if !fs.is_set("group") {
        fail("Option \"-group\" is required");
    }
    let perms = parse_permissions(&fs.str("permissions"), true)
        .unwrap_or_else(|e| fatal(format!("Parse permissions: {e}")));
    let mut t = Map::new();
    t.insert("permissions".into(), perms);
    t.insert(
        "expires".into(),
        json!(time_from_now(fs.duration("duration"))),
    );
    let user = fs.str("user");
    if !user.is_empty() {
        t.insert("username".into(), json!(user));
    }
    if fs.is_set("include-subgroups") {
        t.insert(
            "includeSubgroups".into(),
            json!(fs.bool("include-subgroups")),
        );
    }
    let u = ctl.url(&[GROUPS, &fs.str("group"), ".tokens/"]);
    let location = ctl
        .post_json(&u, &t)
        .unwrap_or_else(|e| fatal(format!("Create token: {e}")));
    println!("{location}");
}

/// The URL of the token named by "-group" and "-token", after validation.
fn token_url(ctl: &Ctl, fs: &FlagSet) -> String {
    let token = fs.str("token");
    if !fs.is_set("group") || token.is_empty() {
        fail("Options \"-group\" and \"-token\" are required");
    }
    ctl.url(&[GROUPS, &fs.str("group"), ".tokens", &token])
}

fn token_flags(ctl: &Ctl, name: &str, token_usage: &'static str) -> FlagSet {
    ctl.flags(name, " [option...]")
        .flag("group", OptStr, "", "group `name`")
        .flag("token", Str, "", token_usage)
}

fn update_token_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = token_flags(ctl, name, "`token` to update")
        .flag("permissions", OptStr, "", "new token permissions")
        .flag("duration", OptDuration, "", "new token validity duration");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let perms = permissions_flag(&fs, true);
    let u = token_url(ctl, &fs);
    ctl.update_json(&u, |v| {
        if let Some(p) = perms {
            v.insert("permissions".into(), p);
        }
        if fs.is_set("duration") {
            v.insert(
                "expires".into(),
                json!(time_from_now(fs.duration("duration"))),
            );
        }
    })
    .unwrap_or_else(|e| fatal(format!("Update token: {e}")));
}

fn revoke_token_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = token_flags(ctl, name, "`token` to revoke");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    ctl.update_json(&token_url(ctl, &fs), |v| {
        v.insert("expires".into(), json!(time_from_now(-60_000_000_000)));
    })
    .unwrap_or_else(|e| fatal(format!("Update token: {e}")));
}

fn delete_token_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = token_flags(ctl, name, "`token` to delete");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    ctl.delete_value(&token_url(ctl, &fs))
        .unwrap_or_else(|e| fatal(format!("Delete token: {e}")));
}

#[cfg(test)]
mod tests {
    #[test]
    fn commands_sorted() {
        assert!(super::COMMANDS.is_sorted_by_key(|c| c.0));
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/galenectl/galenectl_test.rs"]
mod galene_galenectl_test;
