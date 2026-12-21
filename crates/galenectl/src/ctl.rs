//! The connection to the server and galenectl's own configuration.

use std::fmt::Display;
use std::fs::File;
use std::io::{self, BufReader};
use std::path::PathBuf;
use std::{env, process};

use base64::engine::general_purpose::STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use ureq::http::Response;
use ureq::{Body, RequestBuilder};

use crate::commands::User;
use crate::flag::{self, FlagSet};
use crate::util;

pub(crate) const GROUPS: &str = "/galene-api/v0/.groups";

/// The galenectl.json configuration file.
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Configuration {
    pub(crate) server: String,
    #[serde(rename = "admin-username", skip_serializing_if = "String::is_empty")]
    pub(crate) admin_username: String,
    #[serde(rename = "admin-password", skip_serializing_if = "String::is_empty")]
    pub(crate) admin_password: String,
    #[serde(rename = "admin-token", skip_serializing_if = "String::is_empty")]
    pub(crate) admin_token: String,
}

pub(crate) struct Ctl {
    pub(crate) argv0: String,
    pub(crate) server: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) token: String,
    pub(crate) config_file: String,
    pub(crate) agent: ureq::Agent,
}

/// Go's `log.Fatal`.
pub(crate) fn fatal(msg: impl Display) -> ! {
    eprintln!(
        "{} {msg}",
        jiff::ZonedDateTime::now().strftime("%Y/%m/%d %H:%M:%S")
    );
    process::exit(1)
}

/// Go's `fmt.Fprintf(cmd.Output(), ...); os.Exit(1)`.
pub(crate) fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    process::exit(1)
}

/// Go's `os.UserConfigDir`.
pub(crate) fn user_config_dir() -> Result<PathBuf, String> {
    let env = |k: &str| env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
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

pub(crate) fn read_config(filename: &str) -> Result<Configuration, String> {
    match File::open(filename) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Configuration::default()),
        Err(e) => Err(format!("open {filename}: {e}")),
        Ok(f) => Configuration::deserialize(&mut serde_json::Deserializer::from_reader(
            BufReader::new(f),
        ))
        .map_err(|e| e.to_string()),
    }
}

pub(crate) fn http_error<T>(resp: &Response<T>) -> Result<(), String> {
    let s = resp.status();
    match (s.as_u16(), s.canonical_reason()) {
        (..300, _) => Ok(()),
        (code, Some(reason)) => Err(format!("HTTP error: {code} {reason}")),
        (code, None) => Err(format!("HTTP error: {code}")),
    }
}

impl Ctl {
    pub(crate) fn flags(&self, cmdname: &str, tail: &str) -> FlagSet {
        FlagSet::new(format!("{} [option...] {cmdname}{tail}\n", self.argv0))
    }

    /// url.JoinPath(serverURL, elems...)
    pub(crate) fn url(&self, elems: &[&str]) -> String {
        util::join_url(&self.server, elems).unwrap_or_else(|e| fatal(format!("Build URL: {e}")))
    }

    /// The user's URL, with `under` (`.password`) after it.
    pub(crate) fn user_url(&self, group: &str, user: &User, under: &[&str]) -> String {
        let mut e = vec![GROUPS, group];
        match user {
            User::Named(name) => e.extend([".users", name]),
            User::Wildcard => e.push(".wildcard-user"),
        }
        e.extend(under);
        self.url(&e)
    }

    /// `setAuthorization`, plus extra headers.
    pub(crate) fn prep<B>(
        &self,
        mut r: RequestBuilder<B>,
        headers: &[(&str, &str)],
    ) -> RequestBuilder<B> {
        use base64::Engine;

        if !self.token.is_empty() {
            r = r.header("Authorization", format!("Bearer {}", self.token));
        } else if !self.username.is_empty() {
            let creds = STANDARD.encode(format!("{}:{}", self.username, self.password));
            r = r.header("Authorization", format!("Basic {creds}"));
        }
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r
    }

    pub(crate) fn send(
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

    /// `getJSON`: the decoded body and the ETag.
    pub(crate) fn get_json<T: DeserializeOwned>(&self, url: &str) -> Result<(String, T), String> {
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

    /// Puts `value` at `url`, replacing what is there.
    pub(crate) fn put_json(&self, url: &str, value: &impl Serialize) -> Result<(), String> {
        http_error(&self.send("PUT", url, &[], Some(util::go_json(value)))?)
    }

    /// Puts `value` at `url` if nothing is there.
    pub(crate) fn create_json(&self, url: &str, value: &impl Serialize) -> Result<(), String> {
        let h = [("If-None-Match", "*")];
        http_error(&self.send("PUT", url, &h, Some(util::go_json(value)))?)
    }

    /// `postJSON`: returns the Location header.
    pub(crate) fn post_json(&self, url: &str, value: &impl Serialize) -> Result<String, String> {
        let resp = self.send("POST", url, &[], Some(util::go_json(value)))?;
        http_error(&resp)?;
        let location = resp.headers().get("location").and_then(|v| v.to_str().ok());
        Ok(location.unwrap_or_default().to_string())
    }

    /// `updateJSON`: read-modify-write guarded by If-Match.
    pub(crate) fn update_json(
        &self,
        url: &str,
        update: impl FnOnce(&mut Map<String, Value>),
    ) -> Result<(), String> {
        let (etag, mut value) = self.get_json::<Map<String, Value>>(url)?;
        if etag.is_empty() {
            return Err("missing ETag".into());
        }
        update(&mut value);
        let body = Some(util::go_json(&value));
        http_error(&self.send("PUT", url, &[("If-Match", &etag)], body)?)
    }

    pub(crate) fn delete_value(&self, url: &str) -> Result<(), String> {
        http_error(&self.send("DELETE", url, &[], None)?)
    }
}
