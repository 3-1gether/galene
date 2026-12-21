//! galenectl: administer a Galène server through its HTTP API.
//! A port of Galène's galenectl/galenectl.go.

mod commands;
mod ctl;
mod flag;
mod util;

use std::env;

use ureq::config::RedirectAuthHeaders;
use ureq::tls::{RootCerts, TlsConfig};

use commands::COMMANDS;
use ctl::Ctl;
use flag::FlagSet;
use flag::Kind::{Bool, Str};
#[cfg(test)]
use serde_json::{Value, json}; // for Galène's test, as the next ones
#[cfg(test)]
use util::{
    Password, Permissions, format_raw_permissions, make_password, match_any, parse_permissions,
};

fn main() {
    let args: Vec<String> = env::args().collect();
    let argv0 = args.first().cloned().unwrap_or_default();
    let configdir =
        ctl::user_config_dir().unwrap_or_else(|e| ctl::fatal(format!("UserConfigDir: {e}")));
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
    let config = ctl::read_config(&config_file)
        .unwrap_or_else(|e| ctl::fatal(format!("Failed to read configuration file: {e}")));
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

#[cfg(test)]
#[path = "../../../tests/galene/galenectl/galenectl_test.rs"]
#[expect(
    clippy::redundant_closure_for_method_calls,
    reason = "Galène's test, kept as ported"
)]
mod galene_galenectl_test;
