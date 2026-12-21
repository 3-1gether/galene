//! galenectl's commands.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::path::Path;

use flag::Kind::{Bool, Duration, Int, OptBool, OptDuration, OptStr, Str};
use jiff::civil::Time;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ctl::{self, Configuration, Ctl, GROUPS};
use crate::flag::{self, FlagSet};
use crate::util::{self, Password, Permissions};

pub(crate) type Command = fn(&Ctl, &str, &[String]);

/// Sorted by name, as printed in the usage message.
pub(crate) const COMMANDS: &[(&str, Command, &str)] = &[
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

pub(crate) fn no_args(fs: &FlagSet, rest: &[String]) {
    if !rest.is_empty() {
        fs.exit_usage(1);
    }
}

pub(crate) fn need_group(group: &str) {
    if group.is_empty() {
        ctl::fail("Option \"-group\" is required");
    }
}

/// The user a command names: `-user name`, or `-wildcard`.
pub(crate) enum User {
    Named(String),
    Wildcard,
}

impl User {
    /// The user the flags name, read without checks as galenectl.go does.
    fn from_flags(fs: &FlagSet) -> User {
        if fs.bool("wildcard") {
            User::Wildcard
        } else {
            User::Named(fs.str("user"))
        }
    }
}

/// [`User::from_flags`], with exactly one of `-user` and `-wildcard`.
pub(crate) fn need_user(fs: &FlagSet) -> User {
    if fs.bool("wildcard") != fs.str("user").is_empty() {
        ctl::fail("Exactly one of \"-user\" and \"-wildcard\" is required");
    }
    User::from_flags(fs)
}

pub(crate) fn user_flags(fs: FlagSet, wildcard_usage: &'static str) -> FlagSet {
    fs.flag("group", Str, "", "group `name`")
        .flag("user", Str, "", "user `name`")
        .flag("wildcard", Bool, "false", wildcard_usage)
}

pub(crate) fn password_flags(fs: FlagSet) -> FlagSet {
    fs.flag("password", Str, "", "new `password`")
        .flag("type", Str, "bcrypt", "password `type`")
        .flag("iterations", Int, "4096", "`number` of iterations (pbkdf2)")
        .flag("cost", Int, "8", "`cost` (bcrypt)")
        .flag("key", Int, "32", "key `length` (pbkdf2)")
        .flag("salt", Int, "8", "salt `length` (pbkdf2)")
}

/// Prompts for the password if needed, then makePassword.
pub(crate) fn password_from_flags(fs: &FlagSet) -> Password {
    let algorithm = fs.str("type");
    let mut password = fs.str("password");
    if algorithm != "wildcard" && password.is_empty() {
        let pw = rpassword::prompt_password("New password: ");
        println!();
        password = pw.unwrap_or_else(|e| ctl::fatal(format!("ReadPassword: {e}")));
    }
    let (iterations, length) = (fs.int("iterations"), fs.int("key"));
    util::make_password(
        &password,
        &algorithm,
        iterations,
        length,
        fs.int("salt"),
        fs.int("cost"),
    )
    .unwrap_or_else(|e| ctl::fatal(format!("Make password: {e}")))
}

/// How a permission name in a flag is sent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Names {
    /// As it is.
    Kept,
    /// As the list of permissions it stands for.
    Expanded,
}

pub(crate) fn permissions_flag(fs: &FlagSet, names: Names) -> Option<Value> {
    fs.is_set("permissions").then(|| {
        util::parse_permissions(&fs.str("permissions"), names == Names::Expanded)
            .unwrap_or_else(|_| ctl::fail("Could not parse \"-permissions\""))
    })
}

/// `stdinJSON`: a JSON dictionary from standard input if `-json` is set.
pub(crate) fn stdin_json(fs: &FlagSet) -> Map<String, Value> {
    if !fs.bool("json") {
        return Map::new();
    }
    let mut de = serde_json::Deserializer::from_reader(io::stdin().lock());
    Map::deserialize(&mut de).unwrap_or_else(|e| ctl::fatal(format!("Decode standard input: {e}")))
}

pub(crate) fn hash_password_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = password_flags(ctl.flags(name, " [option...]"));
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    println!("{}", util::go_json(&password_from_flags(&fs)));
}

pub(crate) fn create_private(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

pub(crate) fn initial_setup_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    use std::io::Write;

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
        ctl::fail("Option \"-admin-username\" is required.");
    }
    let mut admin_password = ctl.password.clone();
    if admin_password.is_empty() && ctl.token.is_empty() {
        admin_password = rpassword::prompt_password("Administrator password: ")
            .unwrap_or_else(|e| ctl::fatal(format!("ReadPassword: {e}")));
    }

    if let Some(dir) = Path::new(&ctl.config_file)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
    {
        let mut b = DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(dir)
            .unwrap_or_else(|e| ctl::fatal(format!("Create directory {}: {e}", dir.display())));
    }
    let mut galene_config = create_private(Path::new(&galene_config_fn))
        .unwrap_or_else(|e| ctl::fatal(format!("Create {galene_config_fn}: {e}")));
    let mut galenectl_config = create_private(Path::new(&ctl.config_file)).unwrap_or_else(|e| {
        let _ = fs::remove_file(&galene_config_fn);
        ctl::fatal(format!("Create {}: {e}", ctl.config_file))
    });

    #[derive(Serialize)]
    struct UserDescription<'desc> {
        password: &'desc Password,
        permissions: &'desc str,
    }
    #[derive(Serialize)]
    struct GaleneConfig<'desc> {
        #[serde(rename = "writableGroups")]
        writable_groups: bool,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        users: BTreeMap<&'desc str, UserDescription<'desc>>,
    }
    let pw;
    let mut users = BTreeMap::new();
    if !admin_password.is_empty() {
        pw = util::make_password(&admin_password, "bcrypt", 0, 0, 0, 12)
            .unwrap_or_else(|e| ctl::fatal(format!("makePassword: {e}")));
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
        f.write_all(format!("{v}\n").as_bytes())
            .unwrap_or_else(|e| ctl::fatal(format!("Encode {name}: {e}")))
    };
    write(
        &mut galene_config,
        util::go_json_indented(&config),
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
        util::go_json_indented(&ctl_config),
        &ctl.config_file,
    );

    print!("The file {galene_config_fn} has been created.  ");
    print!("Please copy it into your server's\n\"data/\" directory.\n");
    print!("The file {} has been created.  ", ctl.config_file);
    print!("It contains the administrator's\npassword in cleartext, ");
    println!("please keep it secure.");
}

pub(crate) fn set_password_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let fs = user_flags(
        ctl.flags(name, " [option...]"),
        "set wildcard user's password",
    );
    let mut fs = password_flags(fs);
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let group = fs.str("group");
    need_group(&group);
    let user = need_user(&fs);
    let pw = password_from_flags(&fs);
    let u = ctl.user_url(&group, &user, &[".password"]);
    ctl.put_json(&u, &pw)
        .unwrap_or_else(|e| ctl::fatal(format!("Set password: {e}")));
}

pub(crate) fn delete_password_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = user_flags(
        ctl.flags(name, " [option...]"),
        "set wildcard user's password",
    );
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let group = fs.str("group");
    need_group(&group);
    let user = need_user(&fs);
    let u = ctl.user_url(&group, &user, &[".password"]);
    ctl.delete_value(&u)
        .unwrap_or_else(|e| ctl::fatal(format!("Delete password: {e}")));
}

pub(crate) fn group_flags(fs: FlagSet) -> FlagSet {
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
pub(crate) fn group_command(ctl: &Ctl, name: &str, args: &[String]) -> (FlagSet, String) {
    let mut fs = group_flags(ctl.flags(name, " [option...]"));
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let group = fs.str("group");
    need_group(&group);
    let u = ctl.url(&[GROUPS, &group]);
    (fs, u)
}

pub(crate) fn group_options(fs: &FlagSet, m: &mut Map<String, Value>) {
    for k in ["unrestricted-tokens", "auto-subgroups"] {
        if fs.is_set(k) {
            m.insert(k.into(), json!(fs.bool(k)));
        }
    }
}

pub(crate) fn create_group_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let (fs, u) = group_command(ctl, name, args);
    let mut data = stdin_json(&fs);
    group_options(&fs, &mut data);
    ctl.create_json(&u, &data)
        .unwrap_or_else(|e| ctl::fatal(format!("Create group: {e}")));
}

pub(crate) fn update_group_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let (fs, u) = group_command(ctl, name, args);
    let data = stdin_json(&fs);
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
    .unwrap_or_else(|e| ctl::fatal(format!("Update group: {e}")));
}

pub(crate) fn delete_group_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = ctl
        .flags(name, " [option...]")
        .flag("group", Str, "", "group `name`");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let group = fs.str("group");
    need_group(&group);
    ctl.delete_value(&ctl.url(&[GROUPS, &group]))
        .unwrap_or_else(|e| ctl::fatal(format!("Delete group: {e}")));
}

/// Fetches a list of names, sorted.
pub(crate) fn get_list(ctl: &Ctl, url: &str, what: &str) -> Vec<String> {
    let (_, list): (_, Option<Vec<String>>) = ctl
        .get_json(url)
        .unwrap_or_else(|e| ctl::fatal(format!("Get {what}: {e}")));
    let mut list = list.unwrap_or_default();
    list.sort();
    list
}

pub(crate) fn matches(patterns: &[String], value: &str) -> bool {
    patterns.is_empty()
        || util::match_any(patterns, value).unwrap_or_else(|e| ctl::fatal(format!("Match: {e}")))
}

pub(crate) fn list_users_cmd(ctl: &Ctl, name: &str, args: &[String]) {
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
        let perms = util::join_url(&u, &[&user])
            .and_then(|uu| ctl.get_json::<Map<String, Value>>(&uu))
            .and_then(|(_, d)| Permissions::from_json(d.get("permissions")));
        match perms {
            Ok(p) => println!("{user:<12} {}", p.format()),
            Err(e) => println!("{user:<12} (ERROR={e})"),
        }
    }
}

pub(crate) fn create_user_cmd(ctl: &Ctl, name: &str, args: &[String]) {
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
    let group = fs.str("group");
    need_group(&group);
    let user = need_user(&fs);
    let perms = permissions_flag(&fs, Names::Kept);
    let u = ctl.user_url(&group, &user, &[]);
    let mut data = stdin_json(&fs);
    // command line overrides template.  If neither, default to "present".
    if let Some(p) = perms {
        data.insert("permissions".into(), p);
    } else {
        data.entry("permissions").or_insert(json!("present"));
    }
    ctl.create_json(&u, &data)
        .unwrap_or_else(|e| ctl::fatal(format!("Create user: {e}")));
}

pub(crate) fn update_user_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    // like galenectl.go, this has neither "-json" nor any validation
    let mut fs = user_flags(ctl.flags(name, " [option...]"), "update the wildcard user").flag(
        "permissions",
        OptStr,
        "",
        "permissions",
    );
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let u = ctl.user_url(&fs.str("group"), &User::from_flags(&fs), &[]);
    let perms = permissions_flag(&fs, Names::Kept);
    ctl.update_json(&u, |m| {
        if let Some(p) = perms {
            m.insert("permissions".into(), p);
        }
    })
    .unwrap_or_else(|e| ctl::fatal(format!("Update user: {e}")));
}

pub(crate) fn delete_user_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = user_flags(ctl.flags(name, " [option...]"), "delete the wildcard user");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let group = fs.str("group");
    need_group(&group);
    let user = need_user(&fs);
    ctl.delete_value(&ctl.user_url(&group, &user, &[]))
        .unwrap_or_else(|e| ctl::fatal(format!("Delete user: {e}")));
}

pub(crate) fn show_group_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = ctl.flags(name, "").flag("group", Str, "", "group `name`");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let group = fs.str("group");
    if group.is_empty() {
        ctl::fatal("Option \"-group\" is required.");
    }
    let (_, description): (_, Option<Map<String, Value>>) = ctl
        .get_json(&ctl.url(&[GROUPS, &group]))
        .unwrap_or_else(|e| ctl::fatal(format!("Get group description: {e}")));
    println!("{}", util::go_json_indented(&description));
}

pub(crate) fn list_groups_cmd(ctl: &Ctl, name: &str, args: &[String]) {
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
pub(crate) struct Token {
    username: Option<String>,
    permissions: Option<Vec<String>>,
    #[serde(rename = "includeSubgroups", default)]
    include_subgroups: bool,
    expires: Option<String>,
}

pub(crate) fn list_tokens_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = ctl
        .flags(name, " [option...]")
        .flag("group", OptStr, "", "group `name`")
        .flag("l", Bool, "false", "display token fields");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    if !fs.is_set("group") {
        ctl::fail("Option \"-group\" is required");
    }
    let u = ctl.url(&[GROUPS, &fs.str("group"), ".tokens/"]);
    let now = jiff::Timestamp::now();
    for t in get_list(ctl, &u, "tokens") {
        if !fs.bool("l") {
            println!("{t}");
            continue;
        }
        let token = util::join_url(&u, &[&t]).and_then(|uu| ctl.get_json::<Token>(&uu));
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
                        let time = written.time().unwrap_or(Time::midnight());
                        written
                            .date()
                            .to_datetime(time)
                            .strftime("%Y-%m-%d %H:%M:%S")
                            .to_string()
                    }
                }
            };
            let perms = util::format_raw_permissions(
                &tt.permissions.unwrap_or_default(),
                tt.include_subgroups,
            );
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

pub(crate) fn create_token_cmd(ctl: &Ctl, name: &str, args: &[String]) {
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
        ctl::fail("Option \"-group\" is required");
    }
    let perms = util::parse_permissions(&fs.str("permissions"), true)
        .unwrap_or_else(|e| ctl::fatal(format!("Parse permissions: {e}")));
    let mut t = Map::new();
    t.insert("permissions".into(), perms);
    t.insert(
        "expires".into(),
        json!(util::time_from_now(fs.duration("duration"))),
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
        .unwrap_or_else(|e| ctl::fatal(format!("Create token: {e}")));
    println!("{location}");
}

/// The URL of the token named by "-group" and "-token", after validation.
pub(crate) fn token_url(ctl: &Ctl, fs: &FlagSet) -> String {
    let token = fs.str("token");
    if !fs.is_set("group") || token.is_empty() {
        ctl::fail("Options \"-group\" and \"-token\" are required");
    }
    ctl.url(&[GROUPS, &fs.str("group"), ".tokens", &token])
}

pub(crate) fn token_flags(ctl: &Ctl, name: &str, token_usage: &'static str) -> FlagSet {
    ctl.flags(name, " [option...]")
        .flag("group", OptStr, "", "group `name`")
        .flag("token", Str, "", token_usage)
}

pub(crate) fn update_token_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = token_flags(ctl, name, "`token` to update")
        .flag("permissions", OptStr, "", "new token permissions")
        .flag("duration", OptDuration, "", "new token validity duration");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    let perms = permissions_flag(&fs, Names::Expanded);
    let u = token_url(ctl, &fs);
    ctl.update_json(&u, |v| {
        if let Some(p) = perms {
            v.insert("permissions".into(), p);
        }
        if fs.is_set("duration") {
            v.insert(
                "expires".into(),
                json!(util::time_from_now(fs.duration("duration"))),
            );
        }
    })
    .unwrap_or_else(|e| ctl::fatal(format!("Update token: {e}")));
}

pub(crate) fn revoke_token_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = token_flags(ctl, name, "`token` to revoke");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    ctl.update_json(&token_url(ctl, &fs), |v| {
        v.insert(
            "expires".into(),
            json!(util::time_from_now(-60_000_000_000)),
        );
    })
    .unwrap_or_else(|e| ctl::fatal(format!("Update token: {e}")));
}

pub(crate) fn delete_token_cmd(ctl: &Ctl, name: &str, args: &[String]) {
    let mut fs = token_flags(ctl, name, "`token` to delete");
    let rest = fs.parse_or_exit(args);
    no_args(&fs, &rest);
    ctl.delete_value(&token_url(ctl, &fs))
        .unwrap_or_else(|e| ctl::fatal(format!("Delete token: {e}")));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_sorted() {
        assert!(COMMANDS.is_sorted_by_key(|c| c.0));
    }
}
