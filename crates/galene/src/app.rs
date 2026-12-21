//! What a program built on Galène adds to it.

use std::sync::OnceLock;

use axum::Router;
use rust_embed::EmbeddedFile;

use crate::Server;

/// What a program built on Galène adds to it, given to [`main`](crate::main).
///
/// `App::default()` is Galène alone. An app fills in the parts it changes and takes the rest from
/// the default. The functions are plain `fn` pointers: they are called from any thread, while the
/// server runs.
///
/// # Examples
///
/// A server with a route of its own, whose clients may not join the group `accounts`:
///
/// ```no_run
/// use axum::Router;
/// use axum::routing::get;
///
/// fn routes() -> Router {
///     Router::new().route("/hello", get(|| async { "hello" }))
/// }
///
/// galene::main(galene::App {
///     name: "myapp",
///     routes,
///     joinable: |group| group != "accounts",
///     ..galene::App::default()
/// });
/// ```
#[expect(
    clippy::exhaustive_structs,
    reason = "an app names its parts in a struct literal, and `..App::default()` for the rest"
)]
pub struct App {
    /// The program's name, as the usage text and the startup line show it. Log lines at the info
    /// level are shown for targets that start with it or with `galene`; other crates log errors
    /// only.
    pub name: &'static str,
    /// The built-in web UI, served when there is no `-static` directory: a file by its path
    /// relative to the root (`index.html`, `css/app.css`), or `None` if it has none. A
    /// `rust-embed` type's `get` fits.
    pub asset: fn(&str) -> Option<EmbeddedFile>,
    /// More HTTP routes, tried before the static files. A route with the same path as one of
    /// Galène's makes [`web::router`](crate::web::router) panic; a fixed path takes precedence
    /// over Galène's wildcard ones, such as `/group/{*rest}`.
    pub routes: fn() -> Router,
    /// Where `/` redirects when the web UI has no `index.html`.
    pub home: Option<&'static str>,
    /// The codecs (Galène's names: `vp8`, `opus`, ...) of the group of this name when its
    /// description lists none; an empty list means Galène's default, VP8 and Opus.
    pub codecs: fn(&str) -> Vec<String>,
    /// Whether clients may join the group of this name at all; the others look as if they
    /// didn't exist. For a group that only holds accounts, or settings for its subgroups. The
    /// recorder joins any group.
    pub joinable: fn(&str) -> bool,
    /// Runs once, when the configuration directories are set and before the server listens.
    pub init: fn(&Server),
}

impl Default for App {
    /// Galène alone.
    fn default() -> Self {
        App {
            name: "galene",
            asset: |_| None,
            routes: Router::new,
            home: None,
            codecs: |_| vec![],
            joinable: |_| true,
            init: |_| {},
        }
    }
}

static APP: OnceLock<App> = OnceLock::new();

/// The app the server runs, as [`main`](crate::main) or [`set_app`] set it, or Galène alone if
/// neither has yet; that first call fixes it.
pub fn app() -> &'static App {
    APP.get_or_init(App::default)
}

/// Sets the app, for tests; [`main`](crate::main) sets it otherwise.
///
/// The first app set stays: a later call does nothing, and so does a call after the first
/// [`app`], which sets Galène alone. So a test sets it before anything serves a request.
pub fn set_app(app: App) {
    let _ = APP.set(app);
}
