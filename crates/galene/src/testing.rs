//! Helpers for in-process tests, Galène's and an app's (feature `test-support`).

use std::path::Path;

use galene_config::throttle;
use galene_ice::{IceConfig, TransportPolicy};
use parking_lot::Mutex as SyncMutex;
use tokio::sync::{Mutex, MutexGuard};

use crate::Server;
use crate::server::SERVER;

/// The lock that tests touching the server's globals (group registry, configuration
/// directories) hold, so that they run one at a time, as Go runs a package's tests.
///
/// Async tests take it with `SERIAL.lock().await`, others with [`serial_test`]. An app's tests
/// take it too, with the feature `test-support`.
pub static SERIAL: Mutex<()> = Mutex::const_new(());

/// Takes [`SERIAL`] in a synchronous test, until the guard is dropped.
///
/// # Panics
///
/// If called from async code, as tokio's `blocking_lock` does: an async test awaits
/// `SERIAL.lock()` instead.
pub fn serial_test() -> MutexGuard<'static, ()> {
    SERIAL.blocking_lock()
}

/// Makes the server for in-process tests, as Galène's tests call `Serve` once.
///
/// `static_dir` is its data, groups, recordings and static directory alike, and it has no TURN
/// server. Later calls keep the first server; each call clears the record of wrong passwords
/// ([`galene_config::throttle::reset`]).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "Galène's tests and an app's call it as Go's tests set the server up"
)]
pub fn init_test_server(insecure: bool, static_dir: &Path) {
    throttle::reset(); // each test from no failed passwords
    SERVER.get_or_init(|| Server {
        data_dir: static_dir.into(),
        groups_dir: static_dir.into(),
        recordings_dir: static_dir.into(),
        static_dir: Some(static_dir.into()),
        insecure,
        udp_ports: None,
        ice: IceConfig::new(static_dir, "", TransportPolicy::All),
        ice_cache: SyncMutex::default(),
    });
}
