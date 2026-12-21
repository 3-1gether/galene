//! The server's main: its command line, its start and its end.

use std::path::PathBuf;
use std::time::{Duration, Instant};
use std::{env, process};

use galene_config::throttle;
use galene_ice::{IceConfig, TransportPolicy};
use log::LevelFilter;
use parking_lot::Mutex;
use rustls::crypto::ring;
use tokio::signal::unix::{self, SignalKind};
use tokio::{runtime, signal, task, time};

use crate::flags::{self, UdpPorts};
use crate::logger::{self, Logger};
use crate::server::SERVER;
use crate::{App, Server, config, group, udpmux, web};

/// Runs the server, as Galène's `main` does: reads the command line, and serves until SIGINT or
/// SIGTERM.
///
/// `app` becomes the [`App`] (see [`set_app`](crate::set_app)). It loads the configuration,
/// starts the built-in TURN server if `-turn` asks for one, and refreshes the groups and the ICE
/// servers in the background. On SIGINT or SIGTERM it locks every group, kicks its clients out
/// and returns. On a bad command line it prints the usage and exits the process with status 2;
/// if it can't listen, or bind the `-udp-range` port, with status 1.
///
/// # Panics
///
/// If it is called twice in a process, or after `init_test_server`; and if the tokio runtime or
/// the SIGTERM handler can't be made.
pub fn main(app: App) {
    crate::set_app(app);
    #[cfg(target_os = "linux")]
    {
        use nix::sys::prctl;
        use nix::sys::resource::{self, Resource};
        // Some glibcs (Ubuntu's 2.43) ask for transparent huge pages for every malloc arena, so
        // each thread's first allocation pins 2 MiB: 10 of an idle server's 12 MiB of heap on a
        // Pi. Done before the runtime starts its worker threads, which create those arenas.
        let _ = prctl::set_thp_disable(true);
        // The limit on open files, often 1024, raised as far as this process may: a call takes
        // dozens, and a server out of them can't answer anyone.
        if let Ok((soft, hard)) = resource::getrlimit(Resource::RLIMIT_NOFILE)
            && soft < hard
        {
            let _ = resource::setrlimit(Resource::RLIMIT_NOFILE, hard, hard);
        }
    }
    runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(run());
}

async fn run() {
    let _ = log::set_logger(&Logger).map(|()| log::set_max_level(LevelFilter::Info));
    throttle::enable();
    #[allow(
        deprecated,
        reason = "the non-deprecated provider needs aws-lc; ring keeps the build C-free"
    )]
    let _ = ring::default_provider().install_default();
    let flags = match flags::parse(env::args().skip(1)) {
        Ok(f) => f,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("{}", logger::without_addresses(&e));
            }
            eprintln!("{}", flags::usage(crate::app().name));
            process::exit(2);
        }
    };
    let udp_ports = flags::parse_udp_ports(&flags.udp_range).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let udp_ports = match udp_ports {
        UdpPorts::Any => None,
        UdpPorts::Range(range) => Some(range),
        UdpPorts::Mux(port) => {
            if let Err(e) = udpmux::start(port).await {
                eprintln!("UDP: {e}");
                process::exit(1);
            }
            None
        }
    };

    let data_dir = PathBuf::from(&flags.data);
    let policy = if flags.relay_only {
        TransportPolicy::Relay
    } else {
        TransportPolicy::All
    };
    let ice = IceConfig::new(&data_dir, &flags.turn, policy);
    let srv = Server {
        groups_dir: PathBuf::from(&flags.groups),
        recordings_dir: PathBuf::from(&flags.recordings),
        static_dir: (!flags.static_dir.is_empty()).then(|| PathBuf::from(&flags.static_dir)),
        insecure: flags.insecure,
        udp_ports,
        ice,
        ice_cache: Mutex::default(),
        data_dir,
    };
    if SERVER.set(srv).is_err() {
        unreachable!("main runs once");
    }
    config::init(&crate::server().groups_dir, &crate::server().data_dir);
    (crate::app().init)(crate::server());

    // Starts the built-in TURN server if required.
    crate::server().ice.update().await;
    crate::server().refresh_ice().await;
    tokio::spawn(async {
        loop {
            time::sleep(Duration::from_secs(30)).await;
            crate::server().refresh_ice().await;
        }
    });
    task::spawn_blocking(group::update);
    tokio::spawn(async {
        let mut tick = time::interval(Duration::from_secs(15 * 60));
        tick.tick().await;
        loop {
            tick.tick().await;
            let _ = task::spawn_blocking(|| {
                group::update();
                config::expire_tokens();
            })
            .await;
        }
    });
    tokio::spawn(async {
        loop {
            relay_test().await;
            time::sleep(Duration::from_secs(12 * 3600)).await;
        }
    });

    let serving = web::serve(&flags.http);
    tokio::select! {
        r = serving => if let Err(e) = r {
            log::info!("Server: {e}");
            process::exit(1);
        },
        _ = shutdown_signal() => {
            group::shutdown("server is shutting down");
            time::sleep(Duration::from_millis(500)).await;
        }
    }
    let _ = crate::server().ice.turn_server().stop().await;
}

async fn relay_test() {
    let start = Instant::now();
    match crate::server()
        .ice
        .relay_test(Duration::from_secs(20))
        .await
    {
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
    let ctrl_c = signal::ctrl_c();
    let mut term = unix::signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = ctrl_c => {}
        _ = term.recv() => {}
    }
}
