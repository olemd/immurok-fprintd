//! immurok-fprintd — answers fprintd's D-Bus API (`net.reactivated.Fprint`)
//! with the immurok BLE fingerprint key, by talking to `immurok-daemon`.
//!
//! In production it replaces fprintd's binary through a systemd drop-in on
//! `fprintd.service` (see `packaging/`), so pam_fprintd, GNOME Settings, GDM
//! and the polkit actions from the distribution's fprintd package keep
//! working unchanged.
//!
//! Usage:
//!   immurok-fprintd                 system bus, production defaults
//!   immurok-fprintd --session ...   session bus, development mode
//!
//! Options:
//!   --session            serve on the session bus (dev/testing; see Config::dev_mode)
//!   --socket-dir DIR     daemon socket directory  [/run/immurok]
//!   --owner-file PATH    daemon's owner record    [/var/lib/immurok/owner]
//!   --state-dir DIR      our state directory      [/var/lib/immurok-fprintd]

mod caller;
mod daemon;
mod device;
mod fingers;
mod polkit;
mod users;

use std::path::PathBuf;

use device::{BUS_NAME, Config, DEVICE_PATH, Device, MANAGER_PATH, Manager};

struct Args {
    session: bool,
    socket_dir: PathBuf,
    owner_file: PathBuf,
    state_dir: PathBuf,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        session: false,
        socket_dir: PathBuf::from("/run/immurok"),
        owner_file: PathBuf::from("/var/lib/immurok/owner"),
        state_dir: PathBuf::from("/var/lib/immurok-fprintd"),
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().ok_or(format!("{name} needs a value"));
        match a.as_str() {
            "--session" => args.session = true,
            "--socket-dir" => args.socket_dir = value(&a)?.into(),
            "--owner-file" => args.owner_file = value(&a)?.into(),
            "--state-dir" => args.state_dir = value(&a)?.into(),
            "-h" | "--help" => {
                println!(
                    "usage: immurok-fprintd [--session] [--socket-dir DIR] [--owner-file PATH] [--state-dir DIR]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(args)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .without_time() // journald timestamps already
        .with_writer(std::io::stderr)
        .init();

    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("immurok-fprintd: {e}");
            std::process::exit(2);
        }
    };

    let config = Config {
        socket_dir: args.socket_dir,
        owner_file: args.owner_file,
        finger_map: args.state_dir.join("fingers.json"),
        dev_mode: args.session,
    };
    if config.dev_mode {
        tracing::warn!(
            "development mode: session bus, relaxed socket trust, no polkit for own uid"
        );
    }

    let builder = if args.session {
        zbus::connection::Builder::session()
    } else {
        zbus::connection::Builder::system()
    };
    // Serve the objects first, then take the name: a client activated by
    // the name must find the objects already there.
    let built = builder
        .serve_at(MANAGER_PATH, Manager)
        .serve_at(DEVICE_PATH, Device::new(config))
        .name(BUS_NAME)
        .build()
        .await;
    let _conn = match built {
        Ok(c) => c,
        Err(e) => {
            // E.g. the real fprintd already owns the name.
            tracing::error!("cannot serve {BUS_NAME}: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!("serving {BUS_NAME}");

    // Run until systemd stops us.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    tracing::info!("shutting down");
}
