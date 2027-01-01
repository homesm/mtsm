//! mtsm: HomeSM's Matter system manager.
//!
//! `mtsm [serve] [--config <file>]` runs the controller with its web UI, HTTP API, the Matter
//! server WebSocket and MQTT. `mtsm module …` runs it as HomeSM's Matter module.

mod api;
mod app;
mod auth;
mod compat;
mod config;
// What each endpoint of a node is and does (MQTT uses it; other interfaces may).
#[cfg_attr(not(feature = "mqtt"), allow(dead_code))]
mod describe;
#[cfg(feature = "homesm-module")]
mod homesm;
mod http_client;
mod logging;
mod memory;
#[cfg(feature = "mqtt")]
mod mqtt;
mod qr;
mod storage;
mod ui;
mod view;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tracing::{error, info, warn};

use crate::config::Config;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// A backup to restore at the next start, in the data folder.
pub const RESTORE_FILE: &str = "mtsm.sqlite.restore";

static OP: AtomicU64 = AtomicU64::new(1);

/// A new operation id (for commissioning progress).
pub fn cr_op() -> u64 {
    OP.fetch_add(1, Ordering::Relaxed)
}

/// Checks that bytes are an mtsm database.
pub fn check_backup(b: &[u8]) -> Result<(), String> {
    if b.len() < 100 || &b[..16] != b"SQLite format 3\0" {
        return Err("this is not an mtsm backup (not a database)".into());
    }
    let app_id = u32::from_be_bytes([b[68], b[69], b[70], b[71]]);
    if i64::from(app_id) != storage::APPLICATION_ID {
        return Err("this database is not an mtsm backup".into());
    }
    Ok(())
}

enum Outcome {
    Restart,
    Exit(i32),
}

fn usage() -> &'static str {
    "usage: mtsm [serve] [--config <file>]\n       mtsm check-config --config <file>\n       mtsm version\n       mtsm module --endpoint <socket> --data <dir>   (HomeSM's Matter module)"
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// The configuration file to use when none is given.
fn default_config_path() -> PathBuf {
    if cfg!(windows) {
        config::default_data_dir().join("mtsm.toml")
    } else {
        let etc = PathBuf::from("/etc/mtsm/mtsm.toml");
        if etc.exists() {
            etc
        } else {
            PathBuf::from("mtsm.toml")
        }
    }
}

fn load_config(path: &Path, explicit: bool) -> Result<Config, String> {
    if path.exists() {
        return Config::load(path);
    }
    if explicit {
        return Err(format!("{} does not exist", path.display()));
    }
    let mut c = Config::default();
    if cfg!(windows) {
        // The double-clicked program: the UI on this PC only, data next to the file.
        c.api.listen = std::net::SocketAddr::from(([127, 0, 0, 1], 5580));
        c.data_dir = config::default_data_dir();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = c.save(path);
    }
    Ok(c)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("serve");
    match cmd {
        "version" | "--version" | "-V" => {
            println!("mtsm {VERSION}");
            return;
        }
        "help" | "--help" | "-h" => {
            println!("{}", usage());
            return;
        }
        "module" => {
            #[cfg(feature = "homesm-module")]
            {
                std::process::exit(homesm::run(&args[2..]));
            }
            #[cfg(not(feature = "homesm-module"))]
            {
                eprintln!("this build of mtsm has no HomeSM module role");
                std::process::exit(2);
            }
        }
        "check-config" => {
            let path = arg_value(&args, "--config")
                .map(PathBuf::from)
                .unwrap_or_else(default_config_path);
            match Config::load(&path) {
                Ok(_) => println!("{} is valid", path.display()),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
            return;
        }
        "serve" => {}
        other if other.starts_with("--") => {}
        other => {
            eprintln!("unknown command {other}\n{}", usage());
            std::process::exit(2);
        }
    }
    let explicit = arg_value(&args, "--config");
    // The Windows program started with a double-click: open the browser, keep the window open
    // when it stops with an error.
    let double_clicked = cfg!(windows) && args.len() == 1;
    let path = explicit
        .clone()
        .map(PathBuf::from)
        .unwrap_or_else(default_config_path);
    let first = match load_config(&path, explicit.is_some()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    logging::init(
        &first.log.level,
        std::io::IsTerminal::is_terminal(&std::io::stderr()),
    );
    info!("mtsm {VERSION} starting (configuration {})", path.display());
    loop {
        let cfg = match load_config(&path, explicit.is_some()) {
            Ok(c) => c,
            Err(e) => {
                error!("{e}");
                std::process::exit(1);
            }
        };
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(4)
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                error!("cannot start the runtime: {e}");
                std::process::exit(1);
            }
        };
        let outcome = rt.block_on(serve(cfg, path.clone(), double_clicked));
        // Dropping the runtime ends every task and closes every socket of this run.
        rt.shutdown_timeout(Duration::from_secs(3));
        match outcome {
            Outcome::Restart => {
                info!("restarting");
                continue;
            }
            Outcome::Exit(code) => {
                if double_clicked && code != 0 {
                    eprintln!("mtsm stopped. Press Enter to close this window.");
                    let _ = std::io::stdin().read_line(&mut String::new());
                }
                std::process::exit(code)
            }
        }
    }
}

/// Moves a restored backup into place before the database is opened.
fn apply_restore(dir: &Path) {
    let restore = dir.join(RESTORE_FILE);
    if !restore.exists() {
        return;
    }
    let db = dir.join("mtsm.sqlite");
    let aside = dir.join("mtsm.sqlite.before-restore");
    let _ = std::fs::remove_file(&aside);
    if db.exists()
        && let Err(e) = std::fs::rename(&db, &aside)
    {
        error!("cannot move the database aside for the restore: {e}");
        return;
    }
    for ext in ["mtsm.sqlite-wal", "mtsm.sqlite-shm"] {
        let _ = std::fs::remove_file(dir.join(ext));
    }
    match std::fs::rename(&restore, &db) {
        Ok(()) => info!(
            "restored the backup; the previous database is {}",
            aside.display()
        ),
        Err(e) => {
            error!("cannot put the backup in place: {e}");
            let _ = std::fs::rename(&aside, &db);
        }
    }
}

/// The browser was opened once already (a restart does not open it again).
static BROWSER_OPENED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn serve(cfg: Config, config_path: PathBuf, open_browser: bool) -> Outcome {
    apply_restore(&cfg.data_dir);
    let (db, restored) = match storage::Db::open(&cfg.data_dir) {
        Ok(x) => x,
        Err(e) => {
            error!("{e}");
            return Outcome::Exit(1);
        }
    };
    let settings = restored.settings.clone();
    let mdns = match mtsm_discovery::mdns::Mdns::start(mtsm_discovery::mdns::MdnsConfig {
        interfaces: if cfg.matter.interfaces.is_empty() {
            None
        } else {
            Some(cfg.matter.interfaces.clone())
        },
        ..mtsm_discovery::mdns::MdnsConfig::default()
    }) {
        Ok(m) => Some(m),
        Err(e) => {
            warn!("mDNS is not available ({e}); devices can only be reached at known addresses");
            None
        }
    };
    let ctrl_config = mtsm_stack::ControllerConfig {
        udp_port: cfg.matter.udp_port,
        min_interval_floor_s: 0,
        max_interval_ceiling_s: cfg.matter.max_report_interval_s,
        attestation: if cfg.matter.attestation == "strict" {
            mtsm_stack::commission::AttestationPolicy::Strict
        } else {
            mtsm_stack::commission::AttestationPolicy::Warn
        },
        country: {
            let b = cfg.matter.country.to_ascii_uppercase().into_bytes();
            [
                b.first().copied().unwrap_or(b'X'),
                b.get(1).copied().unwrap_or(b'X'),
            ]
        },
        fabric_label: cfg.matter.fabric_label.clone(),
        vendor_id: cfg.matter.vendor_id,
    };
    let ctrl = match mtsm_stack::Controller::start(ctrl_config, Arc::new(db.clone()), restored, mdns).await {
        Ok(c) => c,
        Err(e) => {
            error!("the controller cannot start: {e}");
            return Outcome::Exit(1);
        }
    };
    if cfg.matter.bluetooth {
        match tokio::time::timeout(Duration::from_secs(10), mtsm_discovery::ble::Central::new()).await {
            Ok(Ok(central)) => {
                info!("Bluetooth commissioning is available");
                ctrl.set_bluetooth(central);
            }
            Ok(Err(e)) => info!("Bluetooth commissioning is not available: {e}"),
            Err(_) => info!("Bluetooth commissioning is not available: the adapter did not answer"),
        }
    }
    for n in ctrl.networks() {
        info!(
            "network {:016X} {:?} (fabric {:016X}): {} nodes",
            n.id, n.name, n.fabric_id, n.nodes
        );
    }
    info!("Matter on UDP port {:?}", ctrl.stack().local_port());
    let (restart, mut restart_rx) = tokio::sync::watch::channel(false);
    let (renamed, _) = tokio::sync::broadcast::channel(64);
    let auth = auth::Auth::new(cfg.api.open_access, db.clone(), &cfg.data_dir, &settings);
    let app = Arc::new(app::App {
        ctrl: ctrl.clone(),
        db: db.clone(),
        config: RwLock::new(cfg.clone()),
        config_path: Some(config_path),
        started: Instant::now(),
        version: VERSION,
        node_events: Mutex::new(std::collections::VecDeque::new()),
        auth,
        restart,
        renamed,
    });
    app.spawn_history();
    #[cfg(feature = "mqtt")]
    if cfg.mqtt.enabled {
        mqtt::spawn(app.clone());
    }
    let listener = match tokio::net::TcpListener::bind(cfg.api.listen).await {
        Ok(l) => l,
        Err(e) => {
            error!("cannot listen on {}: {e}", cfg.api.listen);
            return Outcome::Exit(1);
        }
    };
    info!(
        "web UI and API on http://{}{}",
        cfg.api.listen,
        if cfg.api.matter_server {
            " (Matter server WebSocket at /ws)"
        } else {
            ""
        }
    );
    if open_browser && cfg.api.ui && !BROWSER_OPENED.swap(true, Ordering::Relaxed) {
        let url = format!("http://127.0.0.1:{}/", cfg.api.listen.port());
        if let Err(e) = std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", &url])
            .spawn()
        {
            warn!("cannot open the browser at {url}: {e}");
        }
    }
    let router = api::router(app.clone(), cfg.api.matter_server, cfg.api.ui && ui::present());
    let wants_restart = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = wants_restart.clone();
    let stop = async move {
        tokio::select! {
            _ = shutdown_signal() => {}
            r = restart_rx.changed() => {
                if r.is_ok() && *restart_rx.borrow() {
                    flag.store(true, Ordering::Relaxed);
                }
            }
        }
    };
    let served = axum::serve(listener, router).with_graceful_shutdown(stop).await;
    if let Err(e) = served {
        error!("the server stopped: {e}");
    }
    ctrl.flush_all();
    db.flush();
    if wants_restart.load(Ordering::Relaxed) {
        Outcome::Restart
    } else {
        Outcome::Exit(0)
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
    info!("stopping");
}
