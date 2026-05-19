use std::path::PathBuf;

use anyhow::{Context, Result};
use bward_bitwarden::backend::BitwardenBackend;
use bward_bitwarden::store::StorePaths;
use bward_core::Backend;
use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "bward-agent", version)]
struct Args {
    /// Override socket path (default $XDG_RUNTIME_DIR/bward-agent.sock).
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Use the in-memory MockBackend instead of real Bitwarden (dev only).
    #[arg(long)]
    mock: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_env("BWARD_LOG")
            .unwrap_or_else(|_| EnvFilter::new("info")))
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    let socket = args.socket.unwrap_or_else(bward_agent::default_socket_path);
    let config_path = bward_core::Config::default_path();
    let config = bward_agent::session::ConfigSource::new(config_path.clone());

    let backend: Box<dyn Backend> = if args.mock {
        Box::new(bward_core::mock::MockBackend::new())
    } else {
        let store_paths = StorePaths::default_xdg();
        if BitwardenBackend::has_cached_vault(&store_paths) {
            Box::new(
                BitwardenBackend::from_cache(store_paths)
                    .context("loading cached vault")?,
            )
        } else {
            // No cache: agent starts in LoggedOut state. The TUI walks the
            // user through Setup → Login; login() receives real server/email
            // via the IPC payload and overwrites the placeholder values.
            let cfg_opt = bward_core::Config::load_from(&config_path).ok().flatten();
            let device_id = if let Some(mut cfg) = cfg_opt.clone() {
                cfg.ensure_device_id(&config_path).context("device id")?
            } else {
                // No config yet: mint a UUID just for this session. Config
                // will be written by SetupConfig; we don't persist this ID until
                // the user runs Setup. Acceptable: first run before setup is
                // ephemeral anyway.
                uuid::Uuid::new_v4().to_string()
            };
            let server = cfg_opt.as_ref()
                .map(|c| c.server_url.as_str())
                .unwrap_or("https://placeholder.invalid");
            let email = cfg_opt.as_ref().map(|c| c.email.as_str()).unwrap_or("");
            Box::new(
                BitwardenBackend::new(server, email, store_paths, device_id)
                    .context("constructing BitwardenBackend")?,
            )
        }
    };

    bward_agent::run_agent(&socket, backend, config).await
}
