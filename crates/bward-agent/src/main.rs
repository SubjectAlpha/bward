use std::path::PathBuf;

use anyhow::Result;
use bward_core::mock::MockBackend;
use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "bward-agent", version)]
struct Args {
    /// Override socket path (default $XDG_RUNTIME_DIR/bward-agent.sock).
    #[arg(long)]
    socket: Option<PathBuf>,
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
    let config = bward_agent::session::ConfigSource::new(config_path);
    let backend = Box::new(MockBackend::new());
    bward_agent::run_agent(&socket, backend, config).await
}
