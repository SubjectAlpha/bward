use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::net::UnixStream;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "bward", version, about = "Bitwarden TUI")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,

    /// Override the agent socket path.
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the long-lived agent. When spawned by the TUI, the parent uses
    /// pre_exec(setsid) so the agent ends up in its own session.
    Agent,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_env("BWARD_LOG")
            .unwrap_or_else(|_| EnvFilter::new("warn")))
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let socket = cli.socket.clone().unwrap_or_else(bward_agent::default_socket_path);

    match cli.cmd {
        Some(Cmd::Agent) => run_agent_cmd(socket).await,
        None => run_tui_cmd(socket).await,
    }
}

async fn run_agent_cmd(socket: PathBuf) -> Result<()> {
    let config_path = bward_core::Config::default_path();
    let config = bward_agent::session::ConfigSource::new(config_path);
    let backend = Box::new(bward_core::mock::MockBackend::new());
    bward_agent::run_agent(&socket, backend, config).await
}

async fn run_tui_cmd(socket: PathBuf) -> Result<()> {
    ensure_agent(&socket).await?;
    let stream = UnixStream::connect(&socket)
        .await
        .with_context(|| format!("connecting to agent at {}", socket.display()))?;
    let clipboard = bward_clipboard::select()
        .with_context(|| "no clipboard backend available (set DISPLAY or install xclip)")?;
    bward_tui::run_tui(stream, clipboard).await
}

/// If the agent socket isn't accepting connections, spawn `bward agent` in its
/// own session (via setsid in pre_exec) and wait up to 2 seconds for the
/// socket to appear.
async fn ensure_agent(socket: &std::path::Path) -> Result<()> {
    if UnixStream::connect(socket).await.is_ok() { return Ok(()); }
    let exe = std::env::current_exe().context("current_exe")?;
    let mut cmd = Command::new(&exe);
    cmd.arg("--socket").arg(socket)
        .arg("agent")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // Run setsid in the child between fork and exec, so the agent does not
    // share our controlling terminal and outlives the TUI cleanly.
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(|| {
            nix::unistd::setsid()
                .map(|_| ())
                .map_err(|errno| std::io::Error::from_raw_os_error(errno as i32))
        });
    }

    cmd.spawn()
        .with_context(|| format!("spawning {} agent", exe.display()))?;

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if UnixStream::connect(socket).await.is_ok() { return Ok(()); }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!("agent failed to come up at {}", socket.display())
}
