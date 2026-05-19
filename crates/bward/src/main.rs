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

    /// Use the in-memory MockBackend (dev only).
    #[arg(long, global = true)]
    mock: bool,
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
        Some(Cmd::Agent) => run_agent_cmd(socket, cli.mock).await,
        None => run_tui_cmd(socket, cli.mock).await,
    }
}

async fn run_agent_cmd(socket: PathBuf, mock: bool) -> Result<()> {
    let config_path = bward_core::Config::default_path();
    let config = bward_agent::session::ConfigSource::new(config_path.clone());
    let backend: Box<dyn bward_core::Backend> = if mock {
        Box::new(bward_core::mock::MockBackend::new())
    } else {
        let store_paths = bward_bitwarden::store::StorePaths::default_xdg();
        if bward_bitwarden::backend::BitwardenBackend::has_cached_vault(&store_paths) {
            Box::new(
                bward_bitwarden::backend::BitwardenBackend::from_cache(store_paths)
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
                bward_bitwarden::backend::BitwardenBackend::new(server, email, store_paths, device_id)
                    .context("constructing BitwardenBackend")?,
            )
        }
    };
    bward_agent::run_agent(&socket, backend, config).await
}

async fn run_tui_cmd(socket: PathBuf, mock: bool) -> Result<()> {
    ensure_agent(&socket, mock).await?;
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
async fn ensure_agent(socket: &std::path::Path, mock: bool) -> Result<()> {
    if UnixStream::connect(socket).await.is_ok() { return Ok(()); }
    let exe = std::env::current_exe().context("current_exe")?;
    let mut cmd = Command::new(&exe);
    cmd.arg("--socket").arg(socket).arg("agent");
    if mock { cmd.arg("--mock"); }
    cmd.stdin(Stdio::null())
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
