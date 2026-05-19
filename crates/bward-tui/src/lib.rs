//! bward-tui: ratatui frontend that talks to the agent.

pub mod app;
pub mod screens;
pub mod totp;
pub mod widgets;

use std::io;

use anyhow::Result;
use bward_clipboard::{Clipboard, Targets};
use bward_ipc::{read_message, write_message, Field, Request, Response};
use crossterm::event::{Event, EventStream};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_stream::StreamExt as _;

use crate::app::{MainState, Screen};
use crate::screens::{login, main as main_screen, mfa, setup, unlock};

pub async fn run_tui<S>(mut stream: S, mut clipboard: Box<dyn Clipboard>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let screen = decide_initial_screen(&mut stream).await?;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    stdout.execute(EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut events = EventStream::new();

    let result = drive(&mut terminal, &mut events, screen, &mut stream, clipboard.as_mut()).await;

    disable_raw_mode()?;
    terminal.backend_mut().execute(LeaveAlternateScreen)?;
    result
}

async fn decide_initial_screen<S>(stream: &mut S) -> Result<Screen>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_message(stream, &Request::Status).await?;
    let state = match read_message::<_, Response>(stream).await? {
        Response::State(s) => s,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected Status response: {other:?}"),
    };

    use bward_core::BackendState::*;
    match state {
        Unlocked => {
            let items = fetch_items(stream).await?;
            Ok(Screen::Main(MainState::new(items)))
        }
        Locked => Ok(Screen::Unlock(unlock::UnlockState::new())),
        LoggedOut => {
            write_message(stream, &Request::NeedsSetup).await?;
            let setup_resp = read_message::<_, Response>(stream).await?;
            let (needs_setup, email) = match setup_resp {
                Response::Setup { needs_setup, email, .. } => (needs_setup, email),
                Response::Error(e) => anyhow::bail!("agent: {e}"),
                other => anyhow::bail!("unexpected Setup response: {other:?}"),
            };
            if needs_setup {
                return Ok(Screen::Setup(setup::SetupState::default()));
            }
            write_message(stream, &Request::HasCachedVault).await?;
            let has_cache = match read_message::<_, Response>(stream).await? {
                Response::HasCachedVault(v) => v,
                Response::Error(e) => anyhow::bail!("agent: {e}"),
                other => anyhow::bail!("unexpected HasCachedVault response: {other:?}"),
            };
            if has_cache {
                Ok(Screen::Unlock(unlock::UnlockState::new()))
            } else {
                Ok(Screen::Login(login::LoginState::new(email.unwrap_or_default())))
            }
        }
    }
}

async fn drive<B, S>(
    terminal: &mut Terminal<B>,
    events: &mut EventStream,
    mut screen: Screen,
    stream: &mut S,
    clipboard: &mut dyn Clipboard,
) -> Result<()>
where
    B: ratatui::backend::Backend,
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        terminal.draw(|f| render_screen(f, &screen))?;
        let Some(event) = events.next().await else { break };
        let event = event?;
        let Event::Key(key) = event else { continue };

        let next = match &mut screen {
            Screen::Setup(s) => handle_setup(s, key, stream).await?,
            Screen::Login(s) => handle_login(s, key, stream).await?,
            Screen::Mfa(s)   => handle_mfa(s, key, stream).await?,
            Screen::Unlock(s) => handle_unlock(s, key, stream).await?,
            Screen::Main(s)  => handle_main(s, key, stream, clipboard).await?,
        };
        match next {
            Transition::Stay => {}
            Transition::Goto(new_screen) => screen = new_screen,
            Transition::Quit => break,
        }
    }
    Ok(())
}

fn render_screen(f: &mut ratatui::prelude::Frame<'_>, screen: &Screen) {
    match screen {
        Screen::Setup(s)  => setup::render(f, s),
        Screen::Login(s)  => login::render(f, s),
        Screen::Mfa(s)    => mfa::render(f, s),
        Screen::Unlock(s) => unlock::render(f, s),
        Screen::Main(s)   => main_screen::render(f, s),
    }
}

enum Transition {
    Stay,
    Goto(Screen),
    Quit,
}

async fn handle_setup<S>(state: &mut setup::SetupState, key: crossterm::event::KeyEvent, stream: &mut S) -> Result<Transition>
where S: AsyncRead + AsyncWrite + Unpin,
{
    match setup::handle_key(state, key) {
        setup::SetupAction::None => Ok(Transition::Stay),
        setup::SetupAction::Abort => Ok(Transition::Quit),
        setup::SetupAction::Submit { server, email } => {
            write_message(stream, &Request::SetupConfig { server, email: email.clone() }).await?;
            match read_message::<_, Response>(stream).await? {
                Response::Ok => Ok(Transition::Goto(Screen::Login(login::LoginState::new(email)))),
                Response::Error(e) => { state.error = Some(e); Ok(Transition::Stay) }
                other => anyhow::bail!("unexpected SetupConfig response: {other:?}"),
            }
        }
    }
}

async fn handle_login<S>(state: &mut login::LoginState, key: crossterm::event::KeyEvent, stream: &mut S) -> Result<Transition>
where S: AsyncRead + AsyncWrite + Unpin,
{
    match login::handle_key(state, key) {
        login::LoginAction::None => Ok(Transition::Stay),
        login::LoginAction::Abort => Ok(Transition::Quit),
        login::LoginAction::Submit { password } => {
            // The agent reads server URL from its own config (set during Setup),
            // so the TUI doesn't need to send it here. Sent as empty for now;
            // a future B2/B4 task may revisit this.
            write_message(stream, &Request::Login {
                email: state.email.clone(),
                server: String::new(),
                password,
            }).await?;
            match read_message::<_, Response>(stream).await? {
                Response::State(bward_core::BackendState::Unlocked) => {
                    let items = fetch_items(stream).await?;
                    Ok(Transition::Goto(Screen::Main(MainState::new(items))))
                }
                Response::MfaRequired(methods) => {
                    Ok(Transition::Goto(Screen::Mfa(mfa::MfaState::new(methods))))
                }
                Response::Error(e) => { state.error = Some(e); state.password.clear(); Ok(Transition::Stay) }
                other => anyhow::bail!("unexpected Login response: {other:?}"),
            }
        }
    }
}

async fn handle_mfa<S>(state: &mut mfa::MfaState, key: crossterm::event::KeyEvent, stream: &mut S) -> Result<Transition>
where S: AsyncRead + AsyncWrite + Unpin,
{
    match mfa::handle_key(state, key) {
        mfa::MfaAction::None => Ok(Transition::Stay),
        mfa::MfaAction::Abort => Ok(Transition::Quit),
        mfa::MfaAction::Submit { code, method, trust_device } => {
            write_message(stream, &Request::SubmitMfa { code, method, trust_device }).await?;
            match read_message::<_, Response>(stream).await? {
                Response::State(bward_core::BackendState::Unlocked) => {
                    let items = fetch_items(stream).await?;
                    Ok(Transition::Goto(Screen::Main(MainState::new(items))))
                }
                Response::Error(e) => { state.error = Some(e); state.code.clear(); Ok(Transition::Stay) }
                other => anyhow::bail!("unexpected SubmitMfa response: {other:?}"),
            }
        }
    }
}

async fn handle_unlock<S>(state: &mut unlock::UnlockState, key: crossterm::event::KeyEvent, stream: &mut S) -> Result<Transition>
where S: AsyncRead + AsyncWrite + Unpin,
{
    match unlock::handle_key(state, key) {
        unlock::UnlockAction::None => Ok(Transition::Stay),
        unlock::UnlockAction::Abort => Ok(Transition::Quit),
        unlock::UnlockAction::Submit { password } => {
            write_message(stream, &Request::Unlock { password }).await?;
            match read_message::<_, Response>(stream).await? {
                Response::State(bward_core::BackendState::Unlocked) => {
                    let items = fetch_items(stream).await?;
                    Ok(Transition::Goto(Screen::Main(MainState::new(items))))
                }
                Response::Error(e) => { state.error = Some(e); state.password.clear(); Ok(Transition::Stay) }
                other => anyhow::bail!("unexpected Unlock response: {other:?}"),
            }
        }
    }
}

async fn handle_main<S>(state: &mut MainState, key: crossterm::event::KeyEvent, stream: &mut S, clipboard: &mut dyn Clipboard) -> Result<Transition>
where S: AsyncRead + AsyncWrite + Unpin,
{
    use crossterm::event::KeyCode::*;
    match key.code {
        Char('q') | Esc => Ok(Transition::Quit),
        Char('j') | Down => { state.move_down(); Ok(Transition::Stay) }
        Char('k') | Up   => { state.move_up();   Ok(Transition::Stay) }
        Char('p') => { copy_main(state, stream, clipboard, Field::Password, "password").await?; Ok(Transition::Stay) }
        Char('u') => { copy_main(state, stream, clipboard, Field::Username, "username").await?; Ok(Transition::Stay) }
        _ => Ok(Transition::Stay),
    }
}

async fn copy_main<S>(
    state: &mut MainState,
    stream: &mut S,
    clipboard: &mut dyn Clipboard,
    field: Field,
    label: &str,
) -> Result<()>
where S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(id) = state.selected_id().cloned() else { return Ok(()); };
    write_message(stream, &Request::GetSecret { item_id: id, field }).await?;
    match read_message::<_, Response>(stream).await? {
        Response::Secret(s) => {
            clipboard.copy(&s, Targets::BOTH).map_err(|e| anyhow::anyhow!("clipboard: {e}"))?;
            state.status = Some(format!("copied {label} to CLIPBOARD+PRIMARY"));
        }
        Response::Error(e) => state.status = Some(format!("error: {e}")),
        other => state.status = Some(format!("unexpected response: {other:?}")),
    }
    Ok(())
}

async fn fetch_items<S>(stream: &mut S) -> Result<Vec<bward_core::VaultItemSummary>>
where S: AsyncRead + AsyncWrite + Unpin,
{
    write_message(stream, &Request::ListItems).await?;
    match read_message::<_, Response>(stream).await? {
        Response::Items(v) => Ok(v),
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected ListItems response: {other:?}"),
    }
}
