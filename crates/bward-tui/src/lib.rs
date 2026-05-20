//! bward-tui: ratatui frontend that talks to the agent.

pub mod app;
pub mod recovery;
pub mod screens;
pub mod totp;
pub mod widgets;

use std::io;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use bward_clipboard::{Clipboard, Targets};
use bward_ipc::{Field, Request, Response, read_message, write_message};
use crossterm::ExecutableCommand;
use crossterm::event::{Event, EventStream};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::net::UnixStream;
use tokio_stream::StreamExt as _;

use crate::app::{MainState, Pane, Screen, handle_search_key};
use crate::screens::{
    agent_died, confirm, kind_picker, login, main as main_screen, mfa, setup, unlock,
};
use crate::widgets::{
    DetailState, FieldKey, FormAction, FormState, ItemFilter, Toast, TotpDisplay, TreeAction,
    TreeWidget,
};

pub async fn run_tui(
    socket_path: PathBuf,
    mock: bool,
    mut clipboard: Box<dyn Clipboard>,
) -> Result<()> {
    let mut stream = UnixStream::connect(&socket_path).await?;
    let screen = decide_initial_screen(&mut stream).await?;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    stdout.execute(EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut events = EventStream::new();
    let result = drive(
        &mut terminal,
        &mut events,
        screen,
        &mut stream,
        clipboard.as_mut(),
        socket_path.clone(),
        mock,
    )
    .await;

    disable_raw_mode()?;
    terminal.backend_mut().execute(LeaveAlternateScreen)?;
    result
}

async fn decide_initial_screen(stream: &mut UnixStream) -> Result<Screen> {
    use bward_core::BackendState::*;
    write_message(stream, &Request::Status).await?;
    let state = match read_message::<_, Response>(stream).await? {
        Response::State(s) => s,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected Status response: {other:?}"),
    };
    match state {
        Unlocked => Ok(Screen::Main(load_main(stream).await?)),
        Locked => Ok(Screen::Unlock(unlock::UnlockState::new())),
        LoggedOut => {
            write_message(stream, &Request::NeedsSetup).await?;
            let setup_resp = read_message::<_, Response>(stream).await?;
            let (needs_setup, email) = match setup_resp {
                Response::Setup {
                    needs_setup, email, ..
                } => (needs_setup, email),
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
                Ok(Screen::Login(login::LoginState::new(
                    email.unwrap_or_default(),
                )))
            }
        }
    }
}

async fn fetch_tree_data(
    stream: &mut UnixStream,
) -> Result<(Vec<bward_core::Folder>, Vec<bward_core::Organization>)> {
    write_message(stream, &Request::ListFolders).await?;
    let folders = match read_message::<_, Response>(stream).await? {
        Response::Folders(v) => v,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected ListFolders response: {other:?}"),
    };
    write_message(stream, &Request::ListOrganizations).await?;
    let orgs = match read_message::<_, Response>(stream).await? {
        Response::Organizations(v) => v,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected ListOrganizations response: {other:?}"),
    };
    Ok((folders, orgs))
}

async fn load_main(stream: &mut UnixStream) -> Result<MainState> {
    write_message(stream, &Request::ListItems).await?;
    let items = match read_message::<_, Response>(stream).await? {
        Response::Items(v) => v,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected ListItems response: {other:?}"),
    };
    let (folders, orgs) = fetch_tree_data(stream).await?;
    let mut tree = TreeWidget::from_data(&folders, &orgs);
    let trash = items.iter().filter(|i| i.deleted).count();
    tree.set_trash_count(trash);
    Ok(MainState::new(items, tree))
}

async fn drive<B>(
    terminal: &mut Terminal<B>,
    events: &mut EventStream,
    mut screen: Screen,
    stream: &mut UnixStream,
    clipboard: &mut dyn Clipboard,
    socket: PathBuf,
    mock: bool,
) -> Result<()>
where
    B: ratatui::backend::Backend,
{
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        terminal.draw(|f| render_screen(f, &screen))?;

        tokio::select! {
            _ = tick.tick() => {
                if let Screen::Main(m) = &mut screen {
                    m.clear_expired_toast();
                    let now = unix_now();
                    let current_window = now / 30;
                    let needs_fetch = m.selected_item()
                        .map(|i| i.has_totp)
                        .unwrap_or(false)
                        && match &m.detail.totp_display {
                            None => true,
                            Some(t) => t.fetched_at_window != current_window,
                        };
                    if needs_fetch {
                        if let Some(item) = m.selected_item() {
                            let id = item.id.clone();
                            write_message(stream, &Request::GetTotp { item_id: id }).await?;
                            match read_message::<_, Response>(stream).await? {
                                Response::Totp { code, .. } => {
                                    m.detail.totp_display = Some(TotpDisplay {
                                        code,
                                        seconds_remaining: crate::totp::seconds_remaining(now),
                                        fetched_at_window: current_window,
                                    });
                                }
                                Response::Error(e) => {
                                    m.toast = Some(Toast::warn(format!("totp: {e}")));
                                }
                                _ => {}
                            }
                        }
                    } else if let Some(t) = &mut m.detail.totp_display {
                        // Just update the countdown.
                        t.seconds_remaining = crate::totp::seconds_remaining(now);
                    }
                }
            }
            event = events.next() => {
                let Some(event) = event else { break };
                let event = event?;
                let Event::Key(key) = event else { continue };

                let next = match &mut screen {
                    Screen::Setup(s)      => handle_setup(s, key, stream).await,
                    Screen::Login(s)      => handle_login(s, key, stream).await,
                    Screen::Mfa(s)        => handle_mfa(s, key, stream).await,
                    Screen::Unlock(s)     => handle_unlock(s, key, stream).await,
                    Screen::Main(s)       => handle_main(s, key, stream, clipboard).await,
                    Screen::AgentDied(s)  => handle_agent_died(s, key, &socket, mock, stream).await,
                    Screen::KindPicker(s) => handle_kind_picker(s, key, stream).await,
                    Screen::Form(s)       => handle_form(s, key, stream).await,
                    Screen::Confirm(s)    => handle_confirm(s, key, stream).await,
                };
                match next {
                    Ok(Transition::Stay)            => {}
                    Ok(Transition::Goto(s))         => screen = s,
                    Ok(Transition::Quit)            => break,
                    Err(e) => {
                        if is_broken_pipe(&e) {
                            screen = Screen::AgentDied(agent_died::AgentDiedState {
                                reason: format!("{e}"),
                            });
                            continue;
                        }
                        return Err(e);
                    }
                }
            }
        }
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            matches!(
                io_err.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof
            )
        } else {
            false
        }
    })
}

fn render_screen(f: &mut ratatui::prelude::Frame<'_>, screen: &Screen) {
    match screen {
        Screen::Setup(s) => setup::render(f, s),
        Screen::Login(s) => login::render(f, s),
        Screen::Mfa(s) => mfa::render(f, s),
        Screen::Unlock(s) => unlock::render(f, s),
        Screen::Main(s) => main_screen::render(f, s),
        Screen::AgentDied(s) => agent_died::render(f, s),
        Screen::KindPicker(s) => kind_picker::render(f, s),
        Screen::Form(s) => {
            let area = f.area();
            crate::widgets::form::render(f, area, s);
        }
        Screen::Confirm(s) => confirm::render(f, s),
    }
}

enum Transition {
    Stay,
    Goto(Screen),
    Quit,
}

async fn handle_setup(
    state: &mut setup::SetupState,
    key: crossterm::event::KeyEvent,
    stream: &mut UnixStream,
) -> Result<Transition> {
    match setup::handle_key(state, key) {
        setup::SetupAction::None => Ok(Transition::Stay),
        setup::SetupAction::Abort => Ok(Transition::Quit),
        setup::SetupAction::Submit { server, email } => {
            write_message(
                stream,
                &Request::SetupConfig {
                    server,
                    email: email.clone(),
                },
            )
            .await?;
            match read_message::<_, Response>(stream).await? {
                Response::Ok => Ok(Transition::Goto(Screen::Login(login::LoginState::new(
                    email,
                )))),
                Response::Error(e) => {
                    state.error = Some(e);
                    Ok(Transition::Stay)
                }
                other => anyhow::bail!("unexpected SetupConfig response: {other:?}"),
            }
        }
    }
}

/// Wipe the configured account and return to the setup screen so the user can
/// re-enter a server + email from scratch.
async fn forget_account(stream: &mut UnixStream) -> Result<Transition> {
    write_message(stream, &Request::ForgetAccount).await?;
    match read_message::<_, Response>(stream).await? {
        Response::Ok => Ok(Transition::Goto(
            Screen::Setup(setup::SetupState::default()),
        )),
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected ForgetAccount response: {other:?}"),
    }
}

async fn handle_login(
    state: &mut login::LoginState,
    key: crossterm::event::KeyEvent,
    stream: &mut UnixStream,
) -> Result<Transition> {
    match login::handle_key(state, key) {
        login::LoginAction::None => Ok(Transition::Stay),
        login::LoginAction::Abort => Ok(Transition::Quit),
        login::LoginAction::ForgetAccount => forget_account(stream).await,
        login::LoginAction::Submit { password } => {
            write_message(
                stream,
                &Request::Login {
                    email: state.email.clone(),
                    server: String::new(),
                    password,
                },
            )
            .await?;
            match read_message::<_, Response>(stream).await? {
                Response::State(bward_core::BackendState::Unlocked) => {
                    Ok(Transition::Goto(Screen::Main(load_main(stream).await?)))
                }
                Response::MfaRequired(methods) => {
                    Ok(Transition::Goto(Screen::Mfa(mfa::MfaState::new(methods))))
                }
                Response::Error(e) => {
                    state.error = Some(e);
                    state.password.clear();
                    Ok(Transition::Stay)
                }
                other => anyhow::bail!("unexpected Login response: {other:?}"),
            }
        }
    }
}

async fn handle_mfa(
    state: &mut mfa::MfaState,
    key: crossterm::event::KeyEvent,
    stream: &mut UnixStream,
) -> Result<Transition> {
    match mfa::handle_key(state, key) {
        mfa::MfaAction::None => Ok(Transition::Stay),
        mfa::MfaAction::Abort => Ok(Transition::Quit),
        mfa::MfaAction::Submit {
            code,
            method,
            trust_device,
        } => {
            write_message(
                stream,
                &Request::SubmitMfa {
                    code,
                    method,
                    trust_device,
                },
            )
            .await?;
            match read_message::<_, Response>(stream).await? {
                Response::State(bward_core::BackendState::Unlocked) => {
                    Ok(Transition::Goto(Screen::Main(load_main(stream).await?)))
                }
                Response::Error(e) => {
                    state.error = Some(e);
                    state.code.clear();
                    Ok(Transition::Stay)
                }
                other => anyhow::bail!("unexpected SubmitMfa response: {other:?}"),
            }
        }
    }
}

async fn handle_unlock(
    state: &mut unlock::UnlockState,
    key: crossterm::event::KeyEvent,
    stream: &mut UnixStream,
) -> Result<Transition> {
    match unlock::handle_key(state, key) {
        unlock::UnlockAction::None => Ok(Transition::Stay),
        unlock::UnlockAction::Abort => Ok(Transition::Quit),
        unlock::UnlockAction::ForgetAccount => forget_account(stream).await,
        unlock::UnlockAction::Submit { password } => {
            write_message(stream, &Request::Unlock { password }).await?;
            match read_message::<_, Response>(stream).await? {
                Response::State(bward_core::BackendState::Unlocked) => {
                    Ok(Transition::Goto(Screen::Main(load_main(stream).await?)))
                }
                Response::Error(e) => {
                    state.error = Some(e);
                    state.password.clear();
                    Ok(Transition::Stay)
                }
                other => anyhow::bail!("unexpected Unlock response: {other:?}"),
            }
        }
    }
}

async fn handle_main(
    state: &mut MainState,
    key: crossterm::event::KeyEvent,
    stream: &mut UnixStream,
    clipboard: &mut dyn Clipboard,
) -> Result<Transition> {
    use crossterm::event::KeyCode::*;

    if key.code == Tab {
        state.cycle_focus();
        return Ok(Transition::Stay);
    }

    if state.focus == Pane::Search {
        let _ = handle_search_key(state, key);
        return Ok(Transition::Stay);
    }

    if state.focus == Pane::Tree {
        match state.tree.handle_key(key) {
            TreeAction::SelectionChanged => {
                state.list_selected = 0;
                state.detail = DetailState::default();
            }
            TreeAction::None => {}
        }
        return Ok(Transition::Stay);
    }

    // List pane.
    match key.code {
        Char('q') => Ok(Transition::Quit),
        Char('Q') => {
            write_message(stream, &Request::Lock).await?;
            let _ = read_message::<_, Response>(stream).await?;
            Ok(Transition::Quit)
        }
        Esc => Ok(Transition::Quit),
        Char('/') => {
            state.focus = Pane::Search;
            Ok(Transition::Stay)
        }
        Char('j') | Down => {
            state.move_down();
            state.detail = DetailState::default();
            Ok(Transition::Stay)
        }
        Char('k') | Up => {
            state.move_up();
            state.detail = DetailState::default();
            Ok(Transition::Stay)
        }
        Char(' ') => {
            state.detail.revealed = !state.detail.revealed;
            if state.detail.revealed {
                if let Some(item) = state.selected_item() {
                    let field_pair = match item.kind {
                        bward_core::ItemKind::Login => Some((FieldKey::Password, Field::Password)),
                        bward_core::ItemKind::Card => {
                            Some((FieldKey::CardNumber, Field::CardNumber))
                        }
                        _ => None,
                    };
                    if let Some((fk, f)) = field_pair {
                        let id = item.id.clone();
                        if !state.detail.cached_secrets.contains_key(&fk) {
                            write_message(
                                stream,
                                &Request::GetSecret {
                                    item_id: id,
                                    field: f,
                                },
                            )
                            .await?;
                            match read_message::<_, Response>(stream).await? {
                                Response::Secret(s) => {
                                    state.detail.cached_secrets.insert(fk, s);
                                }
                                Response::Error(e) => {
                                    state.toast = Some(Toast::error(format!("fetch: {e}")))
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Ok(Transition::Stay)
        }
        Char('p') => {
            copy_field(
                state,
                stream,
                clipboard,
                FieldKey::Password,
                Field::Password,
                "password",
            )
            .await?;
            Ok(Transition::Stay)
        }
        Char('u') => {
            if let Some(item) = state.selected_item() {
                if let Some(u) = item.username.clone() {
                    clipboard
                        .copy(&u, Targets::BOTH)
                        .map_err(|e| anyhow::anyhow!("clipboard: {e}"))?;
                    state.toast = Some(Toast::info("copied username"));
                } else {
                    state.toast = Some(Toast::warn("no username"));
                }
            }
            Ok(Transition::Stay)
        }
        Char('t') => {
            // TOTP — server-side via Request::GetTotp.
            if let Some(item) = state.selected_item() {
                if !item.has_totp {
                    state.toast = Some(Toast::warn("no TOTP on this item"));
                    return Ok(Transition::Stay);
                }
                let id = item.id.clone();
                write_message(stream, &Request::GetTotp { item_id: id }).await?;
                match read_message::<_, Response>(stream).await? {
                    Response::Totp { code, .. } => {
                        clipboard
                            .copy(&code, Targets::BOTH)
                            .map_err(|e| anyhow::anyhow!("clipboard: {e}"))?;
                        state.toast = Some(Toast::info("copied TOTP"));
                    }
                    Response::Error(e) => state.toast = Some(Toast::error(format!("totp: {e}"))),
                    _ => {}
                }
            }
            Ok(Transition::Stay)
        }
        Char('n') => {
            copy_field(
                state,
                stream,
                clipboard,
                FieldKey::CardNumber,
                Field::CardNumber,
                "card number",
            )
            .await?;
            Ok(Transition::Stay)
        }
        Char('c') => {
            copy_field(
                state,
                stream,
                clipboard,
                FieldKey::CardCvv,
                Field::CardCvv,
                "CVV",
            )
            .await?;
            Ok(Transition::Stay)
        }
        Char('e') => {
            copy_field(
                state,
                stream,
                clipboard,
                FieldKey::CardExpiry,
                Field::CardExpiry,
                "expiry",
            )
            .await?;
            Ok(Transition::Stay)
        }
        Char('r') => {
            write_message(stream, &Request::Sync).await?;
            let _ = read_message::<_, Response>(stream).await?;
            if let Ok(fresh) = load_main(stream).await {
                *state = fresh;
            }
            state.toast = Some(Toast::info("resynced"));
            Ok(Transition::Stay)
        }
        Char('o') | Enter => {
            if let Some(item) = state.selected_item() {
                let id = item.id.clone();
                let host_present = item.uri_host.is_some();
                if !host_present {
                    state.toast = Some(Toast::warn("no URI on this item"));
                    return Ok(Transition::Stay);
                }
                // Only the host portion is in VaultItemSummary; open best-effort https URL.
                // A Field::Uri IPC variant would be needed for the full URI (Plan D concern).
                let url = format!("https://{}", item.uri_host.as_deref().unwrap_or(""));
                match std::env::var_os("BROWSER") {
                    Some(browser) => {
                        let result = std::process::Command::new(&browser)
                            .arg(&url)
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn();
                        match result {
                            Ok(_) => state.toast = Some(Toast::info(format!("opened {url}"))),
                            Err(e) => state.toast = Some(Toast::error(format!("browser: {e}"))),
                        }
                    }
                    None => state.toast = Some(Toast::warn("set $BROWSER to use open")),
                }
                let _ = id;
            }
            Ok(Transition::Stay)
        }
        Char('D') => {
            let in_trash = state.tree.item_filter() == crate::widgets::ItemFilter::Trash;
            let Some(item) = state.selected_item().cloned() else {
                return Ok(Transition::Stay);
            };
            let cs = if in_trash {
                confirm::ConfirmState::delete(
                    format!(
                        "Permanently delete \"{}\"? This cannot be undone.",
                        item.name
                    ),
                    confirm::PendingAction::PermanentDelete(item.id.clone()),
                )
            } else {
                confirm::ConfirmState::delete(
                    format!("Move \"{}\" to trash?", item.name),
                    confirm::PendingAction::SoftDelete(item.id.clone()),
                )
            };
            Ok(Transition::Goto(Screen::Confirm(cs)))
        }
        Char('R') => {
            let in_trash = state.tree.item_filter() == crate::widgets::ItemFilter::Trash;
            if !in_trash {
                state.toast = Some(Toast::warn("only trashed items can be restored"));
                return Ok(Transition::Stay);
            }
            let Some(item) = state.selected_item().cloned() else {
                return Ok(Transition::Stay);
            };
            run_mutation(
                stream,
                Request::RestoreItem {
                    item_id: item.id.clone(),
                },
                "restored",
            )
            .await
        }
        Char('a') => Ok(Transition::Goto(Screen::KindPicker(
            kind_picker::KindPickerState::new(),
        ))),
        Char('E') => {
            let in_trash = state.tree.item_filter() == ItemFilter::Trash;
            if in_trash {
                state.toast = Some(Toast::warn("restore before editing"));
                return Ok(Transition::Stay);
            }
            let Some(item) = state.selected_item().cloned() else {
                return Ok(Transition::Stay);
            };
            write_message(
                stream,
                &Request::GetItem {
                    item_id: item.id.clone(),
                },
            )
            .await?;
            let draft = match read_message::<_, Response>(stream).await? {
                Response::ItemDraft(d) => *d,
                Response::Error(e) => {
                    state.toast = Some(Toast::error(format!("edit: {e}")));
                    return Ok(Transition::Stay);
                }
                other => anyhow::bail!("unexpected GetItem response: {other:?}"),
            };
            let (folders, orgs) = fetch_tree_data(stream).await?;
            let form = FormState::from_draft(&draft, item.id.clone(), &folders, &orgs);
            Ok(Transition::Goto(Screen::Form(Box::new(form))))
        }
        Char('y') => {
            if let Some(item) = state.selected_item() {
                if !matches!(item.kind, bward_core::ItemKind::Note) {
                    state.toast = Some(Toast::warn("'y' only works on notes"));
                    return Ok(Transition::Stay);
                }
                copy_field(
                    state,
                    stream,
                    clipboard,
                    FieldKey::Notes,
                    Field::NoteBody,
                    "note",
                )
                .await?;
            }
            Ok(Transition::Stay)
        }
        _ => Ok(Transition::Stay),
    }
}

async fn copy_field(
    state: &mut MainState,
    stream: &mut UnixStream,
    clipboard: &mut dyn Clipboard,
    fk: FieldKey,
    f: Field,
    label: &str,
) -> Result<()> {
    let Some(item) = state.selected_item().cloned() else {
        return Ok(());
    };
    let value = match state.detail.cached_secrets.get(&fk).cloned() {
        Some(v) => v,
        None => {
            write_message(
                stream,
                &Request::GetSecret {
                    item_id: item.id.clone(),
                    field: f,
                },
            )
            .await?;
            match read_message::<_, Response>(stream).await? {
                Response::Secret(s) => {
                    state.detail.cached_secrets.insert(fk, s.clone());
                    s
                }
                Response::Error(e) => {
                    state.toast = Some(Toast::error(format!("{label}: {e}")));
                    return Ok(());
                }
                _ => return Ok(()),
            }
        }
    };
    clipboard
        .copy(&value, Targets::BOTH)
        .map_err(|e| anyhow::anyhow!("clipboard: {e}"))?;
    state.toast = Some(Toast::info(format!("copied {label}")));
    Ok(())
}

async fn handle_kind_picker(
    state: &mut kind_picker::KindPickerState,
    key: crossterm::event::KeyEvent,
    stream: &mut UnixStream,
) -> Result<Transition> {
    match kind_picker::handle_key(state, key) {
        kind_picker::KindPickerAction::None => Ok(Transition::Stay),
        kind_picker::KindPickerAction::Cancel => {
            Ok(Transition::Goto(Screen::Main(load_main(stream).await?)))
        }
        kind_picker::KindPickerAction::Choose(kind) => {
            let (folders, orgs) = fetch_tree_data(stream).await?;
            let form = FormState::new(kind, &folders, &orgs);
            Ok(Transition::Goto(Screen::Form(Box::new(form))))
        }
    }
}

async fn handle_form(
    state: &mut FormState,
    key: crossterm::event::KeyEvent,
    stream: &mut UnixStream,
) -> Result<Transition> {
    use crate::widgets::form::FormMode;
    match state.handle_key(key) {
        FormAction::None => Ok(Transition::Stay),
        FormAction::Cancel => {
            if state.dirty {
                Ok(Transition::Goto(Screen::Confirm(
                    confirm::ConfirmState::discard(state.clone()),
                )))
            } else {
                Ok(Transition::Goto(Screen::Main(load_main(stream).await?)))
            }
        }
        FormAction::Submit => {
            let draft = match state.to_draft() {
                Ok(d) => d,
                Err(e) => {
                    state.error = Some(e);
                    return Ok(Transition::Stay);
                }
            };
            let is_create = matches!(state.mode, FormMode::Create);
            let req = match &state.mode {
                FormMode::Create => Request::CreateItem { draft },
                FormMode::Edit(id) => Request::UpdateItem {
                    item_id: id.clone(),
                    draft,
                },
            };
            write_message(stream, &req).await?;
            match read_message::<_, Response>(stream).await? {
                Response::Ok => {
                    let mut main = load_main(stream).await?;
                    main.toast = Some(Toast::info(if is_create { "created" } else { "saved" }));
                    Ok(Transition::Goto(Screen::Main(main)))
                }
                Response::Error(e) => {
                    state.error = Some(e);
                    Ok(Transition::Stay)
                }
                other => anyhow::bail!("unexpected mutation response: {other:?}"),
            }
        }
    }
}

async fn handle_confirm(
    state: &mut confirm::ConfirmState,
    key: crossterm::event::KeyEvent,
    stream: &mut UnixStream,
) -> Result<Transition> {
    use crate::screens::confirm::{ConfirmOutcome, PendingAction};
    match confirm::handle_key(state, key) {
        ConfirmOutcome::None => Ok(Transition::Stay),
        ConfirmOutcome::No => {
            if matches!(state.action, PendingAction::DiscardForm) {
                let form = state.pending_form.take().expect("discard carries a form");
                Ok(Transition::Goto(Screen::Form(form)))
            } else {
                Ok(Transition::Goto(Screen::Main(load_main(stream).await?)))
            }
        }
        ConfirmOutcome::Yes => {
            let action = state.action.clone();
            match action {
                PendingAction::DiscardForm => {
                    Ok(Transition::Goto(Screen::Main(load_main(stream).await?)))
                }
                PendingAction::SoftDelete(id) => {
                    run_mutation(
                        stream,
                        Request::SoftDeleteItem { item_id: id },
                        "moved to trash",
                    )
                    .await
                }
                PendingAction::PermanentDelete(id) => {
                    run_mutation(stream, Request::DeleteItem { item_id: id }, "deleted").await
                }
            }
        }
    }
}

/// Send a mutation, reload main on success, surface errors as a toast.
async fn run_mutation(stream: &mut UnixStream, req: Request, ok_msg: &str) -> Result<Transition> {
    write_message(stream, &req).await?;
    match read_message::<_, Response>(stream).await? {
        Response::Ok => {
            let mut main = load_main(stream).await?;
            main.toast = Some(Toast::info(ok_msg));
            Ok(Transition::Goto(Screen::Main(main)))
        }
        Response::Error(e) => {
            let mut main = load_main(stream).await?;
            main.toast = Some(Toast::error(format!("error: {e}")));
            Ok(Transition::Goto(Screen::Main(main)))
        }
        other => anyhow::bail!("unexpected mutation response: {other:?}"),
    }
}

async fn handle_agent_died(
    state: &mut agent_died::AgentDiedState,
    key: crossterm::event::KeyEvent,
    socket: &PathBuf,
    mock: bool,
    stream: &mut UnixStream,
) -> Result<Transition> {
    match agent_died::handle_key(state, key) {
        agent_died::AgentDiedAction::None => Ok(Transition::Stay),
        agent_died::AgentDiedAction::Quit => Ok(Transition::Quit),
        agent_died::AgentDiedAction::Relaunch => {
            recovery::ensure_agent(socket, mock).await?;
            *stream = UnixStream::connect(socket).await?;
            let fresh = decide_initial_screen(stream).await?;
            Ok(Transition::Goto(fresh))
        }
    }
}
