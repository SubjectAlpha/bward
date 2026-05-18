//! bward-tui: ratatui frontend that talks to the agent.

pub mod app;
pub mod screens;
pub mod widgets;

use std::io;

use anyhow::Result;
use bward_clipboard::Clipboard;
use bward_ipc::{read_message, write_message, Request, Response};
use crossterm::event::{Event, EventStream};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_stream::StreamExt as _;

use crate::app::{apply, key_to_action, App};

pub async fn run_tui<S>(mut stream: S, mut clipboard: Box<dyn Clipboard>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Fetch initial item list before entering the alt screen so any error
    // surfaces cleanly without leaving the terminal in raw mode.
    write_message(&mut stream, &Request::ListItems).await?;
    let items = match read_message::<_, Response>(&mut stream).await? {
        Response::Items(v) => v,
        Response::Error(e) => anyhow::bail!("agent: {e}"),
        other => anyhow::bail!("unexpected initial response: {other:?}"),
    };
    let mut app = App::new(items);

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    stdout.execute(EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut events = EventStream::new();
    let result = event_loop(&mut terminal, &mut events, &mut app, &mut stream, clipboard.as_mut()).await;

    disable_raw_mode()?;
    terminal.backend_mut().execute(LeaveAlternateScreen)?;
    result
}

async fn event_loop<B, S>(
    terminal: &mut Terminal<B>,
    events: &mut EventStream,
    app: &mut App,
    stream: &mut S,
    clipboard: &mut dyn Clipboard,
) -> Result<()>
where
    B: ratatui::backend::Backend,
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        terminal.draw(|f| screens::main::render(f, app))?;
        let Some(event) = events.next().await else { break };
        let event = event?;
        if let Event::Key(key) = event {
            if let Some(action) = key_to_action(key) {
                match apply(app, action, stream, clipboard).await {
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(e) => {
                        app.status = Some(format!("agent error: {e} — press any key to quit"));
                        terminal.draw(|f| screens::main::render(f, app))?;
                        let _ = events.next().await;
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}
