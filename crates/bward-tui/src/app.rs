use anyhow::Result;
use bward_clipboard::{Clipboard, Targets};
use bward_core::{ItemId, VaultItemSummary};
use bward_ipc::{read_message, write_message, Field, Request, Response};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Quit,
    MoveUp,
    MoveDown,
    CopyPassword,
    CopyUsername,
}

#[derive(Debug, Default)]
pub struct App {
    pub items: Vec<VaultItemSummary>,
    pub selected: usize,
    pub status: Option<String>,
}

impl App {
    pub fn new(items: Vec<VaultItemSummary>) -> Self {
        Self { items, selected: 0, status: None }
    }

    pub fn selected_id(&self) -> Option<&ItemId> {
        self.items.get(self.selected).map(|s| &s.id)
    }

    pub fn move_up(&mut self) {
        if self.selected > 0 { self.selected -= 1; }
    }

    pub fn move_down(&mut self) {
        if self.selected + 1 < self.items.len() { self.selected += 1; }
    }
}

/// Run one Action against the agent + clipboard. Pure I/O — separated from the
/// terminal-input loop so it can be unit tested.
pub async fn apply<S, C>(
    app: &mut App,
    action: Action,
    stream: &mut S,
    clipboard: &mut C,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: Clipboard + ?Sized,
{
    match action {
        Action::Quit => Ok(true),
        Action::MoveUp => { app.move_up(); Ok(false) }
        Action::MoveDown => { app.move_down(); Ok(false) }
        Action::CopyPassword => {
            copy_field(app, stream, clipboard, Field::Password, "password").await?;
            Ok(false)
        }
        Action::CopyUsername => {
            copy_field(app, stream, clipboard, Field::Username, "username").await?;
            Ok(false)
        }
    }
}

async fn copy_field<S, C>(
    app: &mut App,
    stream: &mut S,
    clipboard: &mut C,
    field: Field,
    label: &str,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: Clipboard + ?Sized,
{
    let Some(id) = app.selected_id().cloned() else { return Ok(()); };
    write_message(stream, &Request::GetSecret { item_id: id, field }).await?;
    let resp: Response = read_message(stream).await?;
    match resp {
        Response::Secret(s) => {
            clipboard.copy(&s, Targets::BOTH)
                .map_err(|e| anyhow::anyhow!("clipboard: {e}"))?;
            app.status = Some(format!("copied {label} to CLIPBOARD+PRIMARY"));
        }
        Response::Error(e) => {
            app.status = Some(format!("error: {e}"));
        }
        other => {
            app.status = Some(format!("unexpected response: {other:?}"));
        }
    }
    Ok(())
}

/// Translate a crossterm KeyEvent into an Action, or None if the key is unbound.
pub fn key_to_action(key: crossterm::event::KeyEvent) -> Option<Action> {
    use crossterm::event::KeyCode;
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => Some(Action::Quit),
        KeyCode::Char('j') | KeyCode::Down => Some(Action::MoveDown),
        KeyCode::Char('k') | KeyCode::Up   => Some(Action::MoveUp),
        KeyCode::Char('p') => Some(Action::CopyPassword),
        KeyCode::Char('u') => Some(Action::CopyUsername),
        _ => None,
    }
}

/// Channel-based input sender — used by the run loop to forward terminal events
/// into the async select.
pub type ActionTx = mpsc::UnboundedSender<Action>;
pub type ActionRx = mpsc::UnboundedReceiver<Action>;

#[cfg(test)]
mod tests {
    use super::*;
    use bward_clipboard::mock::MockClipboard;
    use bward_core::{ItemKind, VaultItemSummary};
    use tokio::io::duplex;

    fn fake_summary(id: &str) -> VaultItemSummary {
        VaultItemSummary {
            id: ItemId::new(id),
            name: id.into(),
            username: None,
            uri_host: None,
            kind: ItemKind::Login,
            folder: None,
            org: None,
            has_totp: false,
        }
    }

    #[tokio::test]
    async fn move_down_then_up_returns_to_zero() {
        let mut app = App::new(vec![fake_summary("a"), fake_summary("b")]);
        let (mut a, mut _b) = duplex(64);
        let mut c = MockClipboard::new();
        apply(&mut app, Action::MoveDown, &mut a, &mut c).await.unwrap();
        assert_eq!(app.selected, 1);
        apply(&mut app, Action::MoveUp, &mut a, &mut c).await.unwrap();
        assert_eq!(app.selected, 0);
    }

    #[tokio::test]
    async fn copy_password_writes_secret_to_clipboard() {
        let mut app = App::new(vec![fake_summary("i-google")]);
        let (mut client, mut server) = duplex(8192);
        let mut clip = MockClipboard::new();

        // Fake server: answer one GetSecret request with "hunter2".
        let server_task = tokio::spawn(async move {
            let req: Request = read_message(&mut server).await.unwrap();
            assert!(matches!(req, Request::GetSecret { field: Field::Password, .. }));
            write_message(&mut server, &Response::Secret("hunter2".into())).await.unwrap();
        });

        apply(&mut app, Action::CopyPassword, &mut client, &mut clip).await.unwrap();
        server_task.await.unwrap();

        let calls = clip.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0], (Targets::BOTH, "hunter2".to_string()));
        assert_eq!(app.status.as_deref(), Some("copied password to CLIPBOARD+PRIMARY"));
    }

    #[test]
    fn key_q_maps_to_quit() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let k = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE);
        assert_eq!(key_to_action(k), Some(Action::Quit));
    }
}
