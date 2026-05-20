//! Modal shown when the IPC connection to the agent breaks.

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::prelude::Frame;
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

#[derive(Debug)]
pub struct AgentDiedState {
    pub reason: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AgentDiedAction {
    None,
    Relaunch,
    Quit,
}

pub fn handle_key(_state: &mut AgentDiedState, key: KeyEvent) -> AgentDiedAction {
    match key.code {
        KeyCode::Char('R') => AgentDiedAction::Relaunch,
        KeyCode::Char('Q') | KeyCode::Char('q') | KeyCode::Esc => AgentDiedAction::Quit,
        _ => AgentDiedAction::None,
    }
}

pub fn render(f: &mut Frame<'_>, state: &AgentDiedState) {
    let area = centered(60, 9, f.area());
    f.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title("Agent disconnected");
    let inner = block.inner(area);
    f.render_widget(block, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(inner);
    f.render_widget(
        Paragraph::new(format!("Reason: {}", state.reason)).alignment(Alignment::Left),
        rows[1],
    );
    f.render_widget(Paragraph::new("R  Relaunch agent and reconnect"), rows[3]);
    f.render_widget(Paragraph::new("Q  Quit"), rows[4]);
}

fn centered(width: u16, height: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(0),
            Constraint::Length(height),
            Constraint::Min(0),
        ])
        .split(area);
    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Min(0),
            Constraint::Length(width),
            Constraint::Min(0),
        ])
        .split(vertical[1]);
    horizontal[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn k(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
    }

    #[test]
    fn r_returns_relaunch() {
        let mut s = AgentDiedState { reason: "x".into() };
        assert_eq!(handle_key(&mut s, k('R')), AgentDiedAction::Relaunch);
    }

    #[test]
    fn q_returns_quit() {
        let mut s = AgentDiedState { reason: "x".into() };
        assert_eq!(handle_key(&mut s, k('q')), AgentDiedAction::Quit);
    }

    #[test]
    fn esc_returns_quit() {
        let mut s = AgentDiedState { reason: "x".into() };
        let key = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(handle_key(&mut s, key), AgentDiedAction::Quit);
    }

    #[test]
    fn other_keys_return_none() {
        let mut s = AgentDiedState { reason: "x".into() };
        assert_eq!(handle_key(&mut s, k('z')), AgentDiedAction::None);
    }
}
