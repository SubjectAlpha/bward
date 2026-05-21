//! Collapsible tree widget over folders + organizations.

use std::collections::HashSet;

use bward_core::{Folder, FolderId, OrgId, Organization};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::Rect;
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState};

/// Rows a Page Up/Down jump moves in the tree.
const PAGE: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    All,
    Vault,
    Org(OrgId),
    Folder(FolderId, Option<OrgId>),
    Trash,
}

#[derive(Debug, Clone)]
pub struct TreeNode {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    pub depth: usize,
    pub parent: Option<String>,
    pub has_children: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemFilter {
    All,
    Vault,
    Org(OrgId),
    Folder(FolderId),
    Trash,
}

#[derive(Debug)]
pub struct TreeWidget {
    nodes: Vec<TreeNode>,
    expanded: HashSet<String>,
    selected: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TreeAction {
    None,
    SelectionChanged,
}

impl TreeWidget {
    pub fn from_data(folders: &[Folder], orgs: &[Organization]) -> Self {
        let mut nodes = Vec::new();
        let mut expanded = HashSet::new();

        nodes.push(TreeNode {
            id: "all".into(),
            label: "All".into(),
            kind: NodeKind::All,
            depth: 0,
            parent: None,
            has_children: false,
        });

        let vault_id = "vault".to_string();
        nodes.push(TreeNode {
            id: vault_id.clone(),
            label: "My Vault".into(),
            kind: NodeKind::Vault,
            depth: 0,
            parent: None,
            has_children: false,
        });
        expanded.insert(vault_id.clone());

        let personal_folders: Vec<&Folder> = folders.iter().filter(|f| f.org.is_none()).collect();
        for f in &personal_folders {
            nodes.push(TreeNode {
                id: format!("folder:{}", f.id.0),
                label: format!("• {}", f.name),
                kind: NodeKind::Folder(f.id.clone(), None),
                depth: 1,
                parent: Some(vault_id.clone()),
                has_children: false,
            });
        }
        if !personal_folders.is_empty() {
            if let Some(n) = nodes.iter_mut().find(|n| n.id == vault_id) {
                n.has_children = true;
            }
        }

        for org in orgs {
            let oid = format!("org:{}", org.id.0);
            nodes.push(TreeNode {
                id: oid.clone(),
                label: org.name.clone(),
                kind: NodeKind::Org(org.id.clone()),
                depth: 0,
                parent: None,
                has_children: false,
            });
            expanded.insert(oid.clone());

            let org_folders: Vec<&Folder> = folders
                .iter()
                .filter(|f| f.org.as_ref() == Some(&org.id))
                .collect();
            for f in &org_folders {
                nodes.push(TreeNode {
                    id: format!("folder:{}", f.id.0),
                    label: format!("• {}", f.name),
                    kind: NodeKind::Folder(f.id.clone(), Some(org.id.clone())),
                    depth: 1,
                    parent: Some(oid.clone()),
                    has_children: false,
                });
            }
            if !org_folders.is_empty() {
                if let Some(n) = nodes.iter_mut().find(|n| n.id == oid) {
                    n.has_children = true;
                }
            }
        }

        nodes.push(TreeNode {
            id: "trash".into(),
            label: "Trash".into(),
            kind: NodeKind::Trash,
            depth: 0,
            parent: None,
            has_children: false,
        });

        Self {
            nodes,
            expanded,
            selected: 0,
        }
    }

    fn visible_indices(&self) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.nodes.len());
        for (i, n) in self.nodes.iter().enumerate() {
            if let Some(parent_id) = &n.parent {
                if !self.expanded.contains(parent_id) {
                    continue;
                }
            }
            out.push(i);
        }
        out
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> TreeAction {
        let visible = self.visible_indices();
        if visible.is_empty() {
            return TreeAction::None;
        }
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                if self.selected + 1 < visible.len() {
                    self.selected += 1;
                    return TreeAction::SelectionChanged;
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                if self.selected > 0 {
                    self.selected -= 1;
                    return TreeAction::SelectionChanged;
                }
            }
            KeyCode::PageDown => {
                let last = visible.len() - 1;
                if self.selected < last {
                    self.selected = (self.selected + PAGE).min(last);
                    return TreeAction::SelectionChanged;
                }
            }
            KeyCode::PageUp => {
                if self.selected > 0 {
                    self.selected = self.selected.saturating_sub(PAGE);
                    return TreeAction::SelectionChanged;
                }
            }
            KeyCode::Char(' ') | KeyCode::Enter => {
                let node_idx = visible[self.selected];
                let id = self.nodes[node_idx].id.clone();
                if self.expanded.contains(&id) {
                    self.expanded.remove(&id);
                } else {
                    self.expanded.insert(id);
                }
                return TreeAction::SelectionChanged;
            }
            KeyCode::Char('l') | KeyCode::Right => {
                let node_idx = visible[self.selected];
                let id = self.nodes[node_idx].id.clone();
                if !self.expanded.contains(&id) {
                    self.expanded.insert(id);
                    return TreeAction::SelectionChanged;
                }
            }
            KeyCode::Char('h') | KeyCode::Left => {
                let node_idx = visible[self.selected];
                let id = self.nodes[node_idx].id.clone();
                if self.expanded.contains(&id) {
                    self.expanded.remove(&id);
                    return TreeAction::SelectionChanged;
                } else if let Some(parent_id) = self.nodes[node_idx].parent.clone() {
                    if let Some(pi) = visible.iter().position(|&i| self.nodes[i].id == parent_id) {
                        self.selected = pi;
                        return TreeAction::SelectionChanged;
                    }
                }
            }
            _ => {}
        }
        TreeAction::None
    }

    pub fn item_filter(&self) -> ItemFilter {
        let visible = self.visible_indices();
        if visible.is_empty() {
            return ItemFilter::All;
        }
        let node = &self.nodes[visible[self.selected]];
        match &node.kind {
            NodeKind::All => ItemFilter::All,
            NodeKind::Vault => ItemFilter::Vault,
            NodeKind::Org(id) => ItemFilter::Org(id.clone()),
            NodeKind::Folder(id, _) => ItemFilter::Folder(id.clone()),
            NodeKind::Trash => ItemFilter::Trash,
        }
    }

    /// Update the Trash node's label with a count (or plain "Trash" when 0).
    pub fn set_trash_count(&mut self, n: usize) {
        if let Some(node) = self.nodes.iter_mut().find(|n| n.kind == NodeKind::Trash) {
            node.label = if n == 0 {
                "Trash".into()
            } else {
                format!("Trash ({n})")
            };
        }
    }

    pub fn render(&self, f: &mut Frame<'_>, area: Rect, focused: bool) {
        let visible = self.visible_indices();
        let items: Vec<ListItem> = visible
            .iter()
            .map(|&i| {
                let n = &self.nodes[i];
                let prefix = if n.has_children {
                    if self.expanded.contains(&n.id) {
                        "▾ "
                    } else {
                        "▸ "
                    }
                } else {
                    "  "
                };
                let indent = "  ".repeat(n.depth);
                ListItem::new(format!("{indent}{prefix}{}", n.label))
            })
            .collect();

        let title = if focused { "Tree*" } else { "Tree" };
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title(title))
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED));

        let mut state = ListState::default();
        state.select(Some(self.selected));
        f.render_stateful_widget(list, area, &mut state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(id: &str, name: &str, org: Option<&str>) -> Folder {
        Folder {
            id: FolderId(id.into()),
            name: name.into(),
            org: org.map(|o| OrgId(o.into())),
        }
    }

    fn org(id: &str, name: &str) -> Organization {
        Organization {
            id: OrgId(id.into()),
            name: name.into(),
        }
    }

    #[test]
    fn builds_default_roots() {
        let t = TreeWidget::from_data(&[], &[]);
        assert!(t.nodes.iter().any(|n| n.kind == NodeKind::All));
        assert!(t.nodes.iter().any(|n| n.kind == NodeKind::Vault));
    }

    #[test]
    fn personal_folders_under_vault() {
        let folders = vec![folder("f1", "Email", None), folder("f2", "Social", None)];
        let t = TreeWidget::from_data(&folders, &[]);
        let f1 = t
            .nodes
            .iter()
            .find(|n| matches!(&n.kind, NodeKind::Folder(id, _) if id.0 == "f1"))
            .unwrap();
        assert_eq!(f1.parent.as_deref(), Some("vault"));
    }

    #[test]
    fn org_folders_under_org() {
        let folders = vec![folder("f1", "Shared", Some("o1"))];
        let orgs = vec![org("o1", "Acme")];
        let t = TreeWidget::from_data(&folders, &orgs);
        let f1 = t
            .nodes
            .iter()
            .find(|n| matches!(&n.kind, NodeKind::Folder(id, _) if id.0 == "f1"))
            .unwrap();
        assert_eq!(f1.parent.as_deref(), Some("org:o1"));
    }

    #[test]
    fn item_filter_default_is_all() {
        let t = TreeWidget::from_data(&[], &[]);
        assert_eq!(t.item_filter(), ItemFilter::All);
    }

    #[test]
    fn item_filter_for_vault_node() {
        let mut t = TreeWidget::from_data(&[], &[]);
        t.handle_key(KeyEvent::new(
            KeyCode::Char('j'),
            crossterm::event::KeyModifiers::NONE,
        ));
        assert_eq!(t.item_filter(), ItemFilter::Vault);
    }

    #[test]
    fn collapse_then_left_moves_to_parent() {
        let folders = vec![folder("f1", "Email", None)];
        let mut t = TreeWidget::from_data(&folders, &[]);
        t.handle_key(KeyEvent::new(
            KeyCode::Char('j'),
            crossterm::event::KeyModifiers::NONE,
        ));
        t.handle_key(KeyEvent::new(
            KeyCode::Char('j'),
            crossterm::event::KeyModifiers::NONE,
        ));
        assert!(matches!(t.item_filter(), ItemFilter::Folder(_)));
        t.handle_key(KeyEvent::new(
            KeyCode::Char('h'),
            crossterm::event::KeyModifiers::NONE,
        ));
        assert_eq!(t.item_filter(), ItemFilter::Vault);
    }

    #[test]
    fn trash_node_present_and_filters_to_trash() {
        let mut t = TreeWidget::from_data(&[], &[]);
        let visible = t.visible_indices().len();
        for _ in 0..visible {
            t.handle_key(KeyEvent::new(
                KeyCode::Char('j'),
                crossterm::event::KeyModifiers::NONE,
            ));
        }
        assert_eq!(t.item_filter(), ItemFilter::Trash);
    }

    #[test]
    fn set_trash_count_updates_label() {
        let mut t = TreeWidget::from_data(&[], &[]);
        t.set_trash_count(3);
        assert!(
            t.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Trash && n.label.contains('3'))
        );
        t.set_trash_count(0);
        assert!(
            t.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Trash && n.label == "Trash")
        );
    }
}
