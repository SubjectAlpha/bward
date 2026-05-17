use std::sync::Arc;

use bward_core::{
    Backend, BackendState, Error as CoreError, Folder, ItemId, Organization,
    VaultItem, VaultItemData, VaultItemSummary,
};
use bward_ipc::{read_message, write_message, CodecError, Field, Request, Response};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tracing::warn;

pub type SharedBackend = Arc<Mutex<Box<dyn Backend>>>;

/// Handle a single client connection: read requests, dispatch, write responses,
/// until the client disconnects, sends Shutdown, or the stream errors.
/// Returns Ok(true) if the client requested Shutdown (caller should stop the
/// agent), Ok(false) on normal disconnect.
pub async fn serve<S>(stream: &mut S, backend: SharedBackend) -> Result<bool, CodecError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let req = match read_message::<_, Request>(stream).await {
            Ok(r) => r,
            Err(CodecError::Closed) => return Ok(false),
            Err(e) => return Err(e),
        };
        let (resp, shutdown) = handle(&backend, req).await;
        write_message(stream, &resp).await?;
        if shutdown { return Ok(true); }
    }
}

fn require_unlocked(state: BackendState) -> Option<Response> {
    if state == BackendState::Unlocked { None }
    else { Some(Response::Error("vault is locked".into())) }
}

async fn handle(backend: &SharedBackend, req: Request) -> (Response, bool) {
    match req {
        Request::Status => {
            let g = backend.lock().await;
            (Response::State(g.state()), false)
        }
        Request::Login { email, server, password } => {
            let mut g = backend.lock().await;
            match g.login(&email, &password, &server).await {
                Ok(bward_core::LoginOutcome::Unlocked) => (Response::State(BackendState::Unlocked), false),
                Ok(bward_core::LoginOutcome::MfaRequired(methods)) => (Response::MfaRequired(methods), false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::SubmitMfa { code, method, trust_device: _ } => {
            let mut g = backend.lock().await;
            match g.submit_mfa(&code, method).await {
                Ok(()) => (Response::State(g.state()), false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::Unlock { password } => {
            let mut g = backend.lock().await;
            match g.unlock(&password).await {
                Ok(()) => (Response::State(g.state()), false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::Lock => {
            let mut g = backend.lock().await;
            g.lock().await;
            (Response::State(g.state()), false)
        }
        Request::Sync => {
            let mut g = backend.lock().await;
            match g.sync().await {
                Ok(()) => (Response::Ok, false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::ListItems => {
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) { return (resp, false); }
            let summaries: Vec<VaultItemSummary> =
                g.items().iter().map(|i| i.summary.clone()).collect();
            (Response::Items(summaries), false)
        }
        Request::ListFolders => {
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) { return (resp, false); }
            let v: Vec<Folder> = g.folders().to_vec();
            (Response::Folders(v), false)
        }
        Request::ListOrganizations => {
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) { return (resp, false); }
            let v: Vec<Organization> = g.organizations().to_vec();
            (Response::Organizations(v), false)
        }
        Request::GetSecret { item_id, field } => {
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) { return (resp, false); }
            match get_field(g.items(), &item_id, &field) {
                Ok(s) => (Response::Secret(s), false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::GetTotp { item_id } => {
            let g = backend.lock().await;
            if let Some(resp) = require_unlocked(g.state()) { return (resp, false); }
            match g.totp_code(&item_id).await {
                Ok(Some(c)) => (Response::Totp {
                    code: c.code,
                    expires_at_unix: c.expires_at_unix,
                    period_seconds: c.period_seconds,
                }, false),
                Ok(None) => (Response::Error("no totp on item".into()), false),
                Err(e) => (Response::Error(e.to_string()), false),
            }
        }
        Request::NeedsSetup => (Response::Error("not implemented".into()), false),
        Request::SetupConfig { .. } => (Response::Error("not implemented".into()), false),
        Request::HasCachedVault => (Response::Error("not implemented".into()), false),
        Request::Shutdown => (Response::Ok, true),
    }
}

fn get_field(items: &[VaultItem], id: &ItemId, field: &Field) -> Result<String, CoreError> {
    let item = items.iter().find(|i| &i.summary.id == id)
        .ok_or_else(|| CoreError::ItemNotFound(id.0.clone()))?;
    let missing = |f: &str| CoreError::FieldMissing { item: id.0.clone(), field: f.into() };
    match (&item.data, field) {
        (VaultItemData::Login(l), Field::Username) => l.username.clone().ok_or_else(|| missing("username")),
        (VaultItemData::Login(l), Field::Password) => l.password.clone().ok_or_else(|| missing("password")),
        (VaultItemData::Note(n), Field::NoteBody) => Ok(n.body.clone()),
        (VaultItemData::Card(c), Field::CardNumber) => c.number.clone().ok_or_else(|| missing("number")),
        (VaultItemData::Card(c), Field::CardCvv) => c.cvv.clone().ok_or_else(|| missing("cvv")),
        (VaultItemData::Card(c), Field::CardExpiry) => {
            match (&c.exp_month, &c.exp_year) {
                (Some(m), Some(y)) => Ok(format!("{m}/{y}")),
                _ => Err(missing("expiry")),
            }
        }
        (VaultItemData::Identity(i), Field::IdentityField(name)) => match name.as_str() {
            "email" => i.email.clone().ok_or_else(|| missing("email")),
            "phone" => i.phone.clone().ok_or_else(|| missing("phone")),
            "address" => i.address.clone().ok_or_else(|| missing("address")),
            other => Err(missing(other)),
        }
        _ => {
            warn!("field/kind mismatch on item {}", id.0);
            Err(missing("field/kind mismatch"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bward_core::mock::MockBackend;
    use tokio::io::duplex;

    fn shared(b: MockBackend) -> SharedBackend {
        let boxed: Box<dyn Backend> = Box::new(b);
        Arc::new(Mutex::new(boxed))
    }

    #[tokio::test]
    async fn list_items_returns_three_summaries() {
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            async move { serve(&mut server, backend).await.unwrap() }
        });
        write_message(&mut client, &Request::ListItems).await.unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        match resp {
            Response::Items(v) => assert_eq!(v.len(), 3),
            other => panic!("unexpected: {other:?}"),
        }
        write_message(&mut client, &Request::Shutdown).await.unwrap();
        let _: Response = read_message(&mut client).await.unwrap();
        let shutdown = task.await.unwrap();
        assert!(shutdown);
    }

    #[tokio::test]
    async fn get_secret_password_returns_value() {
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            async move { serve(&mut server, backend).await.unwrap() }
        });
        write_message(&mut client, &Request::GetSecret {
            item_id: ItemId::new("i-google"),
            field: Field::Password,
        }).await.unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert_eq!(resp, Response::Secret("hunter2".into()));
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn list_items_when_locked_returns_error() {
        let mut mock = MockBackend::unlocked_with_fixtures();
        mock.lock().await;
        let backend = shared(mock);
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            async move { serve(&mut server, backend).await.unwrap() }
        });
        write_message(&mut client, &Request::ListItems).await.unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert!(matches!(resp, Response::Error(_)));
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn unknown_item_returns_error() {
        let backend = shared(MockBackend::unlocked_with_fixtures());
        let (mut client, mut server) = duplex(8192);
        let task = tokio::spawn({
            let backend = backend.clone();
            async move { serve(&mut server, backend).await.unwrap() }
        });
        write_message(&mut client, &Request::GetSecret {
            item_id: ItemId::new("nope"),
            field: Field::Password,
        }).await.unwrap();
        let resp: Response = read_message(&mut client).await.unwrap();
        assert!(matches!(resp, Response::Error(_)));
        drop(client);
        let _ = task.await.unwrap();
    }
}
