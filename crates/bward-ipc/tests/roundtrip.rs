use bward_core::{BackendState, ItemId, MfaMethod};
use bward_ipc::{Field, Request, Response, read_message, write_message};
use tokio::io::duplex;

#[tokio::test]
async fn login_request_and_state_response_round_trip() {
    let (mut client, mut server) = duplex(8192);

    let req = Request::Login {
        email: "me@example.com".into(),
        server: "https://vault.bitwarden.com".into(),
        password: "hunter2".into(),
    };
    write_message(&mut client, &req).await.unwrap();
    let got: Request = read_message(&mut server).await.unwrap();
    assert_eq!(got, req);

    let resp = Response::State(BackendState::Unlocked);
    write_message(&mut server, &resp).await.unwrap();
    let got: Response = read_message(&mut client).await.unwrap();
    assert_eq!(got, resp);
}

#[tokio::test]
async fn get_secret_request_round_trip() {
    let (mut client, mut server) = duplex(8192);
    let req = Request::GetSecret {
        item_id: ItemId::new("i-google"),
        field: Field::Password,
    };
    write_message(&mut client, &req).await.unwrap();
    let got: Request = read_message(&mut server).await.unwrap();
    assert_eq!(got, req);
}

#[tokio::test]
async fn mfa_required_response_round_trip() {
    let (mut client, mut server) = duplex(8192);
    let resp = Response::MfaRequired(vec![MfaMethod::Totp, MfaMethod::Email]);
    write_message(&mut server, &resp).await.unwrap();
    let got: Response = read_message(&mut client).await.unwrap();
    assert_eq!(got, resp);
}
