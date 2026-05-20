//! Exact-bytes check on the password-grant form body. Guards against
//! accidental param renames or order changes.

use bward_bitwarden::api::{ApiClient, MfaProvider};

#[test]
fn password_form_includes_required_fields_in_order() {
    let client = ApiClient::new("https://x.example.com", "DEV-UUID".into()).unwrap();
    let form = client.build_password_form("me@example.com", "PWHASHBASE64", None, None, false);

    let pairs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

    let expected = vec![
        ("grant_type", "password"),
        ("username", "me@example.com"),
        ("password", "PWHASHBASE64"),
        ("scope", "api offline_access"),
        ("client_id", "cli"),
        ("deviceType", "8"),
        ("deviceIdentifier", "DEV-UUID"),
        ("deviceName", "bward"),
    ];
    assert_eq!(pairs, expected);
}

#[test]
fn mfa_form_appends_two_factor_fields_when_trust() {
    let client = ApiClient::new("https://x.example.com", "DEV-UUID".into()).unwrap();
    let form = client.build_password_form(
        "me@example.com",
        "PWHASHBASE64",
        Some(("123456", MfaProvider::Authenticator)),
        None,
        true,
    );

    let extras: Vec<(&str, &str)> = form
        .iter()
        .skip(8)
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    assert_eq!(
        extras,
        vec![
            ("twoFactorToken", "123456"),
            ("twoFactorProvider", "0"),
            ("twoFactorRemember", "1"),
        ]
    );
}

#[test]
fn mfa_form_omits_trust_when_false() {
    let client = ApiClient::new("https://x.example.com", "DEV-UUID".into()).unwrap();
    let form = client.build_password_form(
        "me@example.com",
        "PWHASHBASE64",
        Some(("123456", MfaProvider::Email)),
        None,
        false,
    );

    let extras: Vec<(&str, &str)> = form
        .iter()
        .skip(8)
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    assert_eq!(
        extras,
        vec![("twoFactorToken", "123456"), ("twoFactorProvider", "1"),]
    );
}
