//! Das fertige Programm: Start, Healthcheck, Stoppsignal, Konfiguration

use common::testing::program::{Program, check_config, free_port};

const EXE: &str = env!("CARGO_BIN_EXE_auth");

#[test]
fn starts_even_without_the_provider() {
    let env: Vec<(String, String)> = [
        ("PORT", free_port().to_string().as_str()),
        ("OIDC_ISSUER", "http://localhost:1/"),
        ("OIDC_CLIENT_ID", "app"),
        ("OIDC_CLIENT_SECRET", "geheim"),
        ("PUBLIC_URL", "https://immobilien.test/"),
        ("SESSION_SECRET", &"x".repeat(32)),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect();
    let mut program = Program::start(EXE, &env);
    program.wait_until_healthy(EXE, &env);
    program.stop();
    let wrong = [
        ("OIDC_ISSUER", ""),
        ("OIDC_ISSUER", "http://id.example"),
        ("PUBLIC_URL", "http://localhost.evil.example"),
        ("OIDC_CLIENT_ID", ""),
        ("OIDC_CLIENT_SECRET", ""),
        ("SESSION_SECRET", "zu kurz"),
        ("SESSION_HOURS", "0"),
        ("SESSION_HOURS", "721"),
        ("SESSION_MAX_DAYS", "0"),
        ("PORT", "x"),
    ];
    check_config(EXE, &env, &wrong);
}
