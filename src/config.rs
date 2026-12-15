use std::env;

use anyhow::{Context, Result, ensure};

pub struct Config {
    /// Adresse des Identity Providers ohne "/" am Ende, z. B. https://id.vmtim.uk
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Nur Mitglieder dieser Gruppe dürfen sich anmelden. Leer = alle, die der
    /// Identity Provider für diese Anwendung zulässt.
    pub allowed_group: Option<String>,
    /// Adresse der Anwendung, z. B. https://immobilien.vmtim.uk
    pub public_url: String,
    pub session_secret: Vec<u8>,
    pub session_hours: u64,
    pub port: u16,
}

impl Config {
    pub fn load() -> Result<Self> {
        let issuer = url("OIDC_ISSUER")?;
        let public_url = url("PUBLIC_URL")?;
        let session_secret = required("SESSION_SECRET")?;
        ensure!(
            session_secret.chars().count() >= 32,
            "SESSION_SECRET muss mindestens 32 Zeichen lang sein (openssl rand -hex 32)"
        );
        let session_hours = parse("SESSION_HOURS", "12")?;
        ensure!(
            (1..=24 * 30).contains(&session_hours),
            "SESSION_HOURS: 1 bis 720"
        );
        Ok(Self {
            issuer,
            client_id: required("OIDC_CLIENT_ID")?,
            client_secret: required("OIDC_CLIENT_SECRET")?,
            allowed_group: Some(var("OIDC_ALLOWED_GROUP", "").trim().to_owned())
                .filter(|group| !group.is_empty()),
            public_url,
            session_secret: session_secret.into_bytes(),
            session_hours,
            port: port()?,
        })
    }
}

pub fn port() -> Result<u16> {
    parse("PORT", "8080")
}

fn var(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn parse<T>(name: &str, default: &str) -> Result<T>
where
    T: std::str::FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    var(name, default)
        .parse()
        .with_context(|| format!("{name} ist ungültig"))
}

fn required(name: &str) -> Result<String> {
    let value = var(name, "").trim().to_owned();
    ensure!(!value.is_empty(), "Umgebungsvariable {name} fehlt");
    Ok(value)
}

/// http nur für Tests auf dem eigenen Rechner, sonst https
fn url(name: &str) -> Result<String> {
    let value = required(name)?.trim_end_matches('/').to_owned();
    ensure!(
        value.starts_with("https://")
            || value == "http://localhost"
            || value.starts_with("http://localhost:"),
        "{name} muss mit https:// beginnen"
    );
    Ok(value)
}
