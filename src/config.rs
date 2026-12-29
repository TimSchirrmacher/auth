use anyhow::{Result, ensure};
use common::config::{parse, port, required, session_secret, var};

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
    /// So lange gilt die Anmeldung nach der letzten Nutzung
    pub session_hours: u64,
    /// Danach ist trotz Nutzung eine neue Anmeldung nötig
    pub session_max_days: u64,
    pub port: u16,
}

impl Config {
    pub fn load() -> Result<Self> {
        let issuer = url("OIDC_ISSUER")?;
        let public_url = url("PUBLIC_URL")?;
        let session_hours = parse("SESSION_HOURS", "12")?;
        ensure!(
            (1..=24 * 30).contains(&session_hours),
            "SESSION_HOURS: 1 bis 720"
        );
        let session_max_days = parse("SESSION_MAX_DAYS", "30")?;
        ensure!(
            (1..=365).contains(&session_max_days),
            "SESSION_MAX_DAYS: 1 bis 365"
        );
        Ok(Self {
            issuer,
            client_id: required("OIDC_CLIENT_ID")?,
            client_secret: required("OIDC_CLIENT_SECRET")?,
            allowed_group: Some(var("OIDC_ALLOWED_GROUP", "").trim().to_owned())
                .filter(|group| !group.is_empty()),
            public_url,
            session_secret: session_secret()?,
            session_hours,
            session_max_days,
            port: port()?,
        })
    }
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
