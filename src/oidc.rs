//! Authorization Code Flow mit PKCE nach OpenID Connect Core 1.0.
//!
//! Das ID-Token kommt direkt vom Token-Endpunkt über HTTPS mit geprüftem Zertifikat.
//! Nach OpenID Connect Core 3.1.3.7 genügt das statt der Prüfung seiner Signatur.
//! Geprüft werden Aussteller, Empfänger, Ablauf und Nonce.

use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::Config;

pub struct Client {
    agent: ureq::Agent,
    pub issuer: String,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    allowed_group: Option<String>,
}

pub struct Provider {
    authorization_endpoint: String,
    token_endpoint: String,
}

pub struct Identity {
    pub subject: String,
    pub name: String,
}

impl Client {
    pub fn new(config: &Config) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .into();
        Self {
            agent,
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
            client_secret: config.client_secret.clone(),
            redirect_uri: format!("{}/auth/callback", config.public_url),
            allowed_group: config.allowed_group.clone(),
        }
    }

    /// Endpunkte aus `/.well-known/openid-configuration`
    pub fn discover(&self) -> Result<Provider> {
        let url = format!("{}/.well-known/openid-configuration", self.issuer);
        let mut response = self
            .agent
            .get(&url)
            .call()
            .with_context(|| format!("{url} nicht erreichbar"))?;
        let status = response.status();
        ensure!(status == 200, "{url} antwortet mit HTTP {status}");
        let body = response.body_mut().read_to_string()?;
        let document: Value =
            serde_json::from_str(&body).with_context(|| format!("{url} liefert kein JSON"))?;
        let issuer = document["issuer"].as_str().unwrap_or_default();
        ensure!(
            issuer.trim_end_matches('/') == self.issuer,
            "Der Identity Provider nennt sich „{issuer}“ statt „{}“. OIDC_ISSUER prüfen.",
            self.issuer
        );
        let endpoint = |name: &str| {
            document[name]
                .as_str()
                .filter(|url| url.starts_with("https://") || self.issuer.starts_with("http://"))
                .map(str::to_owned)
                .with_context(|| format!("{name} fehlt in {url}"))
        };
        Ok(Provider {
            authorization_endpoint: endpoint("authorization_endpoint")?,
            token_endpoint: endpoint("token_endpoint")?,
        })
    }

    pub fn authorization_url(&self, provider: &Provider, login: &crate::session::Login) -> String {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(login.verifier.as_bytes()));
        let scope = if self.allowed_group.is_some() {
            "openid profile email groups"
        } else {
            "openid profile email"
        };
        let query = [
            ("response_type", "code"),
            ("client_id", &self.client_id),
            ("redirect_uri", &self.redirect_uri),
            ("scope", scope),
            ("state", &login.state),
            ("nonce", &login.nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]
        .iter()
        .map(|(key, value)| format!("{key}={}", encode(value)))
        .collect::<Vec<_>>()
        .join("&");
        let separator = if provider.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        format!("{}{separator}{query}", provider.authorization_endpoint)
    }

    /// Tauscht den Code gegen das ID-Token und prüft es.
    pub fn redeem(
        &self,
        provider: &Provider,
        code: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<Identity> {
        // RFC 6749 2.3.1: ID und Secret werden vor Basic Auth URL-kodiert
        let credentials = STANDARD.encode(format!(
            "{}:{}",
            encode(&self.client_id),
            encode(&self.client_secret)
        ));
        let mut response = self
            .agent
            .post(&provider.token_endpoint)
            .header("authorization", format!("Basic {credentials}"))
            .header("accept", "application/json")
            .send_form([
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &self.redirect_uri),
                ("code_verifier", verifier),
                ("client_id", &self.client_id),
            ])
            .context("Token-Endpunkt nicht erreichbar")?;
        let status = response.status();
        let body = response.body_mut().read_to_string()?;
        if status != 200 {
            let excerpt: String = body.chars().take(300).collect();
            bail!("Token-Endpunkt antwortet mit HTTP {status}: {excerpt}");
        }
        let tokens: Value = serde_json::from_str(&body).context("Token-Antwort ist kein JSON")?;
        let id_token = tokens["id_token"]
            .as_str()
            .context("Token-Antwort ohne id_token")?;
        let payload = id_token
            .split('.')
            .nth(1)
            .context("id_token ist kein JWT")?;
        let claims: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(payload.trim_end_matches('='))
                .context("id_token ist kein JWT")?,
        )
        .context("id_token ist kein JWT")?;
        self.check(&claims, nonce, common::session::now())
            .map_err(anyhow::Error::msg)
    }

    fn check(&self, claims: &Value, nonce: &str, now: u64) -> Result<Identity, String> {
        let issuer = claims["iss"].as_str().unwrap_or_default();
        if issuer.trim_end_matches('/') != self.issuer {
            return Err(format!("ID-Token von fremdem Aussteller „{issuer}“"));
        }
        let audience_ok = match &claims["aud"] {
            Value::String(audience) => *audience == self.client_id,
            Value::Array(audiences) => audiences
                .iter()
                .any(|audience| audience.as_str() == Some(&self.client_id)),
            _ => false,
        };
        let party_ok = claims["azp"]
            .as_str()
            .is_none_or(|party| party == self.client_id);
        if !audience_ok || !party_ok {
            return Err("ID-Token ist für eine andere Anwendung ausgestellt".into());
        }
        // Eine Minute Spielraum für abweichende Uhren
        if claims["exp"].as_u64().is_none_or(|exp| exp + 60 < now) {
            return Err("ID-Token ist abgelaufen. Uhrzeit des Servers prüfen.".into());
        }
        if claims["nonce"].as_str() != Some(nonce) {
            return Err("ID-Token gehört nicht zu dieser Anmeldung (Nonce)".into());
        }
        let subject = claims["sub"]
            .as_str()
            .filter(|sub| !sub.is_empty())
            .ok_or("ID-Token ohne Benutzer-ID (sub)")?;
        if let Some(group) = &self.allowed_group {
            let member = claims["groups"]
                .as_array()
                .is_some_and(|groups| groups.iter().any(|g| g.as_str() == Some(group)));
            if !member {
                return Err(format!("Nur Mitglieder der Gruppe „{group}“ haben Zugang."));
            }
        }
        let name = ["name", "preferred_username", "email"]
            .iter()
            .find_map(|key| claims[*key].as_str().filter(|value| !value.is_empty()))
            .unwrap_or(subject);
        Ok(Identity {
            subject: subject.to_owned(),
            name: name.to_owned(),
        })
    }
}

/// 32 Zufallsbytes, base64url-kodiert
pub fn random() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("Zufallszahlen: {error}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Prozentkodierung für Adressen und Formulare: alles außer A-Z a-z 0-9 - . _ ~
pub fn encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn client(group: Option<&str>) -> Client {
        Client {
            agent: ureq::Agent::new_with_defaults(),
            issuer: "https://id.example".into(),
            client_id: "app".into(),
            client_secret: "geheim".into(),
            redirect_uri: "https://app.example/auth/callback".into(),
            allowed_group: group.map(str::to_owned),
        }
    }

    fn claims() -> Value {
        json!({
            "iss": "https://id.example", "aud": "app", "exp": 1000, "nonce": "n",
            "sub": "u1", "name": "Tim", "groups": ["immobilien"]
        })
    }

    #[test]
    fn accepts_valid_token() {
        let identity = client(Some("immobilien"))
            .check(&claims(), "n", 900)
            .expect("gültig");
        assert_eq!(identity.subject, "u1");
        assert_eq!(identity.name, "Tim");
    }

    #[test]
    fn rejects_invalid_tokens() {
        let c = client(None);
        let with = |key: &str, value: Value| {
            let mut claims = claims();
            claims[key] = value;
            claims
        };
        assert!(
            c.check(&with("iss", json!("https://evil")), "n", 900)
                .is_err()
        );
        assert!(c.check(&with("aud", json!("other")), "n", 900).is_err());
        assert!(c.check(&with("aud", json!(["app", "x"])), "n", 900).is_ok());
        assert!(c.check(&with("azp", json!("x")), "n", 900).is_err());
        assert!(c.check(&claims(), "n", 2000).is_err());
        assert!(c.check(&claims(), "anders", 900).is_err());
        assert!(c.check(&with("sub", json!("")), "n", 900).is_err());
        assert!(client(Some("admins")).check(&claims(), "n", 900).is_err());
    }

    #[test]
    fn encodes_like_forms() {
        assert_eq!(encode("a b/ä?=&"), "a%20b%2F%C3%A4%3F%3D%26");
    }
}
