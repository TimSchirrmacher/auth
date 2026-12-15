//! Signierte Cookies: Inhalt base64url-kodiert, dahinter ein HMAC-SHA256 mit SESSION_SECRET.
//! Der Zweck geht in die Signatur ein, damit sich ein Cookie nicht als ein anderes ausgeben
//! lässt. Die Oberflächen prüfen das Sitzungs-Cookie mit demselben Code.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, header};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// `__Host-`: nur über HTTPS, nur für genau diese Adresse und den Pfad "/"
pub const SESSION_COOKIE: &str = "__Host-immobilien_session";
/// Zustand zwischen Weiterleitung zum Identity Provider und Rückkehr
pub const LOGIN_COOKIE: &str = "__Host-immobilien_login";

fn mac(secret: &[u8], purpose: &str, payload: &str) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret).expect("HMAC akzeptiert Schlüssel jeder Länge");
    mac.update(purpose.as_bytes());
    mac.update(b".");
    mac.update(payload.as_bytes());
    mac
}

pub fn sign(secret: &[u8], purpose: &str, content: &str) -> String {
    let payload = URL_SAFE_NO_PAD.encode(content);
    let tag = mac(secret, purpose, &payload).finalize().into_bytes();
    format!("{payload}.{}", URL_SAFE_NO_PAD.encode(tag))
}

/// Inhalt eines Cookies, wenn die Signatur stimmt. Der Vergleich dauert immer gleich lang.
pub fn verify(secret: &[u8], purpose: &str, value: &str) -> Option<String> {
    let (payload, tag) = value.split_once('.')?;
    let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
    mac(secret, purpose, payload).verify_slice(&tag).ok()?;
    String::from_utf8(URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
}

pub fn set_cookie(name: &str, value: &str, max_age: u64) -> String {
    format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax")
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Zeilenumbrüche trennen die Felder im Cookie
fn clean(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

pub struct Session {
    pub expires: u64,
    pub subject: String,
    pub name: String,
}

impl Session {
    pub fn encode(&self, secret: &[u8]) -> String {
        let content = format!(
            "{}\n{}\n{}",
            self.expires,
            clean(&self.subject),
            clean(&self.name)
        );
        sign(secret, "session", &content)
    }

    #[cfg(test)]
    pub fn decode(secret: &[u8], value: &str) -> Option<Self> {
        let content = verify(secret, "session", value)?;
        let mut fields = content.splitn(3, '\n');
        let session = Self {
            expires: fields.next()?.parse().ok()?,
            subject: fields.next()?.to_owned(),
            name: fields.next()?.to_owned(),
        };
        (session.expires > now()).then_some(session)
    }
}

/// Was zwischen Weiterleitung und Rückkehr erhalten bleiben muss
pub struct Login {
    pub expires: u64,
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    /// Seite, auf die es nach der Anmeldung zurückgeht
    pub target: String,
}

impl Login {
    pub fn encode(&self, secret: &[u8]) -> String {
        let content = format!(
            "{}\n{}\n{}\n{}\n{}",
            self.expires,
            self.state,
            self.nonce,
            self.verifier,
            clean(&self.target)
        );
        sign(secret, "login", &content)
    }

    pub fn decode(secret: &[u8], value: &str) -> Option<Self> {
        let content = verify(secret, "login", value)?;
        let mut fields = content.splitn(5, '\n');
        let login = Self {
            expires: fields.next()?.parse().ok()?,
            state: fields.next()?.to_owned(),
            nonce: fields.next()?.to_owned(),
            verifier: fields.next()?.to_owned(),
            target: fields.next()?.to_owned(),
        };
        (login.expires > now()).then_some(login)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn session(expires: u64) -> Session {
        Session {
            expires,
            subject: "abc".into(),
            name: "Tim\nS".into(),
        }
    }

    #[test]
    fn accepts_own_session() {
        let value = session(now() + 60).encode(SECRET);
        let decoded = Session::decode(SECRET, &value).expect("gültig");
        assert_eq!(decoded.subject, "abc");
        assert_eq!(decoded.name, "TimS");
    }

    #[test]
    fn rejects_expired_forged_or_foreign_cookies() {
        assert!(Session::decode(SECRET, &session(now() - 1).encode(SECRET)).is_none());
        let value = session(now() + 60).encode(SECRET);
        assert!(Session::decode(b"another secret of at least 32 bytes", &value).is_none());
        let (_, tag) = value.split_once('.').unwrap_or_default();
        let forged = format!("{}.{tag}", URL_SAFE_NO_PAD.encode("99999999999\nadmin\nx"));
        assert!(Session::decode(SECRET, &forged).is_none());
        // Ein Login-Cookie ist keine Sitzung
        let login = sign(SECRET, "login", "99999999999\nadmin\nx");
        assert!(Session::decode(SECRET, &login).is_none());
        assert!(Session::decode(SECRET, "kaputt").is_none());
    }

    #[test]
    fn reads_cookie_header() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "a=1; b=2=3".parse().unwrap());
        assert_eq!(cookie(&headers, "b"), Some("2=3"));
        assert_eq!(cookie(&headers, "c"), None);
    }
}
