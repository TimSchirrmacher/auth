//! Inhalt des Cookies für die laufende Anmeldung, signiert über common::session. Die Sitzung
//! selbst beschreibt common::session::Session.

use common::session::{clean, now, sign, verify};

/// Zustand zwischen Weiterleitung zum Identity Provider und Rückkehr
pub const LOGIN_COOKIE: &str = "__Host-immobilien_login";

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
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn login(expires: u64) -> Login {
        Login {
            expires,
            state: "s".into(),
            nonce: "n".into(),
            verifier: "v".into(),
            target: "/umsaetze/\n".into(),
        }
    }

    #[test]
    fn accepts_own_login() {
        let value = login(now() + 60).encode(SECRET);
        let decoded = Login::decode(SECRET, &value).expect("gültig");
        assert_eq!((&*decoded.nonce, &*decoded.target), ("n", "/umsaetze/"));
    }

    #[test]
    fn rejects_expired_forged_or_foreign_cookies() {
        assert!(Login::decode(SECRET, &login(now() - 1).encode(SECRET)).is_none());
        let value = login(now() + 60).encode(SECRET);
        assert!(Login::decode(b"another secret of at least 32 bytes", &value).is_none());
        let (_, tag) = value.split_once('.').unwrap_or_default();
        let content = "99999999999\ns\nn\nv\n/";
        let forged = format!("{}.{tag}", URL_SAFE_NO_PAD.encode(content));
        assert!(Login::decode(SECRET, &forged).is_none());
        // Ein Sitzungs-Cookie ist keine laufende Anmeldung
        let session = sign(SECRET, "session", content);
        assert!(Login::decode(SECRET, &session).is_none());
        assert!(Login::decode(SECRET, "kaputt").is_none());
    }
}
