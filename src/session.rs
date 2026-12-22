//! Inhalt der Cookies für Sitzung und laufende Anmeldung, signiert über common::session

use common::session::{now, sign, verify};

/// Zustand zwischen Weiterleitung zum Identity Provider und Rückkehr
pub const LOGIN_COOKIE: &str = "__Host-immobilien_login";

pub fn set_cookie(name: &str, value: &str, max_age: u64) -> String {
    format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax")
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
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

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
}
