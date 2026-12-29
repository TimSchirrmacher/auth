//! Der ganze Ablauf der Anmeldung gegen einen nachgestellten Identity Provider

use std::sync::Mutex;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::testing::{
    Browser, Page,
    server::{Request as Asked, Response as Answer, Server},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;

const SECRET: &[u8] = b"geheimer Schluessel nur fuer die Tests";

/// Was der Identity Provider ins nächste ID-Token schreibt
type Claims = Arc<Mutex<Value>>;

fn provider(claims: &Claims) -> Server {
    let claims = claims.clone();
    Server::start(move |request| {
        let host = format!("http://{}", request.header("host"));
        match request.path.as_str() {
            "/.well-known/openid-configuration" => Answer::json(
                200,
                json!({
                    "issuer": host,
                    "authorization_endpoint": format!("{host}/authorize"),
                    "token_endpoint": format!("{host}/token"),
                })
                .to_string(),
            ),
            "/token" => {
                let mut claims = claims.lock().unwrap().clone();
                if claims["iss"].is_null() {
                    claims["iss"] = json!(host);
                }
                let token = format!("e30.{}.x", URL_SAFE_NO_PAD.encode(claims.to_string()));
                Answer::json(200, json!({ "id_token": token }).to_string())
            }
            _ => Answer::new(404, "text/plain", ""),
        }
    })
}

struct Setup {
    provider: Server,
    claims: Claims,
    browser: Browser,
}

fn browser(issuer: &str, group: Option<&str>) -> Browser {
    let config = Config {
        issuer: issuer.to_owned(),
        client_id: "app".into(),
        client_secret: "geh:eim".into(),
        allowed_group: group.map(str::to_owned),
        public_url: "https://immobilien.test".into(),
        session_secret: SECRET.to_vec(),
        session_hours: 12,
        session_max_days: 30,
        port: 0,
    };
    Browser::new(app(state(&config))).logged_out()
}

fn start(group: Option<&str>) -> Setup {
    let claims = Claims::default();
    let provider = provider(&claims);
    Setup {
        browser: browser(&provider.url, group),
        provider,
        claims,
    }
}

fn parameter(address: &str, name: &str) -> String {
    let query = address.split_once('?').map_or("", |(_, query)| query);
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("{name} fehlt in {address}"))
        .to_owned()
}

/// Wert eines Cookies, das die Antwort setzt, samt Eigenschaften
fn set_cookie(page: &Page, name: &str) -> String {
    page.headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| value.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("Cookie {name} fehlt"))
        .to_owned()
}

impl Setup {
    /// Beginnt eine Anmeldung: Adresse beim Identity Provider und Browser mit dem Cookie
    async fn begin(&self, path: &str) -> (String, Browser) {
        let page = self.browser.get(path).await;
        let address = page.redirect().to_owned();
        let cookie = set_cookie(&page, LOGIN_COOKIE);
        let value = cookie.split(';').next().unwrap_or_default();
        let cookie = format!("{LOGIN_COOKIE}={value}");
        (address, self.browser.with_cookie(Some(&cookie)))
    }

    /// Kommt vom Identity Provider zurück, `change` ändert die Angaben im ID-Token
    async fn finish(&self, change: impl FnOnce(&mut Value)) -> Page {
        let (address, browser) = self.begin("/auth/anmelden?zurueck=/umsaetze/").await;
        let mut claims = json!({
            "aud": "app", "exp": now() + 60, "nonce": parameter(&address, "nonce"),
            "sub": "u1", "name": "Erika Muster", "groups": ["immobilien"],
        });
        change(&mut claims);
        *self.claims.lock().unwrap() = claims;
        let state = parameter(&address, "state");
        browser
            .get(&format!("/auth/callback?code=abc&state={state}"))
            .await
    }

    fn token_request(&self) -> Asked {
        let mut requests = self.provider.requests();
        requests.retain(|request| request.path == "/token");
        requests.pop().expect("Anfrage nach dem Token")
    }
}

#[tokio::test]
async fn login_starts_a_session_and_returns() {
    let setup = start(Some("immobilien"));
    let (address, browser) = setup
        .begin("/auth/anmelden?zurueck=%2Fumsaetze%2F%3Fseite%3D2")
        .await;
    assert!(address.starts_with(&format!(
        "{}/authorize?response_type=code&",
        setup.provider.url
    )));
    assert_eq!(parameter(&address, "client_id"), "app");
    assert_eq!(
        parameter(&address, "redirect_uri"),
        "https%3A%2F%2Fimmobilien.test%2Fauth%2Fcallback"
    );
    assert_eq!(
        parameter(&address, "scope"),
        "openid%20profile%20email%20groups"
    );
    assert_eq!(parameter(&address, "code_challenge_method"), "S256");

    *setup.claims.lock().unwrap() = json!({
        "aud": ["app"], "exp": now() + 60, "nonce": parameter(&address, "nonce"),
        "sub": "u1", "name": "Erika Muster", "groups": ["immobilien"],
    });
    let issuer = oidc::encode(&setup.provider.url);
    let state = parameter(&address, "state");
    let page = browser
        .get(&format!(
            "/auth/callback?code=a%26b&state={state}&iss={issuer}"
        ))
        .await;
    assert_eq!(page.redirect(), "/umsaetze/?seite=2");
    let cookie = set_cookie(&page, SESSION_COOKIE);
    let (value, attributes) = cookie.split_once(';').unwrap();
    assert_eq!(
        attributes.trim(),
        "Path=/; Max-Age=43200; HttpOnly; Secure; SameSite=Lax"
    );
    // So prüfen es die Oberflächen
    let mut headers = HeaderMap::new();
    let line = format!("{SESSION_COOKIE}={value}");
    headers.insert(header::COOKIE, line.parse().unwrap());
    let session = Session::from_headers(SECRET, &headers).unwrap();
    assert_eq!(session.name, "Erika Muster");
    assert_eq!(session.seconds, 12 * 3600);
    assert_eq!((session.limit - now() + 5) / 86400, 30);
    assert!(set_cookie(&page, LOGIN_COOKIE).starts_with("; Path=/; Max-Age=0"));

    // PKCE: Der Verifier passt zur Prüfsumme aus dem ersten Schritt
    let request = setup.token_request();
    let verifier = parameter(&format!("?{}", request.body), "code_verifier");
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        parameter(&address, "code_challenge")
    );
    assert!(request.body.contains("code=a%26b"), "{}", request.body);
    // „app:geh%3Aeim“
    assert_eq!(
        request.header("authorization"),
        "Basic YXBwOmdlaCUzQWVpbQ=="
    );
}

#[tokio::test]
async fn faulty_tokens_are_rejected() {
    let setup = start(Some("immobilien"));
    setup.finish(|_| {}).await.redirect();
    type Change = fn(&mut Value);
    let cases: [(Change, &str); 6] = [
        (|c| c["exp"] = json!(now() - 100), "abgelaufen"),
        (|c| c["nonce"] = json!("alt"), "nicht zu dieser Anmeldung"),
        (|c| c["aud"] = json!("andere"), "andere Anwendung"),
        (
            |c| c["iss"] = json!("https://evil.example"),
            "fremdem Aussteller",
        ),
        (|c| c["groups"] = json!(["andere"]), "Gruppe „immobilien“"),
        (|c| c["sub"] = Value::Null, "ohne Benutzer-ID"),
    ];
    for (change, message) in cases {
        let page = setup.finish(change).await;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{message}");
        page.shows("Anmeldung fehlgeschlagen").shows(message);
        // Kein Cookie, aber ein Weg zurück auf dieselbe Seite
        assert!(page.headers.get("set-cookie").is_none());
        page.link("/auth/anmelden?zurueck=%2Fumsaetze%2F");
    }
}

#[tokio::test]
async fn answers_that_do_not_belong_together_are_rejected() {
    let setup = start(None);
    let (address, browser) = setup.begin("/auth/anmelden").await;
    assert_eq!(parameter(&address, "scope"), "openid%20profile%20email");
    let state = parameter(&address, "state");
    for (query, status, message) in [
        ("code=a&state=falsch".to_owned(), 400, "passt nicht"),
        ("code=a".into(), 400, "passt nicht"),
        (format!("state={state}"), 400, "passt nicht"),
        (
            format!("code=a&state={state}&iss=https://evil.example"),
            400,
            "passt nicht",
        ),
        (
            "error=access_denied&error_description=Nicht%20%3Cb%3Eerlaubt".into(),
            403,
            "abgelehnt: Nicht <b>erlaubt",
        ),
        (
            "error=access_denied".into(),
            403,
            "abgelehnt: access_denied",
        ),
    ] {
        let page = browser.get(&format!("/auth/callback?{query}")).await;
        assert_eq!(page.status.as_u16(), status, "{query}");
        page.shows(message);
    }
    // Ohne Cookie, etwa nach zehn Minuten
    let page = setup
        .browser
        .get(&format!("/auth/callback?code=a&state={state}"))
        .await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
    page.shows("abgelaufen");
    assert!(setup.provider.requests().iter().all(|r| r.path != "/token"));
}

#[tokio::test]
async fn never_redirects_to_foreign_sites() {
    let setup = start(None);
    for target in ["//evil.example", "https://evil.example", "/%5Cevil.example"] {
        let page = setup
            .browser
            .get(&format!("/auth/anmelden?zurueck={target}"))
            .await;
        let cookie = set_cookie(&page, LOGIN_COOKIE);
        let value = cookie.split(';').next().unwrap();
        assert_eq!(
            Login::decode(SECRET, value).unwrap().target,
            "/",
            "{target}"
        );
    }
}

#[tokio::test]
async fn explains_a_broken_provider() {
    let page = browser("http://127.0.0.1:1", None)
        .get("/auth/anmelden?zurueck=/eingang/")
        .await;
    assert_eq!(page.status, StatusCode::BAD_GATEWAY);
    page.shows("gerade nicht erreichbar");
    page.link("/auth/anmelden?zurueck=%2Feingang%2F");
    let document = |issuer: &str, endpoint: &str| {
        json!({ "issuer": issuer, "authorization_endpoint": endpoint, "token_endpoint": endpoint })
            .to_string()
    };
    for (status, body) in [
        (500, String::new()),
        (200, "<html>".into()),
        (
            200,
            document("https://evil.example", "https://evil.example/"),
        ),
        (200, "{}".into()),
    ] {
        let server = Server::start(move |_| Answer::json(status, body.clone()));
        let page = browser(&server.url, None).get("/auth/anmelden").await;
        assert_eq!(page.status, StatusCode::BAD_GATEWAY);
    }
    // Der Code lässt sich nicht einlösen
    let server = Server::start(move |request| {
        let host = format!("http://{}", request.header("host"));
        match request.path.as_str() {
            "/token" => Answer::json(400, r#"{"error": "invalid_grant"}"#),
            _ => Answer::json(
                200,
                json!({ "issuer": host, "authorization_endpoint": format!("{host}/a?b=c"),
                        "token_endpoint": format!("{host}/token") })
                .to_string(),
            ),
        }
    });
    let setup = Setup {
        browser: browser(&server.url, None),
        provider: server,
        claims: Claims::default(),
    };
    let page = setup.finish(|_| {}).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    page.shows("HTTP 400").shows("invalid_grant");
}

#[tokio::test]
async fn logs_out_only_on_request_of_the_own_site() {
    let setup = start(None);
    assert_eq!(setup.browser.get("/auth/abmelden").await.redirect(), "/");
    let page = setup
        .browser
        .send(
            Method::POST,
            "/auth/abmelden",
            &[("sec-fetch-site", "cross-site")],
            Vec::new(),
        )
        .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(page.headers.get("set-cookie").is_none());
    let page = setup.browser.get("/auth/angemeldet").await.ok();
    page.shows("im anderen weiterarbeiten");
    let page = setup.browser.post("/auth/abmelden", &[]).await.ok();
    page.shows("Abgemeldet").shows("Wieder anmelden");
    assert!(set_cookie(&page, SESSION_COOKIE).starts_with("; Path=/; Max-Age=0"));
}

#[tokio::test]
async fn pages_are_complete_and_protected() {
    let setup = start(None);
    let page = setup.browser.post("/auth/abmelden", &[]).await.ok();
    assert!(
        page.header("content-security-policy")
            .starts_with("default-src 'none'")
    );
    assert_eq!(page.header("cache-control"), "no-store");
    assert_eq!(page.header("x-frame-options"), "DENY");
    for file in ["basis.css", "app.css", "favicon.svg"] {
        let path = format!("/auth/static/{file}");
        assert!(page.html().contains(&path), "{file}");
        let file = setup.browser.get(&path).await;
        assert_eq!(file.status, StatusCode::OK);
        assert_eq!(file.header("cache-control"), "private, max-age=3600");
    }
    assert_eq!(setup.browser.get("/auth/health").await.status, 200);
    assert_eq!(setup.browser.get("/auth/fehlt").await.status, 404);
}
