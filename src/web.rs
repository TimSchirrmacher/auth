//! Anmelden, Rückkehr vom Identity Provider und Abmelden unter /auth/.

use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpStream},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use askama::Template;
use axum::{
    Router,
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{AppendHeaders, Html, IntoResponse, Redirect, Response},
    routing::get,
};
use serde::Deserialize;
use tokio::signal::unix::{SignalKind, signal};

use crate::{
    config::Config,
    oidc::{self, Client, Identity},
    session::{self, LOGIN_COOKIE, Login, SESSION_COOKIE, Session},
};

/// So lange darf die Anmeldung beim Identity Provider dauern
const LOGIN_SECONDS: u64 = 600;

const SECURITY_HEADERS: [(HeaderName, &str); 5] = [
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; \
         base-uri 'none'",
    ),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::REFERRER_POLICY, "same-origin"),
    (header::X_FRAME_OPTIONS, "DENY"),
    (header::CACHE_CONTROL, "no-store"),
];

struct AppState {
    client: Client,
    secret: Vec<u8>,
    session_seconds: u64,
}

type Shared = Arc<AppState>;

#[derive(Template)]
#[template(path = "message.html")]
struct MessagePage<'a> {
    title: &'a str,
    text: &'a str,
    link: String,
    link_label: &'a str,
    issuer: Option<&'a str>,
}

/// Ziel nach der Anmeldung: nur Pfade dieser Website, damit niemand über einen
/// präparierten Link auf eine fremde Seite weiterleiten kann.
fn local_path(target: &str) -> Option<&str> {
    let is_local = target.starts_with('/')
        && !target.starts_with("//")
        && !target.contains('\\')
        && !target.chars().any(char::is_control);
    is_local.then_some(target)
}

fn login_link(target: &str) -> String {
    format!("/auth/anmelden?zurueck={}", oidc::encode(target))
}

fn failure(status: StatusCode, text: &str, target: &str) -> Response {
    let page = MessagePage {
        title: "Anmeldung fehlgeschlagen",
        text,
        link: login_link(target),
        link_label: "Noch einmal anmelden",
        issuer: None,
    };
    match page.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => (status, text.to_owned()).into_response(),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    zurueck: Option<String>,
}

/// Leitet zum Identity Provider weiter. State, Nonce und PKCE-Verifier merkt sich ein
/// signiertes Cookie bis zur Rückkehr.
async fn login(State(state): State<Shared>, Query(query): Query<LoginQuery>) -> Response {
    let target = query
        .zurueck
        .as_deref()
        .and_then(local_path)
        .unwrap_or("/")
        .to_owned();
    let worker = state.clone();
    let started = tokio::task::spawn_blocking(move || -> Result<(String, String)> {
        let provider = worker.client.discover()?;
        let login = Login {
            expires: session::now() + LOGIN_SECONDS,
            state: oidc::random()?,
            nonce: oidc::random()?,
            verifier: oidc::random()?,
            target,
        };
        let url = worker.client.authorization_url(&provider, &login);
        Ok((url, login.encode(&worker.secret)))
    })
    .await;
    match started {
        Ok(Ok((url, cookie))) => (
            StatusCode::SEE_OTHER,
            [
                (header::LOCATION, url),
                (
                    header::SET_COOKIE,
                    session::set_cookie(LOGIN_COOKIE, &cookie, LOGIN_SECONDS),
                ),
            ],
        )
            .into_response(),
        Ok(Err(error)) => {
            eprintln!("Anmeldung nicht möglich: {error:#}");
            failure(
                StatusCode::BAD_GATEWAY,
                "Der Anmeldedienst ist gerade nicht erreichbar. Details stehen im Log des \
                 Containers auth.",
                query.zurueck.as_deref().and_then(local_path).unwrap_or("/"),
            )
        }
        Err(error) => {
            eprintln!("Anmeldung abgebrochen: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Rückkehr vom Identity Provider: Code einlösen, ID-Token prüfen, Sitzung beginnen.
async fn callback(
    State(state): State<Shared>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let Some(login) = session::cookie(&headers, LOGIN_COOKIE)
        .and_then(|value| Login::decode(&state.secret, value))
    else {
        return failure(
            StatusCode::BAD_REQUEST,
            "Die Anmeldung ist abgelaufen oder wurde in einem anderen Tab neu begonnen.",
            "/",
        );
    };
    if let Some(error) = &query.error {
        let description = query.error_description.as_deref().unwrap_or(error);
        eprintln!("Anmeldung abgelehnt: {error}: {description}");
        let text = format!("Der Anmeldedienst hat abgelehnt: {description}");
        return failure(StatusCode::FORBIDDEN, &text, &login.target);
    }
    let state_ok = query
        .state
        .as_deref()
        .is_some_and(|given| constant_time_eq(given.as_bytes(), login.state.as_bytes()));
    // RFC 9207: Antwort vom erwarteten Identity Provider
    let issuer_ok = query
        .iss
        .as_deref()
        .is_none_or(|iss| iss.trim_end_matches('/') == state.client.issuer);
    let (true, true, Some(code)) = (state_ok, issuer_ok, query.code) else {
        return failure(
            StatusCode::BAD_REQUEST,
            "Die Antwort des Anmeldedienstes passt nicht zu dieser Anmeldung.",
            &login.target,
        );
    };

    let worker = state.clone();
    let (verifier, nonce) = (login.verifier.clone(), login.nonce.clone());
    let redeemed = tokio::task::spawn_blocking(move || -> Result<Identity> {
        let provider = worker.client.discover()?;
        worker.client.redeem(&provider, &code, &verifier, &nonce)
    })
    .await;
    let identity = match redeemed {
        Ok(Ok(identity)) => identity,
        Ok(Err(error)) => {
            eprintln!("Anmeldung fehlgeschlagen: {error:#}");
            return failure(StatusCode::FORBIDDEN, &format!("{error:#}"), &login.target);
        }
        Err(error) => {
            eprintln!("Anmeldung abgebrochen: {error}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    eprintln!("Angemeldet: {} ({})", identity.name, identity.subject);
    let session = Session {
        expires: session::now() + state.session_seconds,
        subject: identity.subject,
        name: identity.name,
    };
    (
        AppendHeaders([
            (
                header::SET_COOKIE,
                session::set_cookie(
                    SESSION_COOKIE,
                    &session.encode(&state.secret),
                    state.session_seconds,
                ),
            ),
            (header::SET_COOKIE, session::set_cookie(LOGIN_COOKIE, "", 0)),
        ]),
        Redirect::to(&login.target),
    )
        .into_response()
}

/// Beendet die Sitzung in dieser Anwendung. Beim Identity Provider bleibt man angemeldet.
async fn logout(State(state): State<Shared>) -> Response {
    let page = MessagePage {
        title: "Abgemeldet",
        text: "Du bist von der Immobilienverwaltung abgemeldet.",
        link: login_link("/"),
        link_label: "Wieder anmelden",
        issuer: Some(&state.client.issuer),
    };
    match page.render() {
        Ok(html) => (
            [(
                header::SET_COOKIE,
                session::set_cookie(SESSION_COOKIE, "", 0),
            )],
            Html(html),
        )
            .into_response(),
        Err(error) => {
            eprintln!("Fehler: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn guard(request: Request, next: Next) -> Response {
    let is_read = matches!(*request.method(), Method::GET | Method::HEAD);
    if !is_read && !is_same_origin(request.headers()) {
        return (StatusCode::FORBIDDEN, "Anfrage von fremder Seite abgelehnt").into_response();
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in SECURITY_HEADERS {
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
    response
}

fn is_same_origin(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        return matches!(site.as_bytes(), b"same-origin" | b"none");
    }
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let origin_host = origin
        .to_str()
        .ok()
        .and_then(|origin| origin.split_once("://"))
        .map(|(_, host)| host);
    let host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok());
    origin_host.is_some() && origin_host == host
}

async fn css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "private, max-age=3600"),
        ],
        include_str!("../static/app.css"),
    )
        .into_response()
}

async fn favicon() -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "private, max-age=86400"),
        ],
        include_str!("../static/favicon.svg"),
    )
        .into_response()
}

pub async fn serve(config: Config) -> Result<()> {
    let state = Arc::new(AppState {
        client: Client::new(&config),
        secret: config.session_secret,
        session_seconds: config.session_hours * 3600,
    });

    // Früher Hinweis im Log, falls der Identity Provider nicht erreichbar ist
    let check = state.clone();
    tokio::task::spawn_blocking(move || match check.client.discover() {
        Ok(_) => eprintln!("Identity Provider {} erreichbar", check.client.issuer),
        Err(error) => eprintln!("Warnung: {error:#}"),
    });

    let app = Router::new()
        .route("/auth/anmelden", get(login))
        .route("/auth/callback", get(callback))
        .route(
            "/auth/abmelden",
            get(|| async { Redirect::to("/") }).post(logout),
        )
        .route("/auth/health", get(|| async { StatusCode::OK }))
        .route("/auth/static/app.css", get(css))
        .route("/auth/static/favicon.svg", get(favicon))
        .fallback(|| async { (StatusCode::NOT_FOUND, "Diese Seite gibt es nicht.") })
        .layer(middleware::from_fn(guard))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, config.port)).await?;
    eprintln!("Anmeldedienst läuft auf Port {}", config.port);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let Ok(mut terminate) = signal(SignalKind::terminate()) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = terminate.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

/// Für den Healthcheck im Container: das Image hat kein curl.
pub fn health_check(path: &str) -> Result<()> {
    let port = crate::config::port()?;
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .context("Anmeldedienst nicht erreichbar")?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut response = [0u8; 12];
    stream.read_exact(&mut response)?;
    if !response.ends_with(b" 200") {
        bail!(
            "Healthcheck fehlgeschlagen: {}",
            String::from_utf8_lossy(&response)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_only_local_targets() {
        assert_eq!(local_path("/umsaetze/?a=1"), Some("/umsaetze/?a=1"));
        assert_eq!(local_path("//evil.example"), None);
        assert_eq!(local_path("https://evil.example"), None);
        assert_eq!(local_path("/\\evil.example"), None);
        assert_eq!(local_path("/a\nb"), None);
    }
}
