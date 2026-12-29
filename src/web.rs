//! Anmelden, Rückkehr vom Identity Provider und Abmelden unter /auth/.

use std::{net::Ipv4Addr, sync::Arc};

use anyhow::Result;
use askama::Template;
use axum::{
    Router,
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{AppendHeaders, Html, IntoResponse, Redirect, Response},
    routing::get,
};
use common::{
    http::{BASIS_CSS, favicon, is_same_origin, local_path, shutdown_signal, static_file},
    session::{SESSION_COOKIE, Session, cookie, now, set_cookie},
};
use serde::Deserialize;

use crate::{
    config::Config,
    oidc::{self, Client, Identity},
    session::{LOGIN_COOKIE, Login},
};

/// So lange darf die Anmeldung beim Identity Provider dauern
const LOGIN_SECONDS: u64 = 600;

const CSS: &str = "text/css; charset=utf-8";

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
    max_seconds: u64,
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
            expires: now() + LOGIN_SECONDS,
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
                    set_cookie(LOGIN_COOKIE, &cookie, LOGIN_SECONDS),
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
    let Some(login) =
        cookie(&headers, LOGIN_COOKIE).and_then(|value| Login::decode(&state.secret, value))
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
    let limit = now() + state.max_seconds;
    let session = Session {
        expires: (now() + state.session_seconds).min(limit),
        subject: identity.subject,
        name: identity.name,
        seconds: state.session_seconds,
        limit,
    };
    (
        AppendHeaders([
            (header::SET_COOKIE, session.set_cookie(&state.secret)),
            (header::SET_COOKIE, set_cookie(LOGIN_COOKIE, "", 0)),
        ]),
        Redirect::to(&login.target),
    )
        .into_response()
}

/// Ziel der Anmeldung in einem neuen Tab, während im anderen noch Eingaben stehen
/// (`sitzung.js` in common)
async fn logged_in() -> Response {
    let page = MessagePage {
        title: "Angemeldet",
        text: "Diesen Tab schließen und im anderen weiterarbeiten.",
        link: "/".to_owned(),
        link_label: "Zur Startseite",
        issuer: None,
    };
    match page.render() {
        Ok(html) => Html(html).into_response(),
        Err(error) => {
            eprintln!("Fehler: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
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
            [(header::SET_COOKIE, set_cookie(SESSION_COOKIE, "", 0))],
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

fn state(config: &Config) -> Shared {
    Arc::new(AppState {
        client: Client::new(config),
        secret: config.session_secret.clone(),
        session_seconds: config.session_hours * 3600,
        max_seconds: config.session_max_days * 24 * 3600,
    })
}

pub async fn serve(config: Config) -> Result<()> {
    let state = state(&config);

    // Früher Hinweis im Log, falls der Identity Provider nicht erreichbar ist
    let check = state.clone();
    tokio::task::spawn_blocking(move || match check.client.discover() {
        Ok(_) => eprintln!("Identity Provider {} erreichbar", check.client.issuer),
        Err(error) => eprintln!("Warnung: {error:#}"),
    });

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, config.port)).await?;
    eprintln!("Anmeldedienst läuft auf Port {}", config.port);
    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

fn app(state: Shared) -> Router {
    Router::new()
        .route("/auth/anmelden", get(login))
        .route("/auth/callback", get(callback))
        .route("/auth/angemeldet", get(logged_in))
        .route(
            "/auth/abmelden",
            get(|| async { Redirect::to("/") }).post(logout),
        )
        .route("/auth/health", get(|| async { StatusCode::OK }))
        .route(
            "/auth/static/basis.css",
            get(|| async { static_file(CSS, BASIS_CSS) }),
        )
        .route(
            "/auth/static/app.css",
            get(|| async { static_file(CSS, include_str!("../static/app.css")) }),
        )
        .route("/auth/static/favicon.svg", get(|| async { favicon() }))
        .fallback(|| async { (StatusCode::NOT_FOUND, "Diese Seite gibt es nicht.") })
        .layer(middleware::from_fn(guard))
        .with_state(state)
}

#[cfg(test)]
mod tests;
