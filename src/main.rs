mod config;
mod oidc;
mod session;
mod web;

use std::process::ExitCode;

use anyhow::Result;

const USAGE: &str = "\
Verwendung: auth <Befehl>
  run      Anmeldedienst starten (Standard)
  health   Fehlercode 1, wenn der Dienst nicht antwortet";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        [] | ["run"] => run(),
        ["health"] => web::health_check("/auth/health"),
        _ => Err(anyhow::anyhow!("unbekannter Befehl\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Fehler: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let config = config::Config::load()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(web::serve(config))
}
