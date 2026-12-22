mod config;
mod oidc;
mod session;
mod web;

use std::process::ExitCode;

fn main() -> ExitCode {
    common::cli::server("auth", "/auth/health", || async {
        web::serve(config::Config::load()?).await
    })
}
