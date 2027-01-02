//! In-process traffic assessment and challenge handling for NGINX.

mod ai;
pub mod browser_check;
pub mod captcha;
pub mod challenge_page;
pub mod config;
pub mod crawler;
mod crawler_feed;
pub mod fingerprint;
pub mod geo;
pub mod pages;
mod pictograms;
// NGINX symbols are provided by the host process when the shared module is
// loaded. A standalone Rust unit-test executable does not have those symbols.
#[cfg(all(feature = "nginx-module", not(test)))]
mod nginx;
pub mod policy;
#[cfg(all(feature = "nginx-module", not(test)))]
mod replay;
pub mod runtime;
mod social;
pub mod telemetry;
pub mod token;
