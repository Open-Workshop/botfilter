//! In-process traffic assessment and challenge handling for NGINX.

pub mod captcha;
pub mod config;
pub mod crawler;
mod crawler_feed;
pub mod fingerprint;
pub mod geo;
#[cfg(feature = "nginx-module")]
mod nginx;
pub mod policy;
#[cfg(feature = "nginx-module")]
mod replay;
pub mod runtime;
pub mod token;
