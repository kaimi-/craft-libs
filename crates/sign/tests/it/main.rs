#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod domain;
mod files;
mod fingerprint;
mod record;
#[cfg(feature = "sign")]
mod signing;
mod support;
