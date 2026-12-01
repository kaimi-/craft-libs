//! The strict PKCS #12 reader (feature `pkcs12-strict`). One binary of its own, because the
//! crate's `it` binary needs the `formats` feature and the strict reader is built without it.

mod fuzz;
mod generate;
#[cfg(feature = "formats")]
mod openssl;
mod rules;
