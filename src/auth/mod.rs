//! Authentication: principals, sessions, local login, OIDC, API keys, CSRF,
//! first-run setup and the auth middleware.

pub mod apikey;
pub mod csrf;
pub mod local;
pub mod middleware;
pub mod oidc;
pub mod principal;
pub mod session;
pub mod setup;

pub use principal::{
    AuthVia, KeyScope, PolicySnapshot, Principal, UserRole, UserStatus, matches_model_pattern,
};
