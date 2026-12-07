//! API keys, session tokens and CSRF tokens.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::random_array;

pub const API_KEY_PREFIX: &str = "kigi_";
/// Base62 digits needed for 256 bits (62^43 > 2^256).
pub const API_KEY_BODY_LEN: usize = 43;
const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// A newly minted API key. `secret` is shown to the user exactly once.
pub struct GeneratedApiKey {
    pub secret: SecretString,
    /// HMAC-SHA-256(pepper, key), stored in `api_keys.digest`.
    pub digest: [u8; 32],
    /// `kigi_AbCd...WxYz`, stored for display.
    pub display_hint: String,
}

impl std::fmt::Debug for GeneratedApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedApiKey")
            .field("display_hint", &self.display_hint)
            .finish_non_exhaustive()
    }
}

/// Encodes 32 bytes as exactly 43 base62 digits (big-endian, zero padded).
fn base62_encode(bytes: &[u8; 32]) -> String {
    let mut number = *bytes;
    let mut digits = [0u8; API_KEY_BODY_LEN];
    for slot in digits.iter_mut().rev() {
        let mut remainder: u32 = 0;
        for byte in number.iter_mut() {
            let acc = (remainder << 8) | u32::from(*byte);
            *byte = (acc / 62) as u8;
            remainder = acc % 62;
        }
        *slot = BASE62[remainder as usize];
    }
    digits.iter().map(|d| char::from(*d)).collect()
}

/// Generates `kigi_` + base62(32 CSPRNG bytes).
pub fn generate_api_key(pepper: &[u8; 32]) -> GeneratedApiKey {
    let body = base62_encode(&random_array::<32>());
    let key = format!("{API_KEY_PREFIX}{body}");
    let display_hint = display_hint(&key);
    let digest = api_key_digest(pepper, &key);
    GeneratedApiKey {
        secret: SecretString::from(key),
        digest,
        display_hint,
    }
}

/// `kigi_` + first 4 + `...` + last 4 characters of the body.
pub fn display_hint(key: &str) -> String {
    let body = key.strip_prefix(API_KEY_PREFIX).unwrap_or(key);
    let chars: Vec<char> = body.chars().collect();
    if chars.len() < 8 {
        return format!("{API_KEY_PREFIX}...");
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{API_KEY_PREFIX}{head}...{tail}")
}

/// Cheap syntax check before any database lookup.
pub fn looks_like_api_key(candidate: &str) -> bool {
    candidate.strip_prefix(API_KEY_PREFIX).is_some_and(|body| {
        body.len() == API_KEY_BODY_LEN && body.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// HMAC-SHA-256 lookup digest of a presented API key.
pub fn api_key_digest(pepper: &[u8; 32], key: &str) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(pepper)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    mac.update(key.as_bytes());
    mac.finalize().into_bytes().into()
}

/// A session token for the cookie, and the SHA-256 hash stored in the DB.
pub fn generate_session_token() -> (SecretString, [u8; 32]) {
    let token = URL_SAFE_NO_PAD.encode(random_array::<32>());
    let hash = session_token_hash(&token);
    (SecretString::from(token), hash)
}

pub fn session_token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// 256-bit CSRF token as URL-safe base64.
pub fn generate_csrf_token() -> String {
    URL_SAFE_NO_PAD.encode(random_array::<32>())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Constant-time CSRF comparison; empty tokens never match.
pub fn verify_csrf(expected: &str, provided: &str) -> bool {
    !expected.is_empty() && constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

/// Constant-time comparison of a presented secret with a stored one.
pub fn secret_eq(a: &SecretString, b: &str) -> bool {
    constant_time_eq(a.expose_secret().as_bytes(), b.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_shape_and_digest() {
        let pepper = [1u8; 32];
        let key = generate_api_key(&pepper);
        let text = key.secret.expose_secret();
        assert!(text.starts_with("kigi_"));
        assert_eq!(text.len(), 5 + 43);
        assert!(looks_like_api_key(text));
        assert_eq!(key.digest, api_key_digest(&pepper, text));
        assert_ne!(key.digest, api_key_digest(&[2u8; 32], text));
        assert!(key.display_hint.starts_with("kigi_") && key.display_hint.contains("..."));
        assert_eq!(key.display_hint.len(), 5 + 4 + 3 + 4);
        assert!(!format!("{key:?}").contains(text));
    }

    #[test]
    fn api_keys_are_unique() {
        let pepper = [1u8; 32];
        let a = generate_api_key(&pepper);
        let b = generate_api_key(&pepper);
        assert_ne!(a.secret.expose_secret(), b.secret.expose_secret());
        assert_ne!(a.digest, b.digest);
    }

    #[test]
    fn base62_encoding_is_fixed_width() {
        assert_eq!(base62_encode(&[0u8; 32]), "0".repeat(43));
        let max = base62_encode(&[0xffu8; 32]);
        assert_eq!(max.len(), 43);
        let mut one = [0u8; 32];
        one[31] = 61;
        assert!(base62_encode(&one).ends_with('z'));
    }

    #[test]
    fn rejects_malformed_keys() {
        assert!(!looks_like_api_key("sk-abc"));
        assert!(!looks_like_api_key("kigi_short"));
        assert!(!looks_like_api_key(&format!("kigi_{}", "-".repeat(43))));
    }

    #[test]
    fn session_and_csrf_tokens() {
        let (token, hash) = generate_session_token();
        assert_eq!(session_token_hash(token.expose_secret()), hash);
        let csrf = generate_csrf_token();
        assert_eq!(csrf.len(), 43);
        assert!(verify_csrf(&csrf, &csrf.clone()));
        assert!(!verify_csrf(&csrf, "nope"));
        assert!(!verify_csrf("", ""));
        assert!(secret_eq(&token, token.expose_secret()));
    }
}
