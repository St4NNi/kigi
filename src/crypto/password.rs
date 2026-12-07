//! Argon2id password hashing on the blocking pool, bounded by a semaphore.

use std::sync::Arc;

use argon2::password_hash::phc::PasswordHash;
use argon2::{Algorithm, Argon2, Params, PasswordHasher as _, PasswordVerifier as _, Version};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::{OnceCell, Semaphore};

use super::{CryptoError, random_array};

/// Production cost: 64 MiB, 3 iterations, 1 lane.
pub const ARGON2_M_COST_KIB: u32 = 64 * 1024;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 1;
/// Concurrent hashes allowed at once (each holds `m_cost` of memory).
pub const MAX_CONCURRENT_HASHES: usize = 4;
/// Longer inputs are rejected before hashing.
pub const MAX_PASSWORD_BYTES: usize = 1024;

/// Argon2id hasher. Cheap to clone.
#[derive(Clone)]
pub struct PasswordHasher {
    params: Params,
    permits: Arc<Semaphore>,
    dummy: Arc<OnceCell<String>>,
}

impl std::fmt::Debug for PasswordHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHasher")
            .field("m_cost", &self.params.m_cost())
            .field("t_cost", &self.params.t_cost())
            .field("p_cost", &self.params.p_cost())
            .finish()
    }
}

impl PasswordHasher {
    /// Production parameters.
    pub fn new() -> Result<Self, CryptoError> {
        Self::with_params(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST)
    }

    /// Custom parameters (tests use a low memory cost for speed).
    pub fn with_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, CryptoError> {
        let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
            .map_err(|e| CryptoError::Password(e.to_string()))?;
        Ok(Self {
            params,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_HASHES)),
            dummy: Arc::new(OnceCell::new()),
        })
    }

    fn argon2(params: Params) -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    }

    async fn run_blocking<T, F>(&self, work: F) -> Result<T, CryptoError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, CryptoError> + Send + 'static,
    {
        // The worker owns the permit, so a cancelled caller cannot release it
        // while the hash is still running.
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_| CryptoError::Password("hasher closed".into()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| CryptoError::Password("hashing task failed".into()))?
    }

    /// Returns a PHC string (`$argon2id$v=19$m=65536,t=3,p=1$...`).
    pub async fn hash(&self, password: &SecretString) -> Result<String, CryptoError> {
        let password = password.clone();
        if password.expose_secret().len() > MAX_PASSWORD_BYTES {
            return Err(CryptoError::Password("password too long".into()));
        }
        let params = self.params.clone();
        self.run_blocking(move || {
            let salt = random_array::<16>();
            Self::argon2(params)
                .hash_password_with_salt(password.expose_secret().as_bytes(), &salt)
                .map(|hash| hash.to_string())
                .map_err(|e| CryptoError::Password(e.to_string()))
        })
        .await
    }

    /// Verifies `password` against a stored PHC string. Malformed hashes and
    /// overlong passwords return `Ok(false)` after doing equivalent work.
    pub async fn verify(&self, password: &SecretString, phc: &str) -> Result<bool, CryptoError> {
        if password.expose_secret().len() > MAX_PASSWORD_BYTES || PasswordHash::new(phc).is_err() {
            self.verify_dummy(password).await?;
            return Ok(false);
        }
        let password = password.clone();
        let phc = phc.to_owned();
        let params = self.params.clone();
        self.run_blocking(move || {
            let ok = Self::argon2(params)
                .verify_password(password.expose_secret().as_bytes(), phc.as_str())
                .is_ok();
            Ok(ok)
        })
        .await
    }

    /// Spends the same time as a real verification and always fails. Use it
    /// for unknown users so login timing does not reveal account existence.
    pub async fn verify_dummy(&self, password: &SecretString) -> Result<bool, CryptoError> {
        let dummy = self
            .dummy
            .get_or_try_init(|| async {
                let random = SecretString::from(hex::encode(random_array::<16>()));
                self.hash(&random).await
            })
            .await?
            .clone();
        let candidate = SecretString::from(
            password
                .expose_secret()
                .chars()
                .take(MAX_PASSWORD_BYTES)
                .collect::<String>(),
        );
        let params = self.params.clone();
        self.run_blocking(move || {
            let _ = Self::argon2(params)
                .verify_password(candidate.expose_secret().as_bytes(), dummy.as_str());
            Ok(false)
        })
        .await
    }

    /// True when `phc` uses another algorithm, version or cost than configured.
    pub fn needs_rehash(&self, phc: &str) -> bool {
        let Ok(hash) = PasswordHash::new(phc) else {
            return true;
        };
        if hash.algorithm != argon2::ARGON2ID_IDENT {
            return true;
        }
        if hash.version != Some(Version::V0x13.into()) {
            return true;
        }
        match Params::try_from(&hash) {
            Ok(params) => {
                params.m_cost() != self.params.m_cost()
                    || params.t_cost() != self.params.t_cost()
                    || params.p_cost() != self.params.p_cost()
            }
            Err(_) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> PasswordHasher {
        PasswordHasher::with_params(1024, 1, 1).expect("params")
    }

    #[tokio::test]
    async fn hash_and_verify() {
        let hasher = fast();
        let password = SecretString::from("correct horse battery staple");
        let phc = hasher.hash(&password).await.expect("hash");
        assert!(phc.starts_with("$argon2id$v=19$m=1024,t=1,p=1$"));
        assert!(hasher.verify(&password, &phc).await.expect("verify"));
        let wrong = SecretString::from("wrong");
        assert!(!hasher.verify(&wrong, &phc).await.expect("verify"));
        assert!(
            !hasher
                .verify(&password, "not-a-hash")
                .await
                .expect("verify")
        );
    }

    #[tokio::test]
    async fn dummy_verification_always_fails() {
        let hasher = fast();
        let password = SecretString::from("anything");
        assert!(!hasher.verify_dummy(&password).await.expect("dummy"));
        assert!(!hasher.verify_dummy(&password).await.expect("dummy again"));
    }

    #[tokio::test]
    async fn detects_rehash_need() {
        let hasher = fast();
        let phc = hasher.hash(&SecretString::from("pw")).await.expect("hash");
        assert!(!hasher.needs_rehash(&phc));
        let stronger = PasswordHasher::with_params(2048, 2, 1).expect("params");
        assert!(stronger.needs_rehash(&phc));
        assert!(hasher.needs_rehash("$argon2i$v=19$m=1024,t=1,p=1$c29tZXNhbHQ$aGFzaA"));
        assert!(hasher.needs_rehash("garbage"));
    }

    #[test]
    fn production_parameters() {
        let hasher = PasswordHasher::new().expect("params");
        assert_eq!(hasher.params.m_cost(), 65536);
        assert_eq!(hasher.params.t_cost(), 3);
        assert_eq!(hasher.params.p_cost(), 1);
    }

    #[tokio::test]
    async fn cancelled_caller_keeps_permit() {
        let hasher = fast();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let caller = {
            let hasher = hasher.clone();
            tokio::spawn(async move {
                hasher
                    .run_blocking(move || {
                        let _ = started_tx.send(());
                        let _ = release_rx.recv();
                        Ok(())
                    })
                    .await
            })
        };
        tokio::task::spawn_blocking(move || started_rx.recv())
            .await
            .expect("join")
            .expect("worker started");
        caller.abort();
        assert!(caller.await.expect_err("aborted").is_cancelled());
        assert_eq!(
            hasher.permits.available_permits(),
            MAX_CONCURRENT_HASHES - 1,
            "the running worker must still hold its permit"
        );
        release_tx.send(()).expect("release worker");
        let all = u32::try_from(MAX_CONCURRENT_HASHES).expect("permits");
        let _all = hasher.permits.acquire_many(all).await.expect("permits");
    }

    #[tokio::test]
    async fn rejects_overlong_passwords() {
        let hasher = fast();
        let long = SecretString::from("x".repeat(MAX_PASSWORD_BYTES + 1));
        assert!(hasher.hash(&long).await.is_err());
    }
}
