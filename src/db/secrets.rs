//! `SecretStore` over the `secrets` table.
//!
//! Key versions: 0 is the classical master-derived key. With
//! `crypto.pq_envelope = true`, version >= 1 is a random data encryption key
//! (DEK) wrapped by a hybrid X25519 + ML-KEM keypair (KEK), whose private half
//! is sealed with the `pq_kek_seal` subkey. On startup, and on rotation, every
//! row is re-encrypted under the active DEK in one transaction.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sqlx::SqliteConnection;
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use super::Db;
use super::settings::{get_json_in, keys, set_json_in};
use crate::clock::Clock;
use crate::config::{CryptoConfig, PqKemLevel};
use crate::crypto::{
    CryptoError, HybridDekEnvelope, HybridKemKeypair, HybridPublicKey, KeyRing, SealedBox, Sealer,
    base64_bytes, random_array, secret_aad,
};
use crate::error::AppError;
use crate::ids::SecretId;
use crate::state::{DekRotationReport, PqEnvelopeStatus, SecretPurpose, SecretStore};

const CLASSICAL_VERSION: u32 = 0;
const CLASSICAL_ALGORITHM: &str = "aes-256-gcm";

#[derive(Serialize, Deserialize)]
struct StoredKek {
    level: PqKemLevel,
    fingerprint: String,
    public: HybridPublicKey,
    #[serde(with = "base64_bytes")]
    sealed_private: Vec<u8>,
    created_at: i64,
}

#[derive(Serialize, Deserialize)]
struct StoredDek {
    version: u32,
    envelope: HybridDekEnvelope,
    created_at: i64,
}

fn kek_aad(fingerprint: &str, level: PqKemLevel) -> Vec<u8> {
    format!("kigi/pq-kek/v1|{fingerprint}|{}", level.hybrid_name()).into_bytes()
}

fn pq_algorithm(level: PqKemLevel) -> String {
    format!("{}-aes256gcm", level.hybrid_name())
}

struct ActiveKek {
    level: PqKemLevel,
    fingerprint: String,
}

struct Keyring {
    active_version: u32,
    sealers: BTreeMap<u32, Sealer>,
    algorithms: BTreeMap<u32, String>,
    kek: Option<ActiveKek>,
    dek_created_at: Option<i64>,
}

impl Keyring {
    fn sealer(&self, version: u32) -> Result<&Sealer, AppError> {
        self.sealers.get(&version).ok_or_else(|| {
            AppError::Crypto(CryptoError::InvalidKey(format!(
                "unknown key version {version}"
            )))
        })
    }

    fn algorithm(&self, version: u32) -> &str {
        self.algorithms
            .get(&version)
            .map_or(CLASSICAL_ALGORITHM, String::as_str)
    }
}

/// Fresh KEK + DEK, sealed and wrapped, ready to persist.
struct NewKeys {
    kek: StoredKek,
    dek: StoredDek,
    sealer: Sealer,
}

pub struct DbSecretStore {
    db: Db,
    clock: Arc<dyn Clock>,
    pq_enabled: bool,
    kem_level: PqKemLevel,
    kek_sealer: Sealer,
    keyring: Arc<RwLock<Keyring>>,
    /// Serializes rotations. The rotation task owns the guard until it ends.
    rotation: Arc<Mutex<()>>,
}

impl std::fmt::Debug for DbSecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbSecretStore")
            .field("pq_enabled", &self.pq_enabled)
            .field("kem_level", &self.kem_level)
            .finish_non_exhaustive()
    }
}

#[derive(sqlx::FromRow)]
struct SecretRow {
    id: String,
    purpose: String,
    key_version: i64,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn version_of(value: i64) -> Result<u32, AppError> {
    u32::try_from(value).map_err(|_| AppError::Internal("invalid key_version".into()))
}

impl DbSecretStore {
    /// Loads the key hierarchy, creating the PQ KEK/DEK on first boot, and
    /// re-encrypts rows still sealed under another key version.
    pub async fn open(
        db: Db,
        keys: &KeyRing,
        crypto: &CryptoConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AppError> {
        let kek_sealer = Sealer::new(keys.pq_kek_seal.expose());
        let mut keyring = Keyring {
            active_version: CLASSICAL_VERSION,
            sealers: BTreeMap::from([(
                CLASSICAL_VERSION,
                Sealer::new(keys.secret_sealing.expose()),
            )]),
            algorithms: BTreeMap::new(),
            kek: None,
            dek_created_at: None,
        };
        let store = Self {
            db,
            clock,
            pq_enabled: crypto.pq_envelope,
            kem_level: crypto.kem_level,
            kek_sealer,
            keyring: Arc::new(RwLock::new(Keyring {
                active_version: CLASSICAL_VERSION,
                sealers: BTreeMap::new(),
                algorithms: BTreeMap::new(),
                kek: None,
                dek_created_at: None,
            })),
            rotation: Arc::new(Mutex::new(())),
        };

        let mut tx = store.db.begin_immediate().await?;
        let stored_kek: Option<StoredKek> = get_json_in(&mut tx, keys::PQ_KEK).await?;
        let stored_dek: Option<StoredDek> = get_json_in(&mut tx, keys::DEK_ENVELOPE).await?;
        match (stored_kek, stored_dek) {
            (Some(kek), Some(dek)) => {
                let sealer = store.unwrap_stored(&kek, &dek)?;
                keyring.sealers.insert(dek.version, sealer);
                keyring
                    .algorithms
                    .insert(dek.version, pq_algorithm(kek.level));
                if store.pq_enabled {
                    keyring.active_version = dek.version;
                    keyring.kek = Some(ActiveKek {
                        level: kek.level,
                        fingerprint: kek.fingerprint,
                    });
                    keyring.dek_created_at = Some(dek.created_at);
                }
            }
            (None, None) if store.pq_enabled => {
                let fresh = store.new_keys(1, store.kem_level)?;
                persist_keys(&mut tx, &fresh, store.clock.now_unix()).await?;
                keyring.sealers.insert(1, fresh.sealer);
                keyring.algorithms.insert(1, pq_algorithm(store.kem_level));
                keyring.active_version = 1;
                keyring.kek = Some(ActiveKek {
                    level: fresh.kek.level,
                    fingerprint: fresh.kek.fingerprint,
                });
                keyring.dek_created_at = Some(fresh.dek.created_at);
                tracing::info!(
                    kem = store.kem_level.hybrid_name(),
                    "created post-quantum key encryption key"
                );
            }
            (None, None) => {}
            _ => {
                return Err(AppError::Crypto(CryptoError::InvalidEnvelope(
                    "PQ KEK and DEK settings are inconsistent".into(),
                )));
            }
        }
        let resealed = reseal_rows(
            &mut tx,
            &keyring,
            keyring.active_version,
            store.clock.now_unix(),
        )
        .await?;
        tx.commit().await?;
        if resealed > 0 {
            tracing::info!(
                resealed,
                version = keyring.active_version,
                "re-encrypted secrets under the active key"
            );
        }
        let keep_only: BTreeMap<u32, Sealer> = keyring
            .sealers
            .iter()
            .filter(|(v, _)| {
                **v == CLASSICAL_VERSION || **v == keyring.active_version || !store.pq_enabled
            })
            .map(|(v, s)| (*v, s.clone()))
            .collect();
        keyring.sealers = keep_only;
        *store.keyring.write().await = keyring;
        Ok(store)
    }

    fn unwrap_stored(&self, kek: &StoredKek, dek: &StoredDek) -> Result<Sealer, AppError> {
        let sealed = SealedBox::from_bytes(&kek.sealed_private)?;
        let private = self
            .kek_sealer
            .open(&sealed, &kek_aad(&kek.fingerprint, kek.level))?;
        let keypair = HybridKemKeypair::from_private_bytes(kek.level, &private)?;
        if keypair.fingerprint_hex() != kek.fingerprint || keypair.public() != &kek.public {
            return Err(AppError::Crypto(CryptoError::InvalidKey(
                "KEK fingerprint mismatch".into(),
            )));
        }
        let dek_bytes = keypair.unwrap_dek(&dek.envelope)?;
        Ok(Sealer::new(&dek_bytes))
    }

    fn new_keys(&self, version: u32, level: PqKemLevel) -> Result<NewKeys, AppError> {
        let now = self.clock.now_unix();
        let keypair = HybridKemKeypair::generate(level);
        let fingerprint = keypair.fingerprint_hex();
        let sealed_private = self
            .kek_sealer
            .seal(&keypair.private_bytes(), &kek_aad(&fingerprint, level))?
            .to_bytes();
        let dek = Zeroizing::new(random_array::<32>());
        let envelope = keypair.wrap_dek(&dek)?;
        Ok(NewKeys {
            kek: StoredKek {
                level,
                fingerprint,
                public: keypair.public().clone(),
                sealed_private,
                created_at: now,
            },
            dek: StoredDek {
                version,
                envelope,
                created_at: now,
            },
            sealer: Sealer::new(&dek),
        })
    }

    /// Envelope status for the Admin UI.
    pub async fn pq_status(&self) -> Result<PqEnvelopeStatus, AppError> {
        let keyring = self.keyring.read().await;
        let (total, stale): (i64, i64) =
            sqlx::query_as("SELECT count(*), coalesce(sum(key_version <> ?), 0) FROM secrets")
                .bind(i64::from(keyring.active_version))
                .fetch_one(&self.db.read)
                .await?;
        Ok(PqEnvelopeStatus {
            enabled: keyring.kek.is_some(),
            kem_level: keyring.kek.as_ref().map(|k| k.level),
            algorithm: keyring
                .kek
                .as_ref()
                .map(|k| k.level.hybrid_name().to_owned()),
            kek_fingerprint: keyring.kek.as_ref().map(|k| k.fingerprint.clone()),
            dek_version: keyring.active_version,
            dek_created_at: keyring.dek_created_at,
            secrets_total: u64::try_from(total).unwrap_or(0),
            secrets_on_old_keys: u64::try_from(stale).unwrap_or(0),
        })
    }

    /// Generates a new KEK (at the configured level) and DEK, re-encrypts every
    /// secret and swaps the envelope, all in one transaction. The commit and the
    /// switch to the new DEK run in their own task, so a cancelled caller cannot
    /// leave the process on a key whose envelope is already replaced.
    pub async fn rotate_dek(&self) -> Result<DekRotationReport, AppError> {
        if !self.pq_enabled {
            return Err(AppError::BadRequest(
                "crypto.pq_envelope is disabled".into(),
            ));
        }
        let guard = Arc::clone(&self.rotation).lock_owned().await;
        let previous = self.keyring.read().await.active_version;
        let next = previous
            .checked_add(1)
            .ok_or_else(|| AppError::Internal("key version overflow".into()))?;
        let fresh = self.new_keys(next, self.kem_level)?;
        let (db, keyring, level) = (self.db.clone(), Arc::clone(&self.keyring), self.kem_level);
        let now = self.clock.now_unix();
        let task = tokio::spawn(async move {
            let _guard = guard;
            let mut keyring = keyring.write().await;
            let mut staged = Keyring {
                active_version: next,
                sealers: keyring.sealers.clone(),
                algorithms: keyring.algorithms.clone(),
                kek: None,
                dek_created_at: Some(fresh.dek.created_at),
            };
            staged.sealers.insert(next, fresh.sealer.clone());
            staged.algorithms.insert(next, pq_algorithm(level));

            let mut tx = db.begin_immediate().await?;
            let count = reseal_rows(&mut tx, &staged, next, now).await?;
            persist_keys(&mut tx, &fresh, now).await?;
            tx.commit().await?;

            keyring
                .sealers
                .retain(|version, _| *version == CLASSICAL_VERSION);
            keyring.sealers.insert(next, fresh.sealer);
            keyring.algorithms.insert(next, pq_algorithm(level));
            keyring.active_version = next;
            keyring.dek_created_at = Some(fresh.dek.created_at);
            keyring.kek = Some(ActiveKek {
                level: fresh.kek.level,
                fingerprint: fresh.kek.fingerprint.clone(),
            });
            Ok(DekRotationReport {
                previous_version: previous,
                new_version: next,
                kek_fingerprint: fresh.kek.fingerprint,
                kem_level: level,
                secrets_rewrapped: count,
                rotated_at: now,
            })
        });
        task.await
            .map_err(|e| AppError::Internal(format!("key rotation task failed: {e}")))?
    }
}

async fn persist_keys(
    conn: &mut SqliteConnection,
    keys_: &NewKeys,
    now: i64,
) -> Result<(), AppError> {
    set_json_in(conn, keys::PQ_KEK, &keys_.kek, now).await?;
    set_json_in(conn, keys::DEK_ENVELOPE, &keys_.dek, now).await?;
    Ok(())
}

/// Re-encrypts every row whose key version differs from `target`.
async fn reseal_rows(
    conn: &mut SqliteConnection,
    keyring: &Keyring,
    target: u32,
    now: i64,
) -> Result<u64, AppError> {
    let rows: Vec<SecretRow> = sqlx::query_as(
        "SELECT id, purpose, key_version, nonce, ciphertext FROM secrets WHERE key_version <> ?",
    )
    .bind(i64::from(target))
    .fetch_all(&mut *conn)
    .await?;
    let target_sealer = keyring.sealer(target)?;
    let mut count = 0u64;
    for row in rows {
        let version = version_of(row.key_version)?;
        let plaintext = keyring.sealer(version)?.open_parts(
            &row.nonce,
            &row.ciphertext,
            &secret_aad(&row.id, &row.purpose, version),
        )?;
        let sealed = target_sealer.seal(&plaintext, &secret_aad(&row.id, &row.purpose, target))?;
        sqlx::query(
            "UPDATE secrets SET key_version = ?, algorithm = ?, nonce = ?, ciphertext = ?, updated_at = ? WHERE id = ?",
        )
        .bind(i64::from(target))
        .bind(keyring.algorithm(target))
        .bind(sealed.nonce.to_vec())
        .bind(sealed.ciphertext)
        .bind(now)
        .bind(&row.id)
        .execute(&mut *conn)
        .await?;
        count += 1;
    }
    Ok(count)
}

#[async_trait]
impl SecretStore for DbSecretStore {
    async fn put(&self, purpose: SecretPurpose, value: SecretString) -> Result<SecretId, AppError> {
        let keyring = self.keyring.read().await;
        let version = keyring.active_version;
        let id = SecretId::new_v7();
        let sealed = keyring.sealer(version)?.seal(
            value.expose_secret().as_bytes(),
            &secret_aad(id.as_str(), purpose.as_str(), version),
        )?;
        let now = self.clock.now_unix();
        sqlx::query(
            "INSERT INTO secrets (id, purpose, algorithm, key_version, nonce, ciphertext, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(purpose.as_str())
        .bind(keyring.algorithm(version))
        .bind(i64::from(version))
        .bind(sealed.nonce.to_vec())
        .bind(sealed.ciphertext)
        .bind(now)
        .bind(now)
        .execute(&self.db.write)
        .await?;
        Ok(id)
    }

    async fn replace(&self, id: &SecretId, value: SecretString) -> Result<(), AppError> {
        let keyring = self.keyring.read().await;
        let version = keyring.active_version;
        let purpose: Option<(String,)> = sqlx::query_as("SELECT purpose FROM secrets WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.db.write)
            .await?;
        let Some((purpose,)) = purpose else {
            return Err(AppError::NotFound("secret".into()));
        };
        let sealed = keyring.sealer(version)?.seal(
            value.expose_secret().as_bytes(),
            &secret_aad(id.as_str(), &purpose, version),
        )?;
        sqlx::query(
            "UPDATE secrets SET key_version = ?, algorithm = ?, nonce = ?, ciphertext = ?, updated_at = ? WHERE id = ?",
        )
        .bind(i64::from(version))
        .bind(keyring.algorithm(version))
        .bind(sealed.nonce.to_vec())
        .bind(sealed.ciphertext)
        .bind(self.clock.now_unix())
        .bind(id)
        .execute(&self.db.write)
        .await?;
        Ok(())
    }

    async fn get(&self, id: &SecretId) -> Result<SecretString, AppError> {
        let keyring = self.keyring.read().await;
        let row: Option<SecretRow> = sqlx::query_as(
            "SELECT id, purpose, key_version, nonce, ciphertext FROM secrets WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.db.read)
        .await?;
        let row = row.ok_or_else(|| AppError::NotFound("secret".into()))?;
        let version = version_of(row.key_version)?;
        let plaintext = keyring.sealer(version)?.open_parts(
            &row.nonce,
            &row.ciphertext,
            &secret_aad(&row.id, &row.purpose, version),
        )?;
        let text = String::from_utf8(plaintext.to_vec())
            .map_err(|_| AppError::Crypto(CryptoError::Decrypt))?;
        Ok(SecretString::from(text))
    }

    /// Idempotent: deleting a missing secret succeeds.
    async fn delete(&self, id: &SecretId) -> Result<(), AppError> {
        sqlx::query("DELETE FROM secrets WHERE id = ?")
            .bind(id)
            .execute(&self.db.write)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;
    use crate::crypto::MasterKey;

    fn ring() -> KeyRing {
        MasterKey::from_bytes([5u8; 32]).key_ring().expect("ring")
    }

    fn crypto(pq: bool, level: PqKemLevel) -> CryptoConfig {
        CryptoConfig {
            pq_envelope: pq,
            kem_level: level,
            ..CryptoConfig::default()
        }
    }

    async fn store(db: &Db, pq: bool) -> DbSecretStore {
        DbSecretStore::open(
            db.clone(),
            &ring(),
            &crypto(pq, PqKemLevel::MlKem768),
            Arc::new(FixedClock::at_default()),
        )
        .await
        .expect("store")
    }

    #[tokio::test]
    async fn roundtrip_under_pq_dek() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let store = store(&db, true).await;
        let id = store
            .put(
                SecretPurpose::BackendApiKey,
                SecretString::from("sk-test-1"),
            )
            .await
            .expect("put");
        assert_eq!(
            store.get(&id).await.expect("get").expose_secret(),
            "sk-test-1"
        );
        let (algorithm, version, ciphertext): (String, i64, Vec<u8>) =
            sqlx::query_as("SELECT algorithm, key_version, ciphertext FROM secrets WHERE id = ?")
                .bind(&id)
                .fetch_one(&db.read)
                .await
                .expect("row");
        assert_eq!(algorithm, "x25519-mlkem768-aes256gcm");
        assert_eq!(version, 1);
        assert!(!ciphertext.windows(9).any(|w| w == b"sk-test-1"));
        store
            .replace(&id, SecretString::from("sk-test-2"))
            .await
            .expect("replace");
        assert_eq!(
            store.get(&id).await.expect("get").expose_secret(),
            "sk-test-2"
        );
        store.delete(&id).await.expect("delete");
        assert!(matches!(store.get(&id).await, Err(AppError::NotFound(_))));
        let status = store.pq_status().await.expect("status");
        assert!(status.enabled);
        assert_eq!(status.kem_level, Some(PqKemLevel::MlKem768));
    }

    #[tokio::test]
    async fn moving_ciphertext_between_rows_fails() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let store = store(&db, true).await;
        let a = store
            .put(SecretPurpose::BackendApiKey, SecretString::from("aaa"))
            .await
            .expect("a");
        let b = store
            .put(SecretPurpose::BackendApiKey, SecretString::from("bbb"))
            .await
            .expect("b");
        sqlx::query(
            "UPDATE secrets SET nonce = (SELECT nonce FROM secrets WHERE id = ?1), \
             ciphertext = (SELECT ciphertext FROM secrets WHERE id = ?1) WHERE id = ?2",
        )
        .bind(&a)
        .bind(&b)
        .execute(&db.write)
        .await
        .expect("swap");
        assert!(matches!(store.get(&b).await, Err(AppError::Crypto(_))));
        assert_eq!(store.get(&a).await.expect("a").expose_secret(), "aaa");
    }

    #[tokio::test]
    async fn reopen_upgrade_and_rotation() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let classical = store(&db, false).await;
        let id = classical
            .put(
                SecretPurpose::OidcClientSecret,
                SecretString::from("client-secret"),
            )
            .await
            .expect("put");
        assert_eq!(classical.pq_status().await.expect("status").dek_version, 0);

        let pq = store(&db, true).await;
        let status = pq.pq_status().await.expect("status");
        assert_eq!((status.dek_version, status.secrets_on_old_keys), (1, 0));
        assert_eq!(
            pq.get(&id).await.expect("get").expose_secret(),
            "client-secret"
        );

        let report = pq.rotate_dek().await.expect("rotate");
        assert_eq!(
            (
                report.previous_version,
                report.new_version,
                report.secrets_rewrapped
            ),
            (1, 2, 1)
        );
        assert_eq!(
            pq.get(&id).await.expect("get").expose_secret(),
            "client-secret"
        );
        assert_ne!(Some(report.kek_fingerprint.clone()), status.kek_fingerprint);

        let reopened = store(&db, true).await;
        assert_eq!(
            reopened.get(&id).await.expect("get").expose_secret(),
            "client-secret"
        );
        assert_eq!(reopened.pq_status().await.expect("status").dek_version, 2);

        let wrong_master = DbSecretStore::open(
            db.clone(),
            &MasterKey::from_bytes([6u8; 32]).key_ring().expect("ring"),
            &crypto(true, PqKemLevel::MlKem768),
            Arc::new(FixedClock::at_default()),
        )
        .await;
        assert!(
            wrong_master.is_err(),
            "a different master key must not unwrap the KEK"
        );
    }

    #[tokio::test]
    async fn cancelled_rotation_still_completes() {
        use futures::FutureExt as _;
        let db = Db::in_memory_for_tests().await.expect("db");
        let secrets = store(&db, true).await;
        let before = secrets
            .put(SecretPurpose::Generic, SecretString::from("before"))
            .await
            .expect("put");
        // An in-flight reader keeps the rotation task waiting for the keyring.
        let reader = secrets.keyring.read().await;
        assert!(
            secrets.rotate_dek().now_or_never().is_none(),
            "rotation waits"
        );
        drop(reader);
        drop(secrets.rotation.lock().await);

        assert_eq!(secrets.pq_status().await.expect("status").dek_version, 2);
        let after = secrets
            .put(SecretPurpose::Generic, SecretString::from("after"))
            .await
            .expect("put");
        let reopened = store(&db, true).await;
        assert_eq!(reopened.pq_status().await.expect("status").dek_version, 2);
        for (id, value) in [(&before, "before"), (&after, "after")] {
            assert_eq!(secrets.get(id).await.expect("get").expose_secret(), value);
            assert_eq!(reopened.get(id).await.expect("get").expose_secret(), value);
        }
    }

    #[tokio::test]
    async fn rotation_can_raise_kem_level() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let low = store(&db, true).await;
        let id = low
            .put(SecretPurpose::Generic, SecretString::from("v"))
            .await
            .expect("put");
        drop(low);
        let high = DbSecretStore::open(
            db.clone(),
            &ring(),
            &crypto(true, PqKemLevel::MlKem1024),
            Arc::new(FixedClock::at_default()),
        )
        .await
        .expect("open");
        let report = high.rotate_dek().await.expect("rotate");
        assert_eq!(report.kem_level, PqKemLevel::MlKem1024);
        assert_eq!(high.get(&id).await.expect("get").expose_secret(), "v");
        let status = high.pq_status().await.expect("status");
        assert_eq!(status.algorithm.as_deref(), Some("x25519-mlkem1024"));
    }

    #[tokio::test]
    async fn rotation_requires_pq_envelope() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let classical = store(&db, false).await;
        assert!(matches!(
            classical.rotate_dek().await,
            Err(AppError::BadRequest(_))
        ));
    }
}
