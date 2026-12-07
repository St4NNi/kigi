//! Hash-chained, ML-DSA-65 signed audit log.
//!
//! entry_hash = BLAKE3(prev_hash || canonical_json(row)), with 32 zero bytes
//! as the genesis `prev_hash`. Rows are written inside `BEGIN IMMEDIATE`, so
//! the chain is strictly linear. An HMAC keyed from the master key covers the
//! verifying keys and the ID ranges written while signing was on. For a file
//! database, `<db>.audit-head` holds an HMAC-protected copy of the newest
//! entry and of the signing policy hash. It is written before each entry
//! commits, so truncation, an uncheckpointed tail and a replayed or wiped
//! signing policy are detected.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use sqlx::SqliteConnection;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::Db;
use super::settings::{get_json_in, keys, set_json_in};
use crate::clock::Clock;
use crate::config::CryptoConfig;
use crate::crypto::pq::dsa::key_id_for;
use crate::crypto::pq::{AUDIT_SIGNATURE_ALGORITHM, PqAuditSigner, verify_audit_signature};
use crate::crypto::{CryptoError, KeyRing, SealedBox, Sealer, base64_bytes};
use crate::error::AppError;
use crate::ids::{ApiKeyId, RequestId, UserId};
use crate::state::{
    AuditActor, AuditActorKind, AuditEvent, AuditOutcome, AuditPage, AuditQuery, AuditRecord,
    AuditSink, AuditVerificationReport, PqAuditStatus,
};

const GENESIS: [u8; 32] = [0u8; 32];
/// HMAC-protected signing periods; the HMAC also covers the verifying keys.
const PQ_AUDIT_POLICY: &str = "crypto.pq_audit_policy";
const CHECKPOINT_SUFFIX: &str = ".audit-head";
const HEAD_MISMATCH: &str = "entry does not match the audit head checkpoint";
const POLICY_MISMATCH: &str = "the audit signing policy does not match the head checkpoint";
const VERIFY_PAGE: i64 = 500;
const DEFAULT_LIST_LIMIT: u32 = 100;
const MAX_LIST_LIMIT: u32 = 1000;
const REDACTED_KEYS: [&str; 9] = [
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "credential",
];

#[derive(Serialize, Deserialize)]
struct StoredAuditKey {
    key_id: String,
    #[serde(with = "base64_bytes")]
    sealed_seed: Vec<u8>,
    #[serde(with = "base64_bytes")]
    verifying_key: Vec<u8>,
    created_at: i64,
}

/// Key ID -> base64 encoded verifying key.
type VerifyingKeys = BTreeMap<String, String>;

/// Audit IDs written while signing was on; `to_id` is open while it still is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SigningPeriod {
    from_id: i64,
    to_id: Option<i64>,
}

impl SigningPeriod {
    fn covers(&self, id: i64) -> bool {
        id >= self.from_id && self.to_id.is_none_or(|to| id <= to)
    }
}

#[derive(Serialize, Deserialize)]
struct StoredPolicy {
    periods: Vec<SigningPeriod>,
    /// Hex HMAC-SHA-256 over the verifying keys and `periods`.
    mac: String,
}

/// Keys and periods whose HMAC verified when the sink opened.
#[derive(Debug, Default)]
struct AuditTrust {
    keys: BTreeMap<String, Vec<u8>>,
    periods: Vec<SigningPeriod>,
}

/// The authenticated content of `<db>.audit-head`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Checkpoint {
    last_id: i64,
    head: [u8; 32],
    /// [`policy_hash`] of the verifying keys and signing periods.
    policy: [u8; 32],
    /// The newest signing period is open.
    signing_required: bool,
}

#[derive(Serialize, Deserialize)]
struct StoredHead {
    last_id: i64,
    head_hash: String,
    signing_policy_hash: String,
    signing_required: bool,
    mac: String,
}

/// The head checkpoint file next to a file database.
struct HeadFile {
    path: PathBuf,
    mac_key: Zeroizing<[u8; 32]>,
    policy: [u8; 32],
    signing_required: bool,
    /// The chain head this process wrote or verified. `None` keeps a missing
    /// or rejected file untouched, as evidence. Records hold the lock across
    /// the checkpoint write and the commit.
    written: Mutex<Option<(i64, [u8; 32])>>,
}

impl HeadFile {
    fn checkpoint(&self, last_id: i64, head: [u8; 32]) -> Checkpoint {
        Checkpoint {
            last_id,
            head,
            policy: self.policy,
            signing_required: self.signing_required,
        }
    }
}

fn new_mac(key: &[u8]) -> Hmac<Sha256> {
    <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"))
}

/// HMAC key for the policy and the checkpoint, separate from the AES key that
/// seals the signing seed.
fn audit_mac_key(seal: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut mac = new_mac(seal);
    mac.update(b"kigi/audit-mac-key/v1");
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// HMAC over a label and length-prefixed parts.
fn audit_mac(key: &[u8; 32], label: &[u8], parts: &[&[u8]]) -> Hmac<Sha256> {
    let mut mac = new_mac(key);
    mac.update(label);
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac
}

fn policy_mac(
    key: &[u8; 32],
    known: &VerifyingKeys,
    periods: &[SigningPeriod],
) -> Result<Hmac<Sha256>, AppError> {
    let keys_json = serde_json::to_vec(known)?;
    let periods_json = serde_json::to_vec(periods)?;
    Ok(audit_mac(
        key,
        b"kigi/audit-policy/v1",
        &[&keys_json, &periods_json],
    ))
}

/// Binds the verifying keys and signing periods into the checkpoint.
fn policy_hash(known: &VerifyingKeys, periods: &[SigningPeriod]) -> Result<[u8; 32], AppError> {
    let keys_json = serde_json::to_vec(known)?;
    let periods_json = serde_json::to_vec(periods)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kigi/audit-policy-hash/v1");
    for part in [&keys_json, &periods_json] {
        hasher.update(&(part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// The policy hash and whether the newest signing period is open.
fn policy_state(
    known: &VerifyingKeys,
    periods: &[SigningPeriod],
) -> Result<([u8; 32], bool), AppError> {
    let open = periods.last().is_some_and(|p| p.to_id.is_none());
    Ok((policy_hash(known, periods)?, open))
}

fn head_mac(key: &[u8; 32], checkpoint: &Checkpoint) -> Hmac<Sha256> {
    audit_mac(
        key,
        b"kigi/audit-head/v2",
        &[
            &checkpoint.last_id.to_be_bytes(),
            &checkpoint.head,
            &checkpoint.policy,
            &[u8::from(checkpoint.signing_required)],
        ],
    )
}

/// Replaces the checkpoint atomically: a fresh 0600 file, synced, renamed.
fn write_head(path: &Path, key: &[u8; 32], checkpoint: &Checkpoint) -> std::io::Result<()> {
    let record = StoredHead {
        last_id: checkpoint.last_id,
        head_hash: hex::encode(checkpoint.head),
        signing_policy_hash: hex::encode(checkpoint.policy),
        signing_required: checkpoint.signing_required,
        mac: hex::encode(head_mac(key, checkpoint).finalize().into_bytes()),
    };
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(&serde_json::to_vec(&record).map_err(std::io::Error::other)?)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// The authenticated checkpoint, or `None` when the file does not exist.
fn read_head(path: &Path, key: &[u8; 32]) -> Result<Option<Checkpoint>, String> {
    let text = match std::fs::read(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot read the audit head checkpoint: {err}")),
    };
    let malformed = || "the audit head checkpoint is malformed".to_owned();
    let record: StoredHead = serde_json::from_slice(&text).map_err(|_| malformed())?;
    let digest = |text: &str| -> Option<[u8; 32]> { hex::decode(text).ok()?.try_into().ok() };
    let checkpoint = Checkpoint {
        last_id: record.last_id,
        head: digest(&record.head_hash).ok_or_else(malformed)?,
        policy: digest(&record.signing_policy_hash).ok_or_else(malformed)?,
        signing_required: record.signing_required,
    };
    let mac = hex::decode(&record.mac).map_err(|_| malformed())?;
    head_mac(key, &checkpoint)
        .verify_slice(&mac)
        .map_err(|_| "the audit head checkpoint failed authentication".to_owned())?;
    Ok(Some(checkpoint))
}

fn seed_aad(key_id: &str) -> Vec<u8> {
    format!("kigi/pq-audit-key/v1|{key_id}").into_bytes()
}

/// Replaces values of sensitive-looking keys, recursively.
pub fn redact(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| {
                    let lower = key.to_ascii_lowercase();
                    if REDACTED_KEYS.iter().any(|needle| lower.contains(needle)) {
                        (key, Value::String("[redacted]".into()))
                    } else {
                        (key, redact(value))
                    }
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(redact).collect()),
        other => other,
    }
}

#[derive(Serialize)]
struct Canonical<'a> {
    v: u8,
    id: i64,
    ts: i64,
    actor_type: &'a str,
    actor_user_id: Option<&'a str>,
    actor_api_key_id: Option<&'a str>,
    action: &'a str,
    target_type: Option<&'a str>,
    target_id: Option<&'a str>,
    outcome: &'a str,
    ip: Option<&'a str>,
    request_id: Option<&'a str>,
    details: &'a str,
}

#[derive(sqlx::FromRow)]
struct AuditRow {
    id: i64,
    ts: i64,
    actor_type: String,
    actor_user_id: Option<String>,
    actor_api_key_id: Option<String>,
    action: String,
    target_type: Option<String>,
    target_id: Option<String>,
    outcome: String,
    ip: Option<String>,
    request_id: Option<String>,
    details: String,
    prev_hash: Option<Vec<u8>>,
    entry_hash: Option<Vec<u8>>,
    pq_sig: Option<Vec<u8>>,
    pq_key_id: Option<String>,
}

impl AuditRow {
    fn hash(&self, prev: &[u8; 32]) -> Result<[u8; 32], AppError> {
        let canonical = Canonical {
            v: 1,
            id: self.id,
            ts: self.ts,
            actor_type: &self.actor_type,
            actor_user_id: self.actor_user_id.as_deref(),
            actor_api_key_id: self.actor_api_key_id.as_deref(),
            action: &self.action,
            target_type: self.target_type.as_deref(),
            target_id: self.target_id.as_deref(),
            outcome: &self.outcome,
            ip: self.ip.as_deref(),
            request_id: self.request_id.as_deref(),
            details: &self.details,
        };
        let mut hasher = blake3::Hasher::new();
        hasher.update(prev);
        hasher.update(&serde_json::to_vec(&canonical)?);
        Ok(*hasher.finalize().as_bytes())
    }

    fn into_record(self) -> AuditRecord {
        let kind = match self.actor_type.as_str() {
            "user" => AuditActorKind::User,
            "api_key" => AuditActorKind::ApiKey,
            "system" => AuditActorKind::System,
            _ => AuditActorKind::Anonymous,
        };
        let outcome = match self.outcome.as_str() {
            "success" => AuditOutcome::Success,
            "denied" => AuditOutcome::Denied,
            _ => AuditOutcome::Failure,
        };
        AuditRecord {
            id: self.id,
            ts: self.ts,
            actor: AuditActor {
                kind,
                user_id: self.actor_user_id.map(UserId::from),
                api_key_id: self.actor_api_key_id.map(ApiKeyId::from),
            },
            action: self.action,
            target_type: self.target_type,
            target_id: self.target_id,
            outcome,
            ip: self.ip,
            request_id: self.request_id.map(RequestId::from),
            details: serde_json::from_str(&self.details).unwrap_or(Value::Null),
            entry_hash: self.entry_hash.map(hex::encode),
            signed: self.pq_sig.is_some(),
            pq_key_id: self.pq_key_id,
        }
    }
}

const SELECT_COLUMNS: &str = "SELECT id, ts, actor_type, actor_user_id, actor_api_key_id, action, \
     target_type, target_id, outcome, ip, request_id, details, prev_hash, entry_hash, pq_sig, pq_key_id \
     FROM audit_log";

pub struct DbAuditSink {
    db: Db,
    clock: Arc<dyn Clock>,
    signer: Option<Arc<PqAuditSigner>>,
    /// The reason verification must fail when trust could not be established.
    trust: Result<AuditTrust, String>,
    head: Option<HeadFile>,
}

impl std::fmt::Debug for DbAuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbAuditSink")
            .field(
                "signer",
                &self.signer.as_ref().map(|s| s.key_id().to_owned()),
            )
            .finish_non_exhaustive()
    }
}

fn decode_keys(stored: &VerifyingKeys) -> BTreeMap<String, Vec<u8>> {
    use base64::Engine as _;
    stored
        .iter()
        .filter_map(|(id, b64)| {
            base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .ok()
                .map(|bytes| (id.clone(), bytes))
        })
        .collect()
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, AppError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| AppError::Internal(format!("audit head task failed: {e}")))
}

/// `<db>.audit-head` for a file database, `None` in memory.
async fn checkpoint_path(db: &Db) -> Result<Option<PathBuf>, AppError> {
    let databases: Vec<(i64, String, String)> = sqlx::query_as("PRAGMA database_list")
        .fetch_all(&db.write)
        .await?;
    Ok(databases
        .into_iter()
        .find(|(_, name, _)| name == "main")
        .map(|(_, _, file)| file)
        .filter(|file| !file.is_empty())
        .map(|file| {
            let mut path = std::ffi::OsString::from(file);
            path.push(CHECKPOINT_SUFFIX);
            PathBuf::from(path)
        }))
}

async fn save_head(
    path: &Path,
    key: &Zeroizing<[u8; 32]>,
    checkpoint: Checkpoint,
) -> Result<(), AppError> {
    let (file, key) = (path.to_owned(), key.clone());
    blocking(move || write_head(&file, &key, &checkpoint))
        .await?
        .map_err(|e| AppError::Internal(format!("writing {}: {e}", path.display())))
}

/// Puts back the checkpoint that a failed commit replaced, or removes a new one.
async fn restore_head(path: &Path, key: &Zeroizing<[u8; 32]>, previous: Option<Checkpoint>) {
    let restored = match previous {
        Some(checkpoint) => save_head(path, key, checkpoint).await,
        None => std::fs::remove_file(path)
            .map_err(|e| AppError::Internal(format!("removing {}: {e}", path.display()))),
    };
    if let Err(err) = restored {
        tracing::error!(error = %err, "could not restore the audit head checkpoint");
    }
}

/// The newest entry's ID and hash, `(0, GENESIS)` for an empty log.
async fn newest_entry(
    conn: &mut SqliteConnection,
) -> Result<Result<(i64, [u8; 32]), String>, AppError> {
    let newest: Option<(i64, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT id, entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
            .fetch_optional(&mut *conn)
            .await?;
    Ok(match newest {
        None => Ok((0, GENESIS)),
        Some((id, hash)) => hash
            .and_then(|hash| <[u8; 32]>::try_from(hash).ok())
            .map(|hash| (id, hash))
            .ok_or_else(|| format!("audit entry {id} has no valid hash")),
    })
}

fn truncated(expected: i64, ends: i64) -> String {
    format!(
        "truncated audit log: the head checkpoint expects entry {expected}, \
         the chain ends at entry {ends}"
    )
}

fn uncovered(last_id: i64) -> String {
    format!("entries after {last_id} are not covered by the head checkpoint")
}

/// The external checkpoint, when the log still ends exactly where it says.
fn anchor(
    external: &Result<Option<Checkpoint>, String>,
    chain: &Result<(i64, [u8; 32]), String>,
) -> Result<Option<Checkpoint>, String> {
    let checkpoint = external.clone()?;
    let (last_id, head) = chain.clone()?;
    match checkpoint {
        Some(cp) if last_id < cp.last_id => Err(truncated(cp.last_id, last_id)),
        Some(cp) if last_id > cp.last_id => Err(uncovered(cp.last_id)),
        Some(cp) if head != cp.head => Err(HEAD_MISMATCH.into()),
        other => Ok(other),
    }
}

/// Opens the sealed signing seed and checks it against its key ID.
fn open_signer(sealer: &Sealer, stored: &StoredAuditKey) -> Result<PqAuditSigner, AppError> {
    let sealed = SealedBox::from_bytes(&stored.sealed_seed)?;
    let seed = sealer.open(&sealed, &seed_aad(&stored.key_id))?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        seed.as_slice()
            .try_into()
            .map_err(|_| AppError::Crypto(CryptoError::InvalidKey("audit seed length".into())))?,
    );
    let signer = PqAuditSigner::from_seed(&seed);
    if signer.key_id() != stored.key_id {
        return Err(AppError::Crypto(CryptoError::InvalidKey(
            "audit key id mismatch".into(),
        )));
    }
    Ok(signer)
}

/// Checks the policy HMAC and, when a checkpoint exists, the policy hash in it.
fn authenticate(
    mac_key: &[u8; 32],
    known: &VerifyingKeys,
    policy: StoredPolicy,
    checkpoint: Option<Checkpoint>,
) -> Result<Result<Vec<SigningPeriod>, String>, AppError> {
    let mac = hex::decode(&policy.mac).unwrap_or_default();
    if policy_mac(mac_key, known, &policy.periods)?
        .verify_slice(&mac)
        .is_err()
    {
        return Ok(Err(
            "the audit signing keys or periods failed authentication".into(),
        ));
    }
    if let Some(checkpoint) = checkpoint
        && (checkpoint.policy, checkpoint.signing_required) != policy_state(known, &policy.periods)?
    {
        return Ok(Err(POLICY_MISMATCH.into()));
    }
    Ok(Ok(policy.periods))
}

/// Trust for a log written before the signing policy existed. Every entry
/// must chain and every signature must verify against the sealed signing key,
/// the only key the master key authenticates. Each run of signed entries
/// becomes a closed signing period.
async fn legacy_trust(
    conn: &mut SqliteConnection,
    sealer: &Sealer,
    stored: Option<&StoredAuditKey>,
    now: i64,
) -> Result<Result<(VerifyingKeys, Vec<SigningPeriod>), String>, AppError> {
    use base64::Engine as _;
    let mut known = VerifyingKeys::new();
    if let Some(stored) = stored {
        let Ok(signer) = open_signer(sealer, stored) else {
            return Ok(Err("the sealed audit signing key cannot be opened".into()));
        };
        known.insert(
            signer.key_id().to_owned(),
            base64::engine::general_purpose::STANDARD.encode(signer.verifying_key()),
        );
    }
    let trust = AuditTrust {
        keys: decode_keys(&known),
        periods: Vec::new(),
    };
    let mut report = empty_report(now);
    let mut periods: Vec<SigningPeriod> = Vec::new();
    let (mut expected_prev, mut after_id, mut in_run) = (GENESIS, 0i64, false);
    let sql = format!("{SELECT_COLUMNS} WHERE id > ? ORDER BY id ASC LIMIT ?");
    loop {
        let rows: Vec<AuditRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql.clone()))
            .bind(after_id)
            .bind(VERIFY_PAGE)
            .fetch_all(&mut *conn)
            .await?;
        if rows.is_empty() {
            break;
        }
        for row in &rows {
            after_id = row.id;
            if let Err(reason) = check_row(row, &expected_prev, &trust, &mut report) {
                let id = row.id;
                return Ok(Err(format!(
                    "cannot upgrade the audit log at entry {id}: {reason}"
                )));
            }
            if let Some(hash) = row
                .entry_hash
                .as_deref()
                .and_then(|h| <[u8; 32]>::try_from(h).ok())
            {
                expected_prev = hash;
            }
            let signed = row.pq_sig.is_some();
            match periods.last_mut() {
                Some(period) if signed && in_run => period.to_id = Some(row.id),
                _ if signed => periods.push(SigningPeriod {
                    from_id: row.id,
                    to_id: Some(row.id),
                }),
                _ => {}
            }
            in_run = signed;
        }
    }
    Ok(Ok((known, periods)))
}

impl DbAuditSink {
    /// Loads (or on first use creates and seals) the ML-DSA-65 signing key,
    /// authenticates the verifying keys and signing periods by their HMAC and
    /// the head checkpoint, and records whether signing is on from the next
    /// entry. A log without a signing policy gets one once, after its entries
    /// verify, unless the checkpoint shows that a policy existed.
    pub async fn open(
        db: Db,
        keys_: &KeyRing,
        crypto: &CryptoConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AppError> {
        use base64::Engine as _;
        let sealer = Sealer::new(keys_.pq_audit_seal.expose());
        let mac_key = audit_mac_key(keys_.pq_audit_seal.expose());
        // Read first: an authenticated checkpoint decides whether missing
        // settings may start a new trust state.
        let head_path = checkpoint_path(&db).await?;
        let external = match &head_path {
            Some(path) => {
                let (path, key) = (path.clone(), mac_key.clone());
                blocking(move || read_head(&path, &key)).await?
            }
            None => Ok(None),
        };
        let mut tx = db.begin_immediate().await?;
        let mut known: VerifyingKeys = get_json_in(&mut tx, keys::PQ_AUDIT_VERIFYING_KEYS)
            .await?
            .unwrap_or_default();
        let policy: Option<StoredPolicy> = get_json_in(&mut tx, PQ_AUDIT_POLICY).await?;
        let stored: Option<StoredAuditKey> = get_json_in(&mut tx, keys::PQ_AUDIT_KEY).await?;
        let chain = newest_entry(&mut tx).await?;
        let mut bootstrapped = false;
        let mut periods = match (anchor(&external, &chain), policy) {
            (Err(reason), _) => Err(reason),
            (Ok(checkpoint), Some(policy)) => authenticate(&mac_key, &known, policy, checkpoint)?,
            (Ok(Some(checkpoint)), None) if checkpoint.last_id > 0 => Err(format!(
                "the audit signing policy is missing, but the head checkpoint covers \
                 entries up to {}",
                checkpoint.last_id
            )),
            (Ok(_), None) => {
                bootstrapped = true;
                let now = clock.now_unix();
                legacy_trust(&mut tx, &sealer, stored.as_ref(), now)
                    .await?
                    .map(|(trusted, periods)| {
                        known = trusted;
                        periods
                    })
            }
        };
        let mut changed = bootstrapped;
        let mut signer = None;
        if crypto.pq_audit_signing {
            let loaded = match &stored {
                Some(stored) => open_signer(&sealer, stored)?,
                None => {
                    let signer = PqAuditSigner::generate();
                    let sealed = sealer.seal(signer.seed(), &seed_aad(signer.key_id()))?;
                    let record = StoredAuditKey {
                        key_id: signer.key_id().to_owned(),
                        sealed_seed: sealed.to_bytes(),
                        verifying_key: signer.verifying_key().to_vec(),
                        created_at: clock.now_unix(),
                    };
                    set_json_in(&mut tx, keys::PQ_AUDIT_KEY, &record, clock.now_unix()).await?;
                    tracing::info!(
                        key_id = signer.key_id(),
                        "created ML-DSA-65 audit signing key"
                    );
                    signer
                }
            };
            // An unauthenticated registry is left as it is, as evidence.
            if periods.is_ok() && !known.contains_key(loaded.key_id()) {
                known.insert(
                    loaded.key_id().to_owned(),
                    base64::engine::general_purpose::STANDARD.encode(loaded.verifying_key()),
                );
                changed = true;
            }
            signer = Some(Arc::new(loaded));
        }
        let mut state = None;
        if let (Ok(periods), Ok((last_id, _))) = (&mut periods, &chain) {
            let open = periods.last().is_some_and(|p| p.to_id.is_none());
            if signer.is_some() && !open {
                periods.push(SigningPeriod {
                    from_id: last_id + 1,
                    to_id: None,
                });
                changed = true;
            } else if signer.is_none()
                && open
                && let Some(period) = periods.last_mut()
            {
                period.to_id = Some(*last_id);
                changed = true;
            }
            if changed {
                let now = clock.now_unix();
                let mac = policy_mac(&mac_key, &known, periods)?
                    .finalize()
                    .into_bytes();
                let record = StoredPolicy {
                    periods: periods.clone(),
                    mac: hex::encode(mac),
                };
                set_json_in(&mut tx, keys::PQ_AUDIT_VERIFYING_KEYS, &known, now).await?;
                set_json_in(&mut tx, PQ_AUDIT_POLICY, &record, now).await?;
            }
            if bootstrapped && *last_id > 0 {
                tracing::info!(
                    last_id,
                    "authenticated the signing state of an existing audit log"
                );
            }
            state = Some(policy_state(&known, periods)?);
        }
        // The checkpoint is written before the commit and restored if the
        // commit fails, so a write error leaves the settings unchanged.
        let mut written = None;
        let mut replaced = None;
        if let (Some(path), Ok((last_id, head)), Some((policy, signing_required))) =
            (&head_path, &chain, state)
        {
            let previous = external.clone().ok().flatten();
            let next = Checkpoint {
                last_id: *last_id,
                head: *head,
                policy,
                signing_required,
            };
            // Without a checkpoint, only a new or empty log may start one.
            let anchored = previous.is_some() || bootstrapped || *last_id == 0;
            if anchored && previous != Some(next) {
                save_head(path, &mac_key, next).await?;
                replaced = Some(previous);
            }
            if anchored {
                written = Some((*last_id, *head));
            }
        }
        if let Err(err) = tx.commit().await {
            if let (Some(path), Some(previous)) = (&head_path, replaced) {
                restore_head(path, &mac_key, previous).await;
            }
            return Err(err.into());
        }
        let (policy, signing_required) = state.unwrap_or_default();
        let head = head_path.map(|path| HeadFile {
            path,
            mac_key,
            policy,
            signing_required,
            written: Mutex::new(written),
        });
        let trust = periods.map(|periods| AuditTrust {
            keys: decode_keys(&known),
            periods,
        });
        if let Err(reason) = &trust {
            tracing::error!(reason, "audit verification will fail");
        }
        Ok(Self {
            db,
            clock,
            signer,
            trust,
            head,
        })
    }

    pub fn signer_key_id(&self) -> Option<&str> {
        self.signer.as_deref().map(PqAuditSigner::key_id)
    }

    pub async fn status(&self) -> Result<PqAuditStatus, AppError> {
        let (total, signed): (i64, i64) =
            sqlx::query_as("SELECT count(*), count(pq_sig) FROM audit_log")
                .fetch_one(&self.db.read)
                .await?;
        Ok(PqAuditStatus {
            enabled: self.signer.is_some(),
            algorithm: AUDIT_SIGNATURE_ALGORITHM.to_owned(),
            key_id: self.signer_key_id().map(str::to_owned),
            entries_total: u64::try_from(total).unwrap_or(0),
            entries_signed: u64::try_from(signed).unwrap_or(0),
        })
    }

    async fn load_head(&self) -> Result<Option<Checkpoint>, String> {
        let Some(head) = &self.head else {
            return Ok(None);
        };
        let (path, key) = (head.path.clone(), head.mac_key.clone());
        blocking(move || read_head(&path, &key))
            .await
            .map_err(|e| e.to_string())?
    }
}

#[async_trait]
impl AuditSink for DbAuditSink {
    async fn record(&self, event: AuditEvent) -> Result<i64, AppError> {
        let details = redact(event.details).to_string();
        let ts = self.clock.now_unix();
        // Held across the checkpoint write and the commit, so verification
        // never sees one without the other.
        let mut checkpointed = match &self.head {
            Some(head) => Some((head, head.written.lock().await)),
            None => None,
        };
        let mut tx = self.db.begin_immediate().await?;
        let prev: Option<(Option<Vec<u8>>,)> =
            sqlx::query_as("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await?;
        let prev_hash: [u8; 32] = match prev {
            None => GENESIS,
            Some((Some(hash),)) => hash
                .as_slice()
                .try_into()
                .map_err(|_| AppError::Internal("corrupt audit chain head".into()))?,
            Some((None,)) => return Err(AppError::Internal("audit chain head has no hash".into())),
        };
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO audit_log (ts, actor_type, actor_user_id, actor_api_key_id, action, target_type, \
             target_id, outcome, ip, request_id, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(ts)
        .bind(event.actor.kind.as_str())
        .bind(event.actor.user_id.as_ref())
        .bind(event.actor.api_key_id.as_ref())
        .bind(&event.action)
        .bind(&event.target_type)
        .bind(&event.target_id)
        .bind(event.outcome.as_str())
        .bind(&event.ip)
        .bind(event.request_id.as_ref())
        .bind(&details)
        .fetch_one(&mut *tx)
        .await?;
        let row = AuditRow {
            id,
            ts,
            actor_type: event.actor.kind.as_str().to_owned(),
            actor_user_id: event.actor.user_id.map(String::from),
            actor_api_key_id: event.actor.api_key_id.map(String::from),
            action: event.action,
            target_type: event.target_type,
            target_id: event.target_id,
            outcome: event.outcome.as_str().to_owned(),
            ip: event.ip,
            request_id: event.request_id.map(String::from),
            details,
            prev_hash: None,
            entry_hash: None,
            pq_sig: None,
            pq_key_id: None,
        };
        let entry_hash = row.hash(&prev_hash)?;
        let (signature, key_id) = match &self.signer {
            Some(signer) => (
                Some(signer.sign_hash(&entry_hash)?),
                Some(signer.key_id().to_owned()),
            ),
            None => (None, None),
        };
        sqlx::query("UPDATE audit_log SET prev_hash = ?, entry_hash = ?, pq_sig = ?, pq_key_id = ? WHERE id = ?")
            .bind(prev_hash.to_vec())
            .bind(entry_hash.to_vec())
            .bind(signature)
            .bind(key_id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let Some((head, known)) = &mut checkpointed else {
            tx.commit().await?;
            return Ok(id);
        };
        let previous = match **known {
            Some((last_id, last_hash)) if last_hash == prev_hash => {
                head.checkpoint(last_id, last_hash)
            }
            stale => {
                if stale.is_some() {
                    tracing::error!(id, "the audit chain changed outside this process");
                }
                // The entry is kept, but the checkpoint stays as evidence.
                **known = None;
                tx.commit().await?;
                return Err(AppError::Internal(format!(
                    "audit entry {id} is not covered by the head checkpoint"
                )));
            }
        };
        save_head(&head.path, &head.mac_key, head.checkpoint(id, entry_hash)).await?;
        if let Err(err) = tx.commit().await {
            restore_head(&head.path, &head.mac_key, Some(previous)).await;
            return Err(err.into());
        }
        **known = Some((id, entry_hash));
        Ok(id)
    }

    async fn list(&self, query: AuditQuery) -> Result<AuditPage, AppError> {
        let limit = match query.limit {
            0 => DEFAULT_LIST_LIMIT,
            n => n.min(MAX_LIST_LIMIT),
        };
        let sql = format!(
            "{SELECT_COLUMNS} WHERE (?1 IS NULL OR id < ?1) \
             AND (?2 IS NULL OR substr(action, 1, length(?2)) = ?2) \
             AND (?3 IS NULL OR actor_user_id = ?3) \
             AND (?4 IS NULL OR target_type = ?4) \
             AND (?5 IS NULL OR target_id = ?5) \
             ORDER BY id DESC LIMIT ?6"
        );
        let rows: Vec<AuditRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(query.before_id)
            .bind(query.action_prefix)
            .bind(query.actor_user_id)
            .bind(query.target_type)
            .bind(query.target_id)
            .bind(i64::from(limit) + 1)
            .fetch_all(&self.db.read)
            .await?;
        let mut items: Vec<AuditRecord> = rows.into_iter().map(AuditRow::into_record).collect();
        let next_before_id = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|r| r.id)
        } else {
            None
        };
        Ok(AuditPage {
            items,
            next_before_id,
        })
    }

    async fn verify_chain(&self) -> Result<AuditVerificationReport, AppError> {
        let mut report = empty_report(self.clock.now_unix());
        let trust = match &self.trust {
            Ok(trust) => trust,
            Err(reason) => return Ok(failed(report, None, reason.clone())),
        };
        // Records hold this lock across their checkpoint write and commit,
        // so the checkpoint and the newest entry are read as one state.
        let (checkpoint, end) = match &self.head {
            None => (None, i64::MAX),
            Some(head) => {
                let _records = head.written.lock().await;
                let checkpoint = match self.load_head().await {
                    Ok(checkpoint) => checkpoint,
                    Err(reason) => return Ok(failed(report, None, reason)),
                };
                let mut conn = self.db.read.acquire().await?;
                match newest_entry(&mut conn).await? {
                    Ok((end, _)) => (checkpoint, end),
                    Err(reason) => return Ok(failed(report, None, reason)),
                }
            }
        };
        let mut first_uncovered = None;
        let mut expected_prev = GENESIS;
        let mut after_id = 0i64;
        let sql = format!("{SELECT_COLUMNS} WHERE id > ? AND id <= ? ORDER BY id ASC LIMIT ?");
        loop {
            let rows: Vec<AuditRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql.clone()))
                .bind(after_id)
                .bind(end)
                .bind(VERIFY_PAGE)
                .fetch_all(&self.db.read)
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                after_id = row.id;
                if let Err(reason) = check_row(row, &expected_prev, trust, &mut report) {
                    return Ok(failed(report, Some(row.id), reason));
                }
                report.entries_checked += 1;
                if let Some(hash) = row
                    .entry_hash
                    .as_deref()
                    .and_then(|h| <[u8; 32]>::try_from(h).ok())
                {
                    expected_prev = hash;
                }
                let Some(checkpoint) = checkpoint else {
                    continue;
                };
                if checkpoint.last_id == row.id && checkpoint.head != expected_prev {
                    return Ok(failed(report, Some(row.id), HEAD_MISMATCH.into()));
                }
                if row.id > checkpoint.last_id {
                    first_uncovered.get_or_insert(row.id);
                }
            }
        }
        // The chain must end exactly at the checkpoint, under the same policy.
        if let Some(head) = &self.head {
            let failure = match checkpoint {
                None if report.entries_checked > 0 => {
                    Some((None, "the audit head checkpoint is missing".to_owned()))
                }
                None => None,
                Some(cp) if after_id < cp.last_id => Some((None, truncated(cp.last_id, after_id))),
                Some(cp) if after_id > cp.last_id => Some((first_uncovered, uncovered(cp.last_id))),
                Some(cp)
                    if (cp.policy, cp.signing_required) != (head.policy, head.signing_required) =>
                {
                    Some((None, POLICY_MISMATCH.to_owned()))
                }
                Some(_) => None,
            };
            if let Some((id, reason)) = failure {
                return Ok(failed(report, id, reason));
            }
        }
        if report.entries_checked > 0 {
            report.head_hash = Some(hex::encode(expected_prev));
        }
        Ok(report)
    }
}

fn empty_report(verified_at: i64) -> AuditVerificationReport {
    AuditVerificationReport {
        valid: true,
        entries_checked: 0,
        signatures_verified: 0,
        unsigned_entries: 0,
        first_invalid_id: None,
        failure: None,
        head_hash: None,
        verified_at,
    }
}

fn failed(
    mut report: AuditVerificationReport,
    id: Option<i64>,
    reason: String,
) -> AuditVerificationReport {
    report.valid = false;
    report.first_invalid_id = id;
    report.failure = Some(reason);
    report
}

fn check_row(
    row: &AuditRow,
    expected_prev: &[u8; 32],
    trust: &AuditTrust,
    report: &mut AuditVerificationReport,
) -> Result<(), String> {
    if row.prev_hash.as_deref() != Some(expected_prev.as_slice()) {
        return Err("prev_hash does not link to the previous entry".into());
    }
    let computed = row.hash(expected_prev).map_err(|e| e.to_string())?;
    if row.entry_hash.as_deref() != Some(computed.as_slice()) {
        return Err("entry_hash does not match the entry contents".into());
    }
    match (&row.pq_sig, &row.pq_key_id) {
        (Some(signature), Some(key_id)) => {
            let Some(public) = trust.keys.get(key_id) else {
                return Err(format!("unknown signing key {key_id}"));
            };
            if key_id_for(public) != *key_id {
                return Err(format!("verifying key for {key_id} does not match its id"));
            }
            if !verify_audit_signature(public, &computed, signature) {
                return Err("ML-DSA-65 signature is invalid".into());
            }
            report.signatures_verified += 1;
        }
        (None, None) if trust.periods.iter().any(|p| p.covers(row.id)) => {
            return Err("entry is unsigned, but it was written while signing was on".into());
        }
        (None, None) => report.unsigned_entries += 1,
        _ => return Err("signature and key id must be present together".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;
    use crate::crypto::MasterKey;

    async fn sink(db: &Db, signing: bool) -> DbAuditSink {
        let ring = MasterKey::from_bytes([8u8; 32]).key_ring().expect("ring");
        let crypto = CryptoConfig {
            pq_audit_signing: signing,
            ..CryptoConfig::default()
        };
        DbAuditSink::open(
            db.clone(),
            &ring,
            &crypto,
            Arc::new(FixedClock::at_default()),
        )
        .await
        .expect("sink")
    }

    fn event(action: &str) -> AuditEvent {
        AuditEvent::new(AuditActor::user(UserId::from("u1")), action, AuditOutcome::Success)
            .target("backend", "b1")
            .details(serde_json::json!({"name": "local", "api_key": "sk-secret", "nested": {"Password": "x"}}))
    }

    #[tokio::test]
    async fn chain_is_signed_and_verifies() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let sink = sink(&db, true).await;
        for i in 0..5 {
            sink.record(event(&format!("backend.update.{i}")))
                .await
                .expect("record");
        }
        let report = sink.verify_chain().await.expect("verify");
        assert!(report.valid, "{report:?}");
        assert_eq!((report.entries_checked, report.signatures_verified), (5, 5));
        let status = sink.status().await.expect("status");
        assert_eq!((status.entries_total, status.entries_signed), (5, 5));
        assert_eq!(status.algorithm, "ML-DSA-65");

        let page = sink
            .list(AuditQuery {
                limit: 2,
                ..AuditQuery::default()
            })
            .await
            .expect("list");
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].action, "backend.update.4");
        assert_eq!(page.items[0].details["api_key"], "[redacted]");
        assert_eq!(page.items[0].details["nested"]["Password"], "[redacted]");
        assert_eq!(page.items[0].details["name"], "local");
        let next = sink
            .list(AuditQuery {
                limit: 10,
                before_id: page.next_before_id,
                ..AuditQuery::default()
            })
            .await
            .expect("next page");
        assert_eq!(next.items.len(), 3);
        assert!(next.next_before_id.is_none());
    }

    #[tokio::test]
    async fn tampering_is_detected() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let sink = sink(&db, true).await;
        for i in 0..4 {
            sink.record(event(&format!("user.login.{i}")))
                .await
                .expect("record");
        }
        let blocked = sqlx::query("UPDATE audit_log SET action = 'x' WHERE id = 2")
            .execute(&db.write)
            .await;
        assert!(blocked.is_err(), "immutability trigger must block updates");

        sqlx::query("DROP TRIGGER audit_log_immutable")
            .execute(&db.write)
            .await
            .expect("drop trigger");
        sqlx::query("UPDATE audit_log SET action = 'user.logout' WHERE id = 2")
            .execute(&db.write)
            .await
            .expect("tamper");
        let report = sink.verify_chain().await.expect("verify");
        assert!(!report.valid);
        assert_eq!(report.first_invalid_id, Some(2));

        sqlx::query("UPDATE audit_log SET action = 'user.login.1' WHERE id = 2")
            .execute(&db.write)
            .await
            .expect("restore");
        assert!(sink.verify_chain().await.expect("verify").valid);

        sqlx::query("UPDATE audit_log SET pq_sig = (SELECT pq_sig FROM audit_log WHERE id = 1) WHERE id = 3")
            .execute(&db.write)
            .await
            .expect("swap signature");
        let report = sink.verify_chain().await.expect("verify");
        assert_eq!(report.first_invalid_id, Some(3));
        assert!(
            report
                .failure
                .as_deref()
                .is_some_and(|f| f.contains("signature"))
        );
    }

    #[tokio::test]
    async fn deleting_a_middle_row_breaks_the_chain() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let sink = sink(&db, false).await;
        for i in 0..3 {
            sink.record(event(&format!("policy.update.{i}")))
                .await
                .expect("record");
        }
        let report = sink.verify_chain().await.expect("verify");
        assert!(report.valid && report.unsigned_entries == 3);
        let blocked = sqlx::query("DELETE FROM audit_log WHERE id = 2")
            .execute(&db.write)
            .await
            .expect_err("delete trigger");
        assert!(
            blocked.to_string().contains("cannot be deleted"),
            "{blocked}"
        );
        sqlx::query("DROP TRIGGER audit_log_no_delete")
            .execute(&db.write)
            .await
            .expect("drop trigger");
        sqlx::query("DELETE FROM audit_log WHERE id = 2")
            .execute(&db.write)
            .await
            .expect("delete");
        let report = sink.verify_chain().await.expect("verify");
        assert_eq!(report.first_invalid_id, Some(3));
    }

    async fn drop_triggers(db: &Db) {
        for trigger in ["audit_log_immutable", "audit_log_no_delete"] {
            sqlx::query(sqlx::AssertSqlSafe(format!("DROP TRIGGER {trigger}")))
                .execute(&db.write)
                .await
                .expect("drop trigger");
        }
    }

    #[tokio::test]
    async fn stripped_signatures_fail_verification() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let signed = sink(&db, true).await;
        for i in 0..3 {
            signed
                .record(event(&format!("key.create.{i}")))
                .await
                .expect("record");
        }
        drop(signed);
        let unsigned = sink(&db, false).await;
        unsigned
            .record(event("key.create.3"))
            .await
            .expect("record");
        let report = unsigned.verify_chain().await.expect("verify");
        assert!(report.valid, "{report:?}");
        assert_eq!(
            (report.signatures_verified, report.unsigned_entries),
            (3, 1)
        );

        drop_triggers(&db).await;
        sqlx::query("UPDATE audit_log SET pq_sig = NULL, pq_key_id = NULL WHERE id = 2")
            .execute(&db.write)
            .await
            .expect("strip");
        let report = unsigned.verify_chain().await.expect("verify");
        assert!(!report.valid);
        assert_eq!(report.first_invalid_id, Some(2));
        assert!(
            report
                .failure
                .as_deref()
                .is_some_and(|f| f.contains("unsigned"))
        );
    }

    #[tokio::test]
    async fn rogue_verifying_key_is_rejected() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let first = sink(&db, true).await;
        first.record(event("user.create")).await.expect("record");
        drop(first);
        let rogue = PqAuditSigner::generate();
        let settings = crate::db::SettingsRepo::new(db.clone(), Arc::new(FixedClock::at_default()));
        let mut known: VerifyingKeys = settings
            .get_json(keys::PQ_AUDIT_VERIFYING_KEYS)
            .await
            .expect("get")
            .expect("registry");
        use base64::Engine as _;
        known.insert(
            rogue.key_id().to_owned(),
            base64::engine::general_purpose::STANDARD.encode(rogue.verifying_key()),
        );
        settings
            .set_json(keys::PQ_AUDIT_VERIFYING_KEYS, &known)
            .await
            .expect("inject");
        let reopened = sink(&db, true).await;
        let report = reopened.verify_chain().await.expect("verify");
        assert!(!report.valid);
        assert!(
            report
                .failure
                .as_deref()
                .is_some_and(|f| f.contains("authentication"))
        );

        // Without a policy and a checkpoint, the log is upgraded again:
        // only the sealed key is trusted, so the rogue key is dropped.
        settings
            .delete(PQ_AUDIT_POLICY)
            .await
            .expect("delete policy");
        let reopened = sink(&db, true).await;
        let report = reopened.verify_chain().await.expect("verify");
        assert!(report.valid, "{report:?}");
        let known: VerifyingKeys = settings
            .get_json(keys::PQ_AUDIT_VERIFYING_KEYS)
            .await
            .expect("get")
            .expect("registry");
        assert!(!known.contains_key(rogue.key_id()));
    }

    async fn file_db(dir: &tempfile::TempDir) -> Db {
        let config = crate::config::DatabaseConfig {
            path: dir.path().join("kigi.db"),
            read_pool_size: 2,
        };
        Db::open(&config).await.expect("db")
    }

    fn settings(db: &Db) -> crate::db::SettingsRepo {
        crate::db::SettingsRepo::new(db.clone(), Arc::new(FixedClock::at_default()))
    }

    fn failure(report: &AuditVerificationReport) -> &str {
        report.failure.as_deref().unwrap_or_default()
    }

    #[tokio::test]
    async fn a_legacy_log_is_upgraded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = file_db(&dir).await;
        for (signing, action) in [(true, "a"), (true, "b"), (false, "c"), (true, "d")] {
            let writer = sink(&db, signing).await;
            writer.record(event(action)).await.expect("record");
        }
        // Before the upgrade there was no signing policy and no checkpoint.
        settings(&db).delete(PQ_AUDIT_POLICY).await.expect("delete");
        let head = dir.path().join("kigi.db.audit-head");
        std::fs::remove_file(&head).expect("remove");

        let upgraded = sink(&db, true).await;
        let report = upgraded.verify_chain().await.expect("verify");
        assert!(report.valid, "{report:?}");
        let counts = (report.signatures_verified, report.unsigned_entries);
        assert_eq!(counts, (3, 1));
        assert!(head.exists(), "the upgrade starts a checkpoint");
        upgraded.record(event("e")).await.expect("record");
        assert!(upgraded.verify_chain().await.expect("verify").valid);
        drop(upgraded);

        // The signed ranges are now covered by the authenticated policy.
        drop_triggers(&db).await;
        sqlx::query("UPDATE audit_log SET pq_sig = NULL, pq_key_id = NULL WHERE id = 1")
            .execute(&db.write)
            .await
            .expect("strip");
        let report = sink(&db, true).await.verify_chain().await.expect("verify");
        assert_eq!(report.first_invalid_id, Some(1), "{report:?}");
        assert!(failure(&report).contains("unsigned"), "{report:?}");
        db.close().await;
    }

    #[tokio::test]
    async fn a_legacy_log_with_a_bad_signature_is_not_upgraded() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let writer = sink(&db, true).await;
        for action in ["a", "b"] {
            writer.record(event(action)).await.expect("record");
        }
        drop(writer);
        settings(&db).delete(PQ_AUDIT_POLICY).await.expect("delete");
        drop_triggers(&db).await;
        sqlx::query("UPDATE audit_log SET pq_sig = (SELECT pq_sig FROM audit_log WHERE id = 1) WHERE id = 2")
            .execute(&db.write)
            .await
            .expect("swap signature");
        let report = sink(&db, true).await.verify_chain().await.expect("verify");
        assert!(!report.valid);
        assert!(
            failure(&report).contains("cannot upgrade the audit log at entry 2"),
            "{report:?}"
        );
        let policy: Option<Value> = settings(&db).get_json(PQ_AUDIT_POLICY).await.expect("get");
        assert!(policy.is_none(), "a failed upgrade stores no policy");
    }

    #[tokio::test]
    async fn wiped_settings_do_not_reset_trust() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = file_db(&dir).await;
        let writer = sink(&db, true).await;
        for action in ["a", "b", "c"] {
            writer.record(event(action)).await.expect("record");
        }
        drop(writer);
        let repo = settings(&db);
        for key in [
            keys::PQ_AUDIT_KEY,
            keys::PQ_AUDIT_VERIFYING_KEYS,
            PQ_AUDIT_POLICY,
        ] {
            repo.delete(key).await.expect("delete");
        }
        let reopened = sink(&db, true).await;
        let report = reopened.verify_chain().await.expect("verify");
        assert!(!report.valid);
        assert!(
            failure(&report)
                .contains("policy is missing, but the head checkpoint covers entries up to 3"),
            "{report:?}"
        );
        let policy: Option<Value> = repo.get_json(PQ_AUDIT_POLICY).await.expect("get");
        assert!(policy.is_none(), "no new trust state");
        let err = reopened
            .record(event("d"))
            .await
            .expect_err("not checkpointed");
        assert!(matches!(err, AppError::Internal(_)), "{err:?}");
        db.close().await;
    }

    #[tokio::test]
    async fn an_uncheckpointed_tail_is_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = file_db(&dir).await;
        let writer = sink(&db, false).await;
        for action in ["a", "b"] {
            writer.record(event(action)).await.expect("record");
        }
        let head = dir.path().join("kigi.db.audit-head");
        let older = std::fs::read(&head).expect("read");
        writer.record(event("c")).await.expect("record");
        assert!(writer.verify_chain().await.expect("verify").valid);

        // An older checkpoint is still authentic, but entry 3 is not covered.
        std::fs::write(&head, &older).expect("replay");
        let report = writer.verify_chain().await.expect("verify");
        assert!(!report.valid);
        assert_eq!(report.first_invalid_id, Some(3), "{report:?}");
        assert!(failure(&report).contains("not covered"), "{report:?}");
        drop(writer);
        let reopened = sink(&db, false).await;
        let report = reopened.verify_chain().await.expect("verify");
        assert!(failure(&report).contains("not covered"), "{report:?}");
        assert!(reopened.record(event("d")).await.is_err());
        db.close().await;
    }

    #[tokio::test]
    async fn a_failed_checkpoint_write_fails_the_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = file_db(&dir).await;
        let writer = sink(&db, false).await;
        writer.record(event("a")).await.expect("record");
        let blocker = dir.path().join("kigi.db.audit-head.tmp");
        std::fs::create_dir(&blocker).expect("block the checkpoint write");
        let err = writer
            .record(event("b"))
            .await
            .expect_err("not checkpointed");
        assert!(matches!(err, AppError::Internal(_)), "{err:?}");
        let status = writer.status().await.expect("status");
        assert_eq!(status.entries_total, 1, "the entry is rolled back");
        std::fs::remove_dir(&blocker).expect("unblock");
        writer.record(event("c")).await.expect("record");
        assert!(writer.verify_chain().await.expect("verify").valid);
        db.close().await;
    }

    #[tokio::test]
    async fn head_checkpoint_detects_truncation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = crate::config::DatabaseConfig {
            path: dir.path().join("kigi.db"),
            read_pool_size: 2,
        };
        let db = Db::open(&config).await.expect("db");
        let sink = sink(&db, true).await;
        for i in 0..3 {
            sink.record(event(&format!("backend.create.{i}")))
                .await
                .expect("record");
        }
        assert!(sink.verify_chain().await.expect("verify").valid);
        let head = dir.path().join("kigi.db.audit-head");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&head)
                .expect("checkpoint")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        drop_triggers(&db).await;
        sqlx::query("DELETE FROM audit_log WHERE id = 3")
            .execute(&db.write)
            .await
            .expect("truncate");
        let report = sink.verify_chain().await.expect("verify");
        assert!(!report.valid);
        assert!(
            report
                .failure
                .as_deref()
                .is_some_and(|f| f.contains("truncated")),
            "{report:?}"
        );

        // A new entry must not move the checkpoint past the missing one.
        sink.record(event("backend.create.4"))
            .await
            .expect_err("not checkpointed");
        let report = sink.verify_chain().await.expect("verify");
        assert!(!report.valid, "{report:?}");

        let text = std::fs::read_to_string(&head).expect("read");
        std::fs::write(&head, text.replace("\"last_id\":3", "\"last_id\":2")).expect("edit");
        let report = sink.verify_chain().await.expect("verify");
        assert!(
            report
                .failure
                .as_deref()
                .is_some_and(|f| f.contains("authentication"))
        );
        std::fs::remove_file(&head).expect("remove");
        let report = sink.verify_chain().await.expect("verify");
        assert!(
            report
                .failure
                .as_deref()
                .is_some_and(|f| f.contains("missing"))
        );
        db.close().await;
    }

    #[tokio::test]
    async fn signing_key_persists_across_reopen() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let first = sink(&db, true).await;
        first.record(event("a")).await.expect("record");
        let key_id = first.signer_key_id().map(str::to_owned);
        drop(first);
        let second = sink(&db, true).await;
        assert_eq!(second.signer_key_id().map(str::to_owned), key_id);
        second.record(event("b")).await.expect("record");
        assert!(second.verify_chain().await.expect("verify").valid);
    }
}
