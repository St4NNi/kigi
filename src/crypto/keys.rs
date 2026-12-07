//! Master key loading and HKDF-SHA-512 domain-separated subkeys.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use super::CryptoError;

/// Name of the environment variable that may carry the master key.
pub const MASTER_KEY_ENV: &str = "KIGI_MASTER_KEY";

const HKDF_SALT: &[u8] = b"kigi/master-key/v1";

/// Where the master key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasterKeySource {
    Environment,
    ExistingFile,
    GeneratedFile,
}

/// The 32-byte root key. All other keys derive from it.
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// Purposes for derived subkeys. Each label is a separate HKDF domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose {
    SecretSealing,
    ApiKeyPepper,
    OidcCookie,
    PqKekSeal,
    PqAuditSeal,
}

impl KeyPurpose {
    pub fn label(self) -> &'static str {
        match self {
            Self::SecretSealing => "secret_sealing",
            Self::ApiKeyPepper => "api_key_pepper",
            Self::OidcCookie => "oidc_cookie",
            Self::PqKekSeal => "pq_kek_seal",
            Self::PqAuditSeal => "pq_audit_seal",
        }
    }
}

/// A 256-bit derived key.
#[derive(Clone)]
pub struct SubKey(Zeroizing<[u8; 32]>);

impl SubKey {
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SubKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SubKey(<redacted>)")
    }
}

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn generate() -> Self {
        Self::from_bytes(super::random_array())
    }

    /// Parses 64 hex characters or standard base64 of exactly 32 bytes.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        let text = text.trim();
        let decoded = if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex::decode(text).map_err(|_| CryptoError::MasterKey("invalid hex".into()))?
        } else {
            STANDARD
                .decode(text.as_bytes())
                .map_err(|_| CryptoError::MasterKey("expected 64 hex chars or base64".into()))?
        };
        let decoded = Zeroizing::new(decoded);
        let bytes: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::MasterKey("key must be exactly 32 bytes".into()))?;
        Ok(Self::from_bytes(bytes))
    }

    /// Uses `env_value` when present, otherwise reads `file`, otherwise creates
    /// `file` (mode 0600 on Unix) with a fresh random key.
    pub fn load_or_generate(
        env_value: Option<&str>,
        file: &Path,
    ) -> Result<(Self, MasterKeySource), CryptoError> {
        if let Some(value) = env_value.filter(|v| !v.trim().is_empty()) {
            return Ok((Self::parse(value)?, MasterKeySource::Environment));
        }
        if let Some(text) = read_key_file(file)? {
            return Ok((Self::parse(&text)?, MasterKeySource::ExistingFile));
        }
        let key = Self::generate();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut handle = options.open(file)?;
        let encoded = Zeroizing::new(hex::encode(key.0.as_slice()));
        handle.write_all(encoded.as_bytes())?;
        handle.write_all(b"\n")?;
        handle.sync_all()?;
        tracing::warn!(
            path = %file.display(),
            "generated a new master key; back this file up, stored secrets cannot be recovered without it"
        );
        Ok((key, MasterKeySource::GeneratedFile))
    }

    /// HKDF-SHA-512 with a fixed salt and a purpose-specific info label.
    pub fn derive(&self, purpose: KeyPurpose) -> Result<SubKey, CryptoError> {
        let hkdf = Hkdf::<Sha512>::new(Some(HKDF_SALT), self.0.as_slice());
        let info = format!("kigi/subkey/v1/{}", purpose.label());
        let mut out = Zeroizing::new([0u8; 32]);
        hkdf.expand(info.as_bytes(), out.as_mut_slice())
            .map_err(|_| CryptoError::KeyDerivation)?;
        Ok(SubKey(out))
    }

    pub fn key_ring(&self) -> Result<KeyRing, CryptoError> {
        Ok(KeyRing {
            secret_sealing: self.derive(KeyPurpose::SecretSealing)?,
            api_key_pepper: self.derive(KeyPurpose::ApiKeyPepper)?,
            oidc_cookie: self.derive(KeyPurpose::OidcCookie)?,
            pq_kek_seal: self.derive(KeyPurpose::PqKekSeal)?,
            pq_audit_seal: self.derive(KeyPurpose::PqAuditSeal)?,
        })
    }
}

/// All subkeys derived at startup. The master key itself can then be dropped.
#[derive(Clone, Debug)]
pub struct KeyRing {
    /// Classical (key version 0) secret sealing key.
    pub secret_sealing: SubKey,
    /// HMAC-SHA-256 pepper for API key digests.
    pub api_key_pepper: SubKey,
    /// Seals OIDC state/PKCE cookies.
    pub oidc_cookie: SubKey,
    /// Seals the hybrid KEM private key at rest.
    pub pq_kek_seal: SubKey,
    /// Seals the ML-DSA-65 audit signing seed at rest.
    pub pq_audit_seal: SubKey,
}

/// Reads an existing key file, or `None` when it does not exist. The checks
/// run on the opened descriptor, so the file cannot be swapped after them.
fn read_key_file(file: &Path) -> Result<Option<Zeroizing<String>>, CryptoError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut handle = match options.open(file) {
        Ok(handle) => handle,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CryptoError::MasterKey(format!(
                "{} is a symbolic link; point crypto.master_key_file at the key file itself",
                file.display()
            )));
        }
        Err(err) => return Err(err.into()),
    };
    check_key_file(&handle.metadata()?, file)?;
    let mut text = Zeroizing::new(String::new());
    handle.read_to_string(&mut text)?;
    Ok(Some(text))
}

fn check_key_file(meta: &std::fs::Metadata, file: &Path) -> Result<(), CryptoError> {
    if !meta.is_file() {
        return Err(CryptoError::MasterKey(format!(
            "{} is not a regular file",
            file.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(CryptoError::MasterKey(format!(
                "{} is accessible by group or others; run chmod 600 {}",
                file.display(),
                file.display()
            )));
        }
        check_owner(meta.uid(), effective_uid(), file)?;
    }
    Ok(())
}

/// The key file must belong to the effective user. Without a known effective
/// user ID the check fails closed.
#[cfg(unix)]
fn check_owner(owner: u32, effective: Option<u32>, file: &Path) -> Result<(), CryptoError> {
    let uid = effective.ok_or_else(|| {
        CryptoError::MasterKey(format!(
            "cannot determine the effective user ID to check the owner of {}; \
             set {MASTER_KEY_ENV} instead of using a key file",
            file.display()
        ))
    })?;
    if owner != uid {
        return Err(CryptoError::MasterKey(format!(
            "{} is owned by uid {owner}, but Kigi runs as uid {uid}",
            file.display()
        )));
    }
    Ok(())
}

/// The effective user ID from `/proc/self/status`. Systems without that file
/// return `None`, so key files are refused there.
#[cfg(unix)]
fn effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_effective_uid(&status)
}

#[cfg(unix)]
fn parse_effective_uid(status: &str) -> Option<u32> {
    let ids = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    ids.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_and_base64() {
        let hex_key = "00".repeat(31) + "ff";
        let key = MasterKey::parse(&hex_key).expect("hex");
        assert_eq!(key.0[31], 0xff);
        let b64 = STANDARD.encode([7u8; 32]);
        let key = MasterKey::parse(&b64).expect("base64");
        assert_eq!(*key.0, [7u8; 32]);
        assert!(MasterKey::parse("abcd").is_err());
        assert!(MasterKey::parse(&STANDARD.encode([1u8; 16])).is_err());
    }

    #[test]
    fn subkeys_are_domain_separated_and_stable() {
        let key = MasterKey::from_bytes([42u8; 32]);
        let ring = key.key_ring().expect("ring");
        let again = key.key_ring().expect("ring");
        assert_eq!(ring.secret_sealing.expose(), again.secret_sealing.expose());
        let all = [
            ring.secret_sealing.expose(),
            ring.api_key_pepper.expose(),
            ring.oidc_cookie.expose(),
            ring.pq_kek_seal.expose(),
            ring.pq_audit_seal.expose(),
        ];
        for (i, a) in all.iter().enumerate() {
            for b in all.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
        let other = MasterKey::from_bytes([43u8; 32]).key_ring().expect("ring");
        assert_ne!(ring.api_key_pepper.expose(), other.api_key_pepper.expose());
    }

    #[test]
    fn generates_file_with_owner_only_permissions_and_reloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("master.key");
        let (first, source) = MasterKey::load_or_generate(None, &path).expect("generate");
        assert_eq!(source, MasterKeySource::GeneratedFile);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let (second, source) = MasterKey::load_or_generate(None, &path).expect("reload");
        assert_eq!(source, MasterKeySource::ExistingFile);
        assert_eq!(*first.0, *second.0);
        let env_key = "11".repeat(32);
        let (third, source) = MasterKey::load_or_generate(Some(&env_key), &path).expect("env");
        assert_eq!(source, MasterKeySource::Environment);
        assert_eq!(*third.0, [0x11u8; 32]);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_unsafe_key_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("master.key");
        MasterKey::load_or_generate(None, &path).expect("generate");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let err = MasterKey::load_or_generate(None, &path).expect_err("0644 is refused");
        assert!(err.to_string().contains("chmod 600"), "{err}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        let err = MasterKey::load_or_generate(None, &link).expect_err("symlink is refused");
        assert!(err.to_string().contains("symbolic link"), "{err}");

        let err = MasterKey::load_or_generate(None, dir.path()).expect_err("directory");
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn parses_effective_uid() {
        let status = "Name:\tkigi\nUid:\t1000\t1001\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_effective_uid(status), Some(1001));
        assert_eq!(parse_effective_uid("Name:\tkigi\n"), None);
        assert_eq!(parse_effective_uid("Uid:\t1000\tnobody\n"), None);
    }

    #[cfg(unix)]
    #[test]
    fn unknown_effective_uid_fails_closed() {
        let file = Path::new("/srv/kigi/master.key");
        let err = check_owner(1000, None, file).expect_err("unknown uid");
        assert!(err.to_string().contains(MASTER_KEY_ENV), "{err}");
        let err = check_owner(1000, Some(1001), file).expect_err("foreign owner");
        assert!(err.to_string().contains("owned by uid 1000"), "{err}");
        check_owner(1000, Some(1000), file).expect("own file");
    }

    #[test]
    fn debug_output_is_redacted() {
        let key = MasterKey::from_bytes([9u8; 32]);
        assert_eq!(format!("{key:?}"), "MasterKey(<redacted>)");
        let sub = key.derive(KeyPurpose::OidcCookie).expect("derive");
        assert_eq!(format!("{sub:?}"), "SubKey(<redacted>)");
    }
}
