//! Encrypted local quarantine vault (`ChaCha20-Poly1305` + `Zeroizing` key material).

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use krait_common::error::{KraitError, KraitResult};
use krait_common::i18n::LocalizedText;
use krait_common::safety::validate_cleanable_path;
use krait_common::security::{QuarantineEntry, ThreatVerdict, VerdictKind};
use krait_common::store::LocalStore;
use krait_platform::traits::SecretProtectionBackend;
use rand::TryRngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

const VAULT_MAGIC: &[u8; 4] = b"KRV1";
const SECRET_MAGIC: &[u8; 4] = b"KRS1";
const KEY_FILE_NAME: &str = "vault.key";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 4 + NONCE_LEN;
const TAG_LEN: usize = 16;
const ID_RANDOM_BYTES: usize = 16;
const MAX_ENTRY_ID_LEN: usize = 64;
const MAX_SECRET_NAME_LEN: usize = 64;

const MAX_QUARANTINE_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;
const MAX_SECRET_BYTES: u64 = 64 * 1024;

/// Local encrypted vault storing quarantined files (`*.kq`) and encrypted secrets (`secret_*.enc`).
///
/// The 256-bit `ChaCha20-Poly1305` master key is held exclusively inside [`Zeroizing<[u8; 32]>`]
/// and persisted on disk only after wrapping via [`SecretProtectionBackend::protect_secret`].
pub struct QuarantineVault {
    vault_dir: PathBuf,
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl fmt::Debug for QuarantineVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuarantineVault")
            .field("vault_dir", &self.vault_dir)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl QuarantineVault {
    /// Opens or initializes the quarantine vault at `vault_dir`, enforcing owner-only ACLs
    /// (`0700` dir / `0600` key file on Unix) and rejecting symlink or reparse-point targets.
    pub fn open(vault_dir: &Path, secrets: Arc<dyn SecretProtectionBackend>) -> KraitResult<Self> {
        if vault_dir.as_os_str().is_empty() {
            return Err(KraitError::InvalidInput(
                "quarantine vault directory must not be empty".to_owned(),
            ));
        }

        ensure_private_directory(vault_dir)?;
        let vault_dir = fs::canonicalize(vault_dir).map_err(|err| map_io_err(vault_dir, err))?;

        let key_path = vault_dir.join(KEY_FILE_NAME);
        let key = match fs::symlink_metadata(&key_path) {
            Ok(_) => load_existing_key(&key_path, &*secrets)?,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let mut key = Zeroizing::new([0_u8; KEY_LEN]);
                fill_random_bytes(&mut *key)?;
                let protected = Zeroizing::new(secrets.protect_secret(&*key)?);
                if write_file_create_only_private(&vault_dir, &key_path, &protected)? {
                    key
                } else {
                    // Another concurrent `open()` won the race to create `vault.key`.
                    load_existing_key(&key_path, &*secrets)?
                }
            }
            Err(err) => return Err(map_io_err(&key_path, err)),
        };

        Ok(Self { vault_dir, key })
    }

    /// Encrypts `path` into `<id>.kq`, records metadata in `store`, and removes the original file.
    ///
    /// Rolls back both the vault blob and database record if removing the original fails.
    pub fn quarantine_file(
        &self,
        path: &Path,
        verdict: &ThreatVerdict,
        store: &LocalStore,
        protected_extra: &[PathBuf],
    ) -> KraitResult<QuarantineEntry> {
        let mut protected = Vec::with_capacity(protected_extra.len().saturating_add(1));
        protected.extend(protected_extra.iter().cloned());
        protected.push(self.vault_dir.clone());
        let normalized_path = resolve_and_validate_path(path, &protected)?;

        let link_meta = fs::symlink_metadata(path).map_err(|err| map_io_err(path, err))?;
        if is_symlink_or_reparse(&link_meta) || !link_meta.file_type().is_file() {
            return Err(KraitError::InvalidInput(format!(
                "refusing to quarantine symlink, reparse point, or non-regular file: {}",
                path.display()
            )));
        }

        // Read bounded bytes while keeping a non-Unix identity handle pinned for swap detection.
        let (plaintext, snapshot) =
            read_regular_file_with_snapshot(path, &link_meta, MAX_QUARANTINE_FILE_BYTES)?;
        let size_bytes = u64::try_from(plaintext.len()).unwrap_or(u64::MAX);
        let sha256 = hex::encode(Sha256::digest(&plaintext));

        let id = generate_entry_id()?;
        let blob_path = self.blob_path(&id)?;
        let blob = encrypt_blob(&self.key, VAULT_MAGIC, &plaintext, id.as_bytes())?;
        write_new_private_file(&blob_path, &blob)?;

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: normalized_path,
            sha256,
            size_bytes,
            score: verdict.score,
            verdict: verdict.verdict,
            summary: pick_verdict_summary(verdict),
            quarantined_unix_secs: unix_now_secs(),
        };

        if let Err(err) = store.insert_quarantine_entry(&entry) {
            let _ = fs::remove_file(&blob_path);
            return Err(err);
        }

        if let Err(err) = resolve_and_validate_path(path, &protected) {
            #[cfg(not(unix))]
            drop(snapshot);
            let _ = store.delete_quarantine_entry(&id);
            let _ = fs::remove_file(&blob_path);
            return Err(err);
        }

        if let Err(err) = verify_same_regular_file(path, snapshot) {
            let _ = store.delete_quarantine_entry(&id);
            let _ = fs::remove_file(&blob_path);
            return Err(err);
        }

        if let Err(err) = fs::remove_file(path) {
            let _ = store.delete_quarantine_entry(&id);
            let _ = fs::remove_file(&blob_path);
            return Err(map_io_err(path, err));
        }

        Ok(entry)
    }

    /// Decrypts a quarantined entry, verifies its SHA-256 and length before writing, refuses to
    /// overwrite any existing file at the destination, and removes the blob and DB record on success.
    pub fn restore_file(
        &self,
        id: &str,
        dest_override: Option<&Path>,
        store: &LocalStore,
    ) -> KraitResult<PathBuf> {
        validate_entry_id(id)?;
        let entry = store
            .get_quarantine_entry(id)?
            .ok_or_else(|| KraitError::NotFound(format!("quarantine entry not found: {id}")))?;

        let raw_dest = dest_override.unwrap_or(entry.original_path.as_path());
        let dest = resolve_and_validate_path(raw_dest, std::slice::from_ref(&self.vault_dir))?;

        // Refuse to overwrite an existing file, directory, symlink, or junction.
        match fs::symlink_metadata(&dest) {
            Ok(_) => {
                return Err(KraitError::InvalidInput(format!(
                    "refusing to overwrite existing destination path: {}",
                    dest.display()
                )));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(map_io_err(&dest, err)),
        }

        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_safe_restore_parent(parent)?;
        }

        let blob_path = self.blob_path(id)?;
        let blob_meta =
            fs::symlink_metadata(&blob_path).map_err(|err| map_io_err(&blob_path, err))?;
        if is_symlink_or_reparse(&blob_meta) || !blob_meta.file_type().is_file() {
            return Err(KraitError::InvalidInput(format!(
                "refusing to read symlink, reparse point, or non-regular quarantine blob: {}",
                blob_path.display()
            )));
        }

        let max_blob_bytes = MAX_QUARANTINE_FILE_BYTES
            .saturating_add(u64::try_from(HEADER_LEN + TAG_LEN).unwrap_or(0));
        let blob = read_regular_file_bounded(&blob_path, &blob_meta, max_blob_bytes)?;
        let plaintext = decrypt_blob(&self.key, VAULT_MAGIC, &blob, id.as_bytes())?;

        let actual_len = u64::try_from(plaintext.len()).unwrap_or(u64::MAX);
        let actual_sha256 = hex::encode(Sha256::digest(&plaintext));
        if actual_len != entry.size_bytes || actual_sha256 != entry.sha256.to_ascii_lowercase() {
            return Err(KraitError::InvalidInput(format!(
                "quarantine integrity check failed for entry {id}"
            )));
        }

        write_new_private_file(&dest, &plaintext)?;
        remove_regular_if_exists(&blob_path)?;
        store.delete_quarantine_entry(id)?;

        Ok(dest)
    }

    /// Permanently deletes a quarantine blob (if present) and its SQLite metadata record.
    pub fn delete_entry(&self, id: &str, store: &LocalStore) -> KraitResult<()> {
        validate_entry_id(id)?;
        let blob_path = self.blob_path(id)?;
        remove_regular_if_exists(&blob_path)?;
        store.delete_quarantine_entry(id)?;
        Ok(())
    }

    /// Encrypts and atomically saves a small local secret (such as a VirusTotal API key).
    pub fn save_encrypted_secret(&self, name: &str, plaintext: &str) -> KraitResult<()> {
        validate_secret_name(name)?;
        if u64::try_from(plaintext.len()).unwrap_or(u64::MAX) > MAX_SECRET_BYTES {
            return Err(KraitError::InvalidInput(format!(
                "secret exceeds maximum size of {MAX_SECRET_BYTES} bytes"
            )));
        }
        let aad = format!("KRS1:{name}");
        let blob = encrypt_blob(
            &self.key,
            SECRET_MAGIC,
            plaintext.as_bytes(),
            aad.as_bytes(),
        )?;
        let path = self.secret_path(name)?;
        write_file_atomic_private(&self.vault_dir, &path, &blob)
    }

    /// Loads and decrypts a previously saved local secret into [`Zeroizing<String>`].
    pub fn load_encrypted_secret(&self, name: &str) -> KraitResult<Option<Zeroizing<String>>> {
        validate_secret_name(name)?;
        let path = self.secret_path(name)?;
        let link_meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(map_io_err(&path, err)),
        };
        if is_symlink_or_reparse(&link_meta) || !link_meta.file_type().is_file() {
            return Err(KraitError::InvalidInput(format!(
                "refusing to read symlink, reparse point, or non-regular secret file: {}",
                path.display()
            )));
        }
        let max_blob =
            MAX_SECRET_BYTES.saturating_add(u64::try_from(HEADER_LEN + TAG_LEN).unwrap_or(0));
        let blob = read_regular_file_bounded(&path, &link_meta, max_blob)?;
        let aad = format!("KRS1:{name}");
        let raw = Zeroizing::new(decrypt_blob(
            &self.key,
            SECRET_MAGIC,
            &blob,
            aad.as_bytes(),
        )?);
        let text = std::str::from_utf8(&raw)
            .map_err(|err| KraitError::InvalidInput(format!("secret is not valid UTF-8: {err}")))?;
        let mut out = Zeroizing::new(String::with_capacity(text.len()));
        out.push_str(text);
        Ok(Some(out))
    }

    /// Deletes an encrypted local secret file if present.
    pub fn delete_encrypted_secret(&self, name: &str) -> KraitResult<()> {
        validate_secret_name(name)?;
        let path = self.secret_path(name)?;
        remove_regular_if_exists(&path)
    }

    fn blob_path(&self, id: &str) -> KraitResult<PathBuf> {
        validate_entry_id(id)?;
        Ok(self.vault_dir.join(format!("{id}.kq")))
    }

    fn secret_path(&self, name: &str) -> KraitResult<PathBuf> {
        validate_secret_name(name)?;
        Ok(self.vault_dir.join(format!("secret_{name}.enc")))
    }
}

fn encrypt_blob(
    key: &Zeroizing<[u8; KEY_LEN]>,
    magic: &[u8; 4],
    plaintext: &[u8],
    aad: &[u8],
) -> KraitResult<Vec<u8>> {
    let mut nonce_bytes = [0_u8; NONCE_LEN];
    fill_random_bytes(&mut nonce_bytes)?;

    let cipher = ChaCha20Poly1305::new((&**key).into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| KraitError::InvalidInput("failed to encrypt quarantine payload".to_owned()))?;

    let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(ciphertext.len()));
    out.extend_from_slice(magic);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_blob(
    key: &Zeroizing<[u8; KEY_LEN]>,
    expected_magic: &[u8; 4],
    blob: &[u8],
    aad: &[u8],
) -> KraitResult<Vec<u8>> {
    let Some(magic) = blob.get(..4) else {
        return Err(KraitError::InvalidInput(
            "encrypted blob is truncated (missing magic)".to_owned(),
        ));
    };
    if magic != expected_magic {
        return Err(KraitError::InvalidInput(
            "encrypted blob magic header mismatch".to_owned(),
        ));
    }
    let Some(nonce_bytes) = blob.get(4..HEADER_LEN) else {
        return Err(KraitError::InvalidInput(
            "encrypted blob is truncated (missing nonce)".to_owned(),
        ));
    };
    let Some(ciphertext) = blob.get(HEADER_LEN..) else {
        return Err(KraitError::InvalidInput(
            "encrypted blob is truncated (missing ciphertext)".to_owned(),
        ));
    };
    if ciphertext.len() < TAG_LEN {
        return Err(KraitError::InvalidInput(
            "encrypted blob is truncated (missing authentication tag)".to_owned(),
        ));
    }

    let cipher = ChaCha20Poly1305::new((&**key).into());
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            KraitError::InvalidInput(
                "failed to decrypt or authenticate encrypted vault blob".to_owned(),
            )
        })
}

fn pick_verdict_summary(verdict: &ThreatVerdict) -> LocalizedText {
    if let Some(best) = verdict
        .evidence
        .iter()
        .filter(|item| item.weight > 0)
        .max_by_key(|item| item.weight)
    {
        return best.summary.clone();
    }
    match verdict.verdict {
        VerdictKind::Malicious => LocalizedText::new("security.verdict_malicious"),
        VerdictKind::Suspicious => LocalizedText::new("security.verdict_suspicious"),
        VerdictKind::Clean => LocalizedText::new("security.verdict_clean"),
    }
}

fn validate_entry_id(id: &str) -> KraitResult<()> {
    validate_token(id, MAX_ENTRY_ID_LEN, "quarantine entry id")
}

fn validate_secret_name(name: &str) -> KraitResult<()> {
    validate_token(name, MAX_SECRET_NAME_LEN, "secret name")
}

fn validate_token(value: &str, max_len: usize, label: &str) -> KraitResult<()> {
    if value.is_empty()
        || value.len() > max_len
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(KraitError::InvalidInput(format!(
            "invalid {label}: must be 1..={max_len} ASCII alphanumeric, '-', or '_' characters"
        )));
    }
    Ok(())
}

fn generate_entry_id() -> KraitResult<String> {
    let mut raw = [0_u8; ID_RANDOM_BYTES];
    fill_random_bytes(&mut raw)?;
    Ok(hex::encode(raw))
}

fn fill_random_bytes(dest: &mut [u8]) -> KraitResult<()> {
    OsRng
        .try_fill_bytes(dest)
        .map_err(|err| KraitError::Io(std::io::Error::other(format!("OS CSPRNG failed: {err}"))))
}

fn ensure_private_directory(dir: &Path) -> KraitResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(KraitError::InvalidInput(format!(
                    "refusing to use symlink, reparse point, or non-directory path: {}",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|io_err| map_io_err(dir, io_err))?;
        }
        Err(err) => return Err(map_io_err(dir, err)),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| map_io_err(dir, err))?;
    }
    Ok(())
}

fn ensure_safe_restore_parent(parent: &Path) -> KraitResult<()> {
    for ancestor in parent.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                    return Err(KraitError::InvalidInput(format!(
                        "refusing to restore through symlink, reparse point, or non-directory: {}",
                        ancestor.display()
                    )));
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(map_io_err(ancestor, err)),
        }
    }
    fs::create_dir_all(parent).map_err(|err| map_io_err(parent, err))
}

pub(crate) fn write_new_private_file(path: &Path, bytes: &[u8]) -> KraitResult<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = opts.open(path).map_err(|err| map_io_err(path, err))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(map_io_err(path, err));
    }
    Ok(())
}

fn load_existing_key(
    key_path: &Path,
    secrets: &dyn SecretProtectionBackend,
) -> KraitResult<Zeroizing<[u8; KEY_LEN]>> {
    let link_meta = fs::symlink_metadata(key_path).map_err(|err| map_io_err(key_path, err))?;
    if is_symlink_or_reparse(&link_meta) || !link_meta.file_type().is_file() {
        return Err(KraitError::InvalidInput(format!(
            "refusing to read symlink, reparse point, or non-regular vault key: {}",
            key_path.display()
        )));
    }
    let protected = Zeroizing::new(read_regular_file_bounded(
        key_path,
        &link_meta,
        MAX_KEY_FILE_BYTES,
    )?);
    let raw = Zeroizing::new(secrets.unprotect_secret(&protected)?);
    if raw.len() != KEY_LEN {
        return Err(KraitError::InvalidInput(format!(
            "unprotected vault key has invalid length: expected {KEY_LEN}, got {}",
            raw.len()
        )));
    }
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    key.copy_from_slice(&raw);
    Ok(key)
}

fn resolve_and_validate_path(path: &Path, protected_extra: &[PathBuf]) -> KraitResult<PathBuf> {
    let mut all_protected = Vec::with_capacity(protected_extra.len().saturating_mul(2));
    for extra in protected_extra {
        all_protected.push(extra.clone());
        if let Ok(canon) = fs::canonicalize(extra)
            && canon != *extra
        {
            all_protected.push(canon);
        }
    }

    let lexical = validate_cleanable_path(path, &all_protected)?;
    let Some(file_name) = lexical.file_name() else {
        return Err(KraitError::SafetyViolation {
            reason: LocalizedText::new("safety.invalid_path")
                .with_param("target", path.to_string_lossy()),
        });
    };

    let mut trailing: Vec<OsString> = vec![file_name.to_os_string()];
    let mut current = lexical.parent().unwrap_or_else(|| Path::new(""));

    let resolved_base = loop {
        let probe = if current.as_os_str().is_empty() {
            Path::new(".")
        } else {
            current
        };
        match fs::symlink_metadata(probe) {
            Ok(_) => {
                break fs::canonicalize(probe).map_err(|err| map_io_err(probe, err))?;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if current.as_os_str().is_empty() {
                    break fs::canonicalize(Path::new("."))
                        .map_err(|canon_err| map_io_err(Path::new("."), canon_err))?;
                }
                if let Some(name) = current.file_name() {
                    trailing.push(name.to_os_string());
                }
                match current.parent() {
                    Some(next) if next != current => current = next,
                    _ => {
                        break fs::canonicalize(probe)
                            .map_err(|canon_err| map_io_err(probe, canon_err))?;
                    }
                }
            }
            Err(err) => return Err(map_io_err(probe, err)),
        }
    };

    let mut resolved = resolved_base;
    for part in trailing.into_iter().rev() {
        resolved.push(part);
    }

    validate_cleanable_path(&resolved, &all_protected)?;
    Ok(lexical)
}

fn write_file_create_only_private(dir: &Path, target: &Path, bytes: &[u8]) -> KraitResult<bool> {
    let nonce_id = generate_entry_id()?;
    let tmp_path = dir.join(format!(".tmp_{nonce_id}"));
    write_new_private_file(&tmp_path, bytes)?;
    let link_res = fs::hard_link(&tmp_path, target);
    let _ = fs::remove_file(&tmp_path);
    match link_res {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(map_io_err(target, err)),
    }
}

pub(crate) fn write_file_atomic_private(
    dir: &Path,
    target: &Path,
    bytes: &[u8],
) -> KraitResult<()> {
    if let Ok(meta) = fs::symlink_metadata(target)
        && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
    {
        return Err(KraitError::InvalidInput(format!(
            "refusing to overwrite symlink, reparse point, or non-regular file: {}",
            target.display()
        )));
    }

    let nonce_id = generate_entry_id()?;
    let tmp_path = dir.join(format!(".tmp_{nonce_id}"));
    write_new_private_file(&tmp_path, bytes)?;
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(map_io_err(target, err));
    }
    Ok(())
}

fn remove_regular_if_exists(path: &Path) -> KraitResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(KraitError::InvalidInput(format!(
                    "refusing to remove symlink, reparse point, or non-regular file: {}",
                    path.display()
                )));
            }
            fs::remove_file(path).map_err(|err| map_io_err(path, err))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(map_io_err(path, err)),
    }
}

struct FileSnapshot {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    handle: same_file::Handle,
}

fn open_regular_nofollow(path: &Path) -> KraitResult<(File, fs::Metadata)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Share delete so Windows removes the file cleanly immediately after verification handles drop.
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(0x7);
    }

    let file = opts.open(path).map_err(|err| map_io_err(path, err))?;
    let file_meta = file.metadata().map_err(|err| map_io_err(path, err))?;
    if is_symlink_or_reparse(&file_meta) || !file_meta.file_type().is_file() {
        return Err(KraitError::InvalidInput(format!(
            "refusing to read symlink, reparse point, or non-regular file: {}",
            path.display()
        )));
    }
    Ok((file, file_meta))
}

fn verify_meta_matches_link(
    path: &Path,
    file_meta: &fs::Metadata,
    expected_link_meta: &fs::Metadata,
) -> KraitResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file_meta.dev() != expected_link_meta.dev()
            || file_meta.ino() != expected_link_meta.ino()
        {
            return Err(KraitError::InvalidInput(format!(
                "file replaced during open (TOCTOU guard): {}",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    {
        if file_meta.len() != expected_link_meta.len()
            || file_meta.modified().ok() != expected_link_meta.modified().ok()
        {
            return Err(KraitError::InvalidInput(format!(
                "file replaced during open (TOCTOU guard): {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn read_file_bytes_bounded(
    path: &Path,
    file: &mut File,
    file_meta: &fs::Metadata,
    max_bytes: u64,
) -> KraitResult<Vec<u8>> {
    if file_meta.len() > max_bytes {
        return Err(KraitError::InvalidInput(format!(
            "file exceeds maximum allowed size of {max_bytes} bytes: {}",
            path.display()
        )));
    }

    let cap = usize::try_from(file_meta.len().min(4 * 1024 * 1024)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| map_io_err(path, err))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(KraitError::InvalidInput(format!(
            "file grew beyond maximum allowed size of {max_bytes} bytes: {}",
            path.display()
        )));
    }
    Ok(buf)
}

fn read_regular_file_with_snapshot(
    path: &Path,
    expected_link_meta: &fs::Metadata,
    max_bytes: u64,
) -> KraitResult<(Vec<u8>, FileSnapshot)> {
    let (mut file, file_meta) = open_regular_nofollow(path)?;
    verify_meta_matches_link(path, &file_meta, expected_link_meta)?;

    let buf = read_file_bytes_bounded(path, &mut file, &file_meta, max_bytes)?;
    let post_meta = file.metadata().map_err(|err| map_io_err(path, err))?;

    #[cfg(unix)]
    let snapshot = {
        use std::os::unix::fs::MetadataExt;
        FileSnapshot {
            len: post_meta.len(),
            modified: post_meta.modified().ok(),
            dev: post_meta.dev(),
            ino: post_meta.ino(),
        }
    };
    #[cfg(not(unix))]
    let snapshot = FileSnapshot {
        len: post_meta.len(),
        modified: post_meta.modified().ok(),
        handle: same_file::Handle::from_file(file).map_err(|err| map_io_err(path, err))?,
    };

    Ok((buf, snapshot))
}

fn verify_same_regular_file(path: &Path, snapshot: FileSnapshot) -> KraitResult<()> {
    let (current_file, current_meta) = open_regular_nofollow(path)?;
    let matches_meta =
        current_meta.len() == snapshot.len && current_meta.modified().ok() == snapshot.modified;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        drop(current_file);
        if !matches_meta || current_meta.dev() != snapshot.dev || current_meta.ino() != snapshot.ino
        {
            return Err(KraitError::InvalidInput(format!(
                "file replaced during quarantine operation (TOCTOU guard): {}",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let current_handle =
            same_file::Handle::from_file(current_file).map_err(|err| map_io_err(path, err))?;
        let same = matches_meta && current_handle == snapshot.handle;
        drop(current_handle);
        drop(snapshot);
        if !same {
            return Err(KraitError::InvalidInput(format!(
                "file replaced during quarantine operation (TOCTOU guard): {}",
                path.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn read_regular_file_bounded(
    path: &Path,
    expected_link_meta: &fs::Metadata,
    max_bytes: u64,
) -> KraitResult<Vec<u8>> {
    let (mut file, file_meta) = open_regular_nofollow(path)?;
    verify_meta_matches_link(path, &file_meta, expected_link_meta)?;

    #[cfg(not(unix))]
    {
        // Confirm the opened handle matches the current path target before reading.
        let cloned = file.try_clone().map_err(|err| map_io_err(path, err))?;
        let opened_handle =
            same_file::Handle::from_file(cloned).map_err(|err| map_io_err(path, err))?;
        let (check_file, check_meta) = open_regular_nofollow(path)?;
        let check_handle =
            same_file::Handle::from_file(check_file).map_err(|err| map_io_err(path, err))?;
        let same = opened_handle == check_handle
            && check_meta.len() == file_meta.len()
            && check_meta.modified().ok() == file_meta.modified().ok();
        drop(check_handle);
        drop(opened_handle);
        if !same {
            return Err(KraitError::InvalidInput(format!(
                "file replaced during open (TOCTOU guard): {}",
                path.display()
            )));
        }
    }

    read_file_bytes_bounded(path, &mut file, &file_meta, max_bytes)
}

pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub(crate) fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn map_io_err(path: &Path, err: std::io::Error) -> KraitError {
    match err.kind() {
        ErrorKind::NotFound => KraitError::NotFound(path.display().to_string()),
        ErrorKind::PermissionDenied => KraitError::PermissionDenied {
            path: path.to_path_buf(),
            macos_fda_hint: cfg!(target_os = "macos"),
        },
        _ => KraitError::Io(err),
    }
}
