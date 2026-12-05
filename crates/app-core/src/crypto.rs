use crate::error::{AppError, Result};
use crate::paths::{AppPaths, atomic_write_bytes};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroU32;
use zeroize::{Zeroize, Zeroizing};

const BUNDLE_MAGIC: &[u8; 8] = b"AGBK0001";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const PBKDF2_ITERS: u32 = 600_000;
#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"AgDeck.DPAPI.v1";

pub fn exit_socks_pass_key(exit_id: &str) -> String {
    format!("exit:{exit_id}:socks_pass")
}

pub fn exit_ssh_pass_key(exit_id: &str) -> String {
    format!("exit:{exit_id}:ssh_pass")
}

#[cfg(windows)]
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())
            .map_err(|_| AppError::Crypto("DPAPI input too large".into()))?,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &input,
            null(),
            &entropy,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(AppError::Crypto(format!(
            "CryptProtectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let protected =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        LocalFree(output.pbData as _);
    }
    Ok(protected)
}

#[cfg(windows)]
pub fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len())
            .map_err(|_| AppError::Crypto("DPAPI ciphertext too large".into()))?,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &input,
            null_mut(),
            &entropy,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(AppError::Crypto(format!(
            "CryptUnprotectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let plain =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize).zeroize();
        LocalFree(output.pbData as _);
    }
    Ok(plain)
}

#[cfg(not(windows))]
const NON_WIN_LEGACY_TAG: &[u8; 8] = b"AGPLAIN0";
#[cfg(not(windows))]
const NON_WIN_GCM_TAG: &[u8; 8] = b"AGLOCL01";
#[cfg(not(windows))]
const UNIX_VAULT_SERVICE: &str = "com.zyphrzero.agdeck.vault";
#[cfg(not(windows))]
const UNIX_VAULT_ACCOUNT: &str = "master-key";

#[cfg(not(windows))]
fn encode_hex_bytes(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    Zeroizing::new(s)
}

#[cfg(not(windows))]
fn decode_hex_32(raw: &str) -> Option<Zeroizing<[u8; 32]>> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.is_ascii() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        let hi = (bytes[i * 2] as char).to_digit(16)? as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(target_os = "macos")]
fn try_read_os_master_key() -> Option<Zeroizing<[u8; 32]>> {
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some() {
        return None;
    }
    let out = std::process::Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            UNIX_VAULT_SERVICE,
            "-a",
            UNIX_VAULT_ACCOUNT,
            "-w",
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = Zeroizing::new(String::from_utf8(out.stdout).ok()?);
    decode_hex_32(&text)
}

#[cfg(target_os = "macos")]
fn try_store_os_master_key(key: &[u8; 32]) -> bool {
    use std::io::Write;
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some() {
        return false;
    }
    let hex = encode_hex_bytes(key);
    let script = Zeroizing::new(format!(
        "add-generic-password -U -s \"{UNIX_VAULT_SERVICE}\" -a \"{UNIX_VAULT_ACCOUNT}\" -w \"{}\"\n",
        hex.as_str()
    ));
    let Ok(mut child) = std::process::Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(script.as_bytes()).is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }
    child.wait().is_ok_and(|s| s.success())
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn try_read_os_master_key() -> Option<Zeroizing<[u8; 32]>> {
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some()
        || std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
    {
        return None;
    }
    let out = std::process::Command::new("secret-tool")
        .args([
            "lookup",
            "service",
            UNIX_VAULT_SERVICE,
            "account",
            UNIX_VAULT_ACCOUNT,
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = Zeroizing::new(String::from_utf8(out.stdout).ok()?);
    decode_hex_32(&text)
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn try_store_os_master_key(key: &[u8; 32]) -> bool {
    use std::io::Write;
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some()
        || std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
    {
        return false;
    }
    let hex = encode_hex_bytes(key);
    let Ok(mut child) = std::process::Command::new("secret-tool")
        .args([
            "store",
            "--label=AgDeck Local Vault Key",
            "service",
            UNIX_VAULT_SERVICE,
            "account",
            UNIX_VAULT_ACCOUNT,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(hex.as_bytes()).is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }
    child.wait().is_ok_and(|s| s.success())
}

#[cfg(not(windows))]
fn unix_fallback_keyfile_path() -> Result<std::path::PathBuf> {
    let paths = AppPaths::resolve(None)?;
    Ok(paths.root().join(".master.key"))
}

#[cfg(not(windows))]
fn load_or_create_unix_master_key() -> Result<Zeroizing<[u8; 32]>> {
    use std::io::Write;
    use std::sync::OnceLock;

    static CACHED_KEY: OnceLock<[u8; 32]> = OnceLock::new();
    if let Some(existing) = CACHED_KEY.get() {
        return Ok(Zeroizing::new(*existing));
    }

    // 1. Check OS Keychain / Freedesktop Secret Service first.
    if let Some(k) = try_read_os_master_key() {
        let _ = CACHED_KEY.set(*k);
        return Ok(k);
    }

    // 2. Check existing 0o600 local keyfile fallback (used on headless Linux / locked CI keychain).
    let keyfile = unix_fallback_keyfile_path()?;
    if let Ok(raw) = fs::read_to_string(&keyfile)
        && let Some(k) = decode_hex_32(&raw)
    {
        let _ = CACHED_KEY.set(*k);
        return Ok(k);
    }

    // 3. Generate a fresh 256-bit random master key and persist atomically.
    let rng = SystemRandom::new();
    let mut fresh = Zeroizing::new([0u8; 32]);
    rng.fill(&mut *fresh)
        .map_err(|_| AppError::Crypto("CSPRNG failure generating local vault key".into()))?;

    if try_store_os_master_key(&fresh) {
        let _ = CACHED_KEY.set(*fresh);
        return Ok(fresh);
    }

    if let Some(parent) = keyfile.parent() {
        fs::create_dir_all(parent)?;
    }
    let hex = encode_hex_bytes(fresh.as_slice());
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(&keyfile) {
        Ok(mut f) => {
            f.write_all(hex.as_bytes())?;
            f.sync_all()?;
            let _ = CACHED_KEY.set(*fresh);
            Ok(fresh)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let raw = fs::read_to_string(&keyfile)?;
            let k = decode_hex_32(&raw)
                .ok_or_else(|| AppError::Crypto("Corrupted local vault keyfile".into()))?;
            let _ = CACHED_KEY.set(*k);
            Ok(k)
        }
        Err(e) => Err(AppError::Io(e)),
    }
}

#[cfg(not(windows))]
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    let master = load_or_create_unix_master_key()?;
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| AppError::Crypto("CSPRNG failure generating local vault nonce".into()))?;

    let unbound = UnboundKey::new(&AES_256_GCM, &*master)
        .map_err(|_| AppError::Crypto("AES-256-GCM key setup failed".into()))?;
    let key = LessSafeKey::new(unbound);

    let mut header = Vec::with_capacity(NON_WIN_GCM_TAG.len() + NONCE_LEN);
    header.extend_from_slice(NON_WIN_GCM_TAG);
    header.extend_from_slice(&nonce_bytes);

    let mut in_out = plaintext.to_vec();
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    key.seal_in_place_append_tag(nonce, Aad::from(&header), &mut in_out)
        .map_err(|_| AppError::Crypto("AES-256-GCM seal failed for local vault".into()))?;

    let mut out = header;
    out.extend_from_slice(&in_out);
    Ok(out)
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
    if let Some(legacy) = ciphertext.strip_prefix(NON_WIN_LEGACY_TAG) {
        return Ok(legacy.to_vec());
    }
    let header_len = NON_WIN_GCM_TAG.len() + NONCE_LEN;
    if ciphertext.len() < header_len + AES_256_GCM.tag_len()
        || &ciphertext[..NON_WIN_GCM_TAG.len()] != NON_WIN_GCM_TAG
    {
        return Err(AppError::Crypto("Invalid local vault envelope".into()));
    }
    let master = load_or_create_unix_master_key()?;
    let header = &ciphertext[..header_len];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&ciphertext[NON_WIN_GCM_TAG.len()..header_len]);

    let unbound = UnboundKey::new(&AES_256_GCM, &*master)
        .map_err(|_| AppError::Crypto("AES-256-GCM key setup failed".into()))?;
    let key = LessSafeKey::new(unbound);

    let mut buf = Zeroizing::new(ciphertext[header_len..].to_vec());
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let plain = key
        .open_in_place(nonce, Aad::from(header), &mut buf)
        .map_err(|_| AppError::Crypto("Failed to decrypt local vault envelope".into()))?;
    Ok(plain.to_vec())
}

/// Encrypt a cross-PC migration bundle with PBKDF2-HMAC-SHA256 (600,000 iters) + AES-256-GCM.
pub fn seal_bundle(passphrase: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    if passphrase.trim().chars().count() < 6 {
        return Err(AppError::Validation(
            "Bundle passphrase must be at least 6 non-whitespace characters".into(),
        ));
    }
    let rng = SystemRandom::new();
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut salt)
        .map_err(|_| AppError::Crypto("CSPRNG failure generating salt".into()))?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| AppError::Crypto("CSPRNG failure generating nonce".into()))?;

    let key_bytes = derive_bundle_key(passphrase, &salt);
    let unbound = UnboundKey::new(&AES_256_GCM, &*key_bytes)
        .map_err(|_| AppError::Crypto("AES-256-GCM key setup failed".into()))?;
    let key = LessSafeKey::new(unbound);

    let mut header = Vec::with_capacity(BUNDLE_MAGIC.len() + SALT_LEN + NONCE_LEN);
    header.extend_from_slice(BUNDLE_MAGIC);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let mut in_out = plaintext.to_vec();
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    key.seal_in_place_append_tag(nonce, Aad::from(&header), &mut in_out)
        .map_err(|_| AppError::Crypto("AES-256-GCM seal failed".into()))?;

    let mut out = header;
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Decrypt a cross-PC migration bundle produced by [`seal_bundle`].
pub fn open_bundle(passphrase: &str, blob: &[u8]) -> Result<Vec<u8>> {
    let header_len = BUNDLE_MAGIC.len() + SALT_LEN + NONCE_LEN;
    if blob.len() < header_len + AES_256_GCM.tag_len()
        || &blob[..BUNDLE_MAGIC.len()] != BUNDLE_MAGIC
    {
        return Err(AppError::Crypto("Invalid AgDeck bundle header".into()));
    }
    let header = &blob[..header_len];
    let salt = &blob[BUNDLE_MAGIC.len()..BUNDLE_MAGIC.len() + SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&blob[BUNDLE_MAGIC.len() + SALT_LEN..header_len]);

    let key_bytes = derive_bundle_key(passphrase, salt);
    let unbound = UnboundKey::new(&AES_256_GCM, &*key_bytes)
        .map_err(|_| AppError::Crypto("AES-256-GCM key setup failed".into()))?;
    let key = LessSafeKey::new(unbound);

    let mut buf = Zeroizing::new(blob[header_len..].to_vec());
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let plain = key
        .open_in_place(nonce, Aad::from(header), &mut buf)
        .map_err(|_| AppError::Crypto("Wrong passphrase or corrupted bundle".into()))?;
    Ok(plain.to_vec())
}

fn derive_bundle_key(passphrase: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERS).expect("non-zero pbkdf2 iterations"),
        salt,
        passphrase.as_bytes(),
        &mut *key,
    );
    key
}

/// Local DPAPI-encrypted secret map (`secrets.dpapi`).
#[derive(Clone, Default)]
pub struct SecretStore {
    entries: BTreeMap<String, String>,
}

impl std::fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<&str> = self.entries.keys().map(String::as_str).collect();
        f.debug_struct("SecretStore")
            .field("count", &self.entries.len())
            .field("keys", &keys)
            .finish()
    }
}

impl Drop for SecretStore {
    fn drop(&mut self) {
        for v in self.entries.values_mut() {
            v.zeroize();
        }
    }
}

impl SecretStore {
    pub fn load_or_default(paths: &AppPaths) -> Result<Self> {
        let file = paths.secrets_file();
        if !file.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read(&file)?;
        let plain = Zeroizing::new(dpapi_unprotect(&raw)?);
        let entries: BTreeMap<String, String> = serde_json::from_slice(&plain)?;
        Ok(Self { entries })
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let json = Zeroizing::new(serde_json::to_vec(&self.entries)?);
        let encrypted = dpapi_protect(&json)?;
        atomic_write_bytes(&paths.secrets_file(), &encrypted, true)
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let val = value.into();
        let key = key.into();
        if val.is_empty() {
            self.entries.remove(&key);
        } else {
            self.entries.insert(key, val);
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.entries.remove(key)
    }

    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.entries
    }

    pub fn from_entries(entries: BTreeMap<String, String>) -> Self {
        Self { entries }
    }
}
