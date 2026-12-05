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
const NON_WIN_TAG: &[u8; 8] = b"AGPLAIN0";

#[cfg(not(windows))]
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(NON_WIN_TAG.len() + plaintext.len());
    out.extend_from_slice(NON_WIN_TAG);
    out.extend_from_slice(plaintext);
    Ok(out)
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
    ciphertext
        .strip_prefix(NON_WIN_TAG)
        .map(|s| s.to_vec())
        .ok_or_else(|| AppError::Crypto("Invalid local vault envelope".into()))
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
